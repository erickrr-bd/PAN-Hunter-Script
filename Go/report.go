package main

// Reports: console, LOG, CSV and HTML (streamed) plus the integrity file.

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"hash"
	"html"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	cGreen  = "\033[32m"
	cYellow = "\033[33m"
	cRed    = "\033[31m"
	cCyan   = "\033[36m"
	cReset  = "\033[0m"
)

// clean escapes control characters. A file name containing ANSI sequences or line
// breaks could otherwise manipulate the terminal or forge log lines.
func clean(s string) string {
	needs := false
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			needs = true
			break
		}
	}
	if !needs && utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

// csvSafe prevents formula injection when the CSV is opened in Excel.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// createExclusive creates a new file (fails if it already exists) with 0600 permissions.
func createExclusive(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

type unscannedEntry struct{ Path, Reason string }

type summary struct {
	Host, User, Start, End, Duration, Filters, Exclude, MaxText, Status string
	SearchPaths                                                         []string
	Completed                                                           bool
	Scanned, WithPans, TotalPans, TotalUnique, Unscanned                int
}

type reporter struct {
	maxPans  int
	color    bool
	progress bool
	host     string
	stamp    string

	logF  *os.File
	log   *bufio.Writer
	csvF  *os.File
	csv   *csv.Writer
	bodyF *os.File
	body  *bufio.Writer

	scanned, withPans, totalPans, totalUnique int
	unscanned                                 []unscannedEntry
}

func (r *reporter) col(c, s string) string {
	if r.color {
		return c + s + cReset
	}
	return s
}

func (r *reporter) printProgress(queued int64) {
	if r.progress {
		fmt.Fprintf(os.Stderr, "\r\033[KFiles found: %d | scanned: %d | with PANs: %d | PANs: %d",
			queued, r.scanned, r.withPans, r.totalPans)
	}
}

func (r *reporter) clearProgress() {
	if r.progress {
		fmt.Fprint(os.Stderr, "\r\033[K")
	}
}

// consume processes the workers' results until the channel is closed.
func (r *reporter) consume(results <-chan fileResult, queued *atomic.Int64) {
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case res, ok := <-results:
			if !ok {
				r.printProgress(queued.Load())
				if r.progress {
					fmt.Fprintln(os.Stderr)
				}
				return
			}
			r.handle(res)
		case <-tick.C:
			r.printProgress(queued.Load())
		}
	}
}

func (r *reporter) handle(res fileResult) {
	if res.Scanned {
		r.scanned++
	}
	if res.Total > 0 {
		r.emit(res)
	}
	if res.Reason != "" {
		r.unscanned = append(r.unscanned, unscannedEntry{Path: res.Path, Reason: res.Reason})
	}
}

func (r *reporter) emit(res fileResult) {
	r.withPans++
	r.totalPans += res.Total
	r.totalUnique += res.Unique
	hidden := res.Total - len(res.Shown)
	path := clean(res.Path)

	r.clearProgress()
	fmt.Printf("\n%s\n", r.col(cGreen, "Possible PANs found in: "+path))
	for _, f := range res.Shown {
		fmt.Printf("  %-30s %-11s %s\n", f.Location, f.Brand, f.Masked)
	}
	if hidden > 0 {
		fmt.Printf("  %s\n", r.col(cYellow, fmt.Sprintf("... and %d more not shown", hidden)))
	}
	fmt.Printf("  %s\n", r.col(cGreen, fmt.Sprintf("Total: %d (unique: %d)", res.Total, res.Unique)))

	if r.log != nil {
		fmt.Fprintf(r.log, "Possible PANs found in: %s\n", path)
		for _, f := range res.Shown {
			fmt.Fprintf(r.log, "  %-30s %-11s %s\n", f.Location, f.Brand, f.Masked)
		}
		if hidden > 0 {
			fmt.Fprintf(r.log, "  ... and %d more not shown (limit: %d)\n", hidden, r.maxPans)
		}
		fmt.Fprintf(r.log, "  Total possible PANs: %d (unique: %d)\n\n", res.Total, res.Unique)
		r.log.Flush()
	}
	if r.csv != nil {
		for _, f := range res.Shown {
			_ = r.csv.Write([]string{csvSafe(r.host), csvSafe(res.Path), csvSafe(f.Location), f.Brand, f.Masked,
				fmt.Sprint(res.Total), fmt.Sprint(res.Unique), r.stamp})
		}
		r.csv.Flush()
	}
	if r.body != nil {
		e := html.EscapeString
		fmt.Fprintf(r.body, " <details open><summary><span class=\"pill\">%d PAN(s) &middot; %d unique</span>%s</summary>\n", res.Total, res.Unique, e(res.Path))
		fmt.Fprint(r.body, "  <table><tr><th>Location</th><th>Brand</th><th>Masked PAN</th></tr>\n")
		for _, f := range res.Shown {
			fmt.Fprintf(r.body, "   <tr><td>%s</td><td>%s</td><td class=\"mono\">%s</td></tr>\n", e(f.Location), e(f.Brand), e(f.Masked))
		}
		fmt.Fprint(r.body, "  </table>\n")
		if hidden > 0 {
			fmt.Fprintf(r.body, "  <div class=\"note\">+ %d more PAN(s) not shown (limit: %d per file)</div>\n", hidden, r.maxPans)
		}
		fmt.Fprint(r.body, " </details>\n")
		r.body.Flush()
	}
}

func writeLogSummary(w io.Writer, lines []string, uns []unscannedEntry) {
	for _, l := range lines {
		fmt.Fprintln(w, l)
	}
	if len(uns) > 0 {
		fmt.Fprintln(w, "\n=============================== UNSCANNED PATHS ===============================")
		for _, u := range uns {
			fmt.Fprintf(w, "%s | %s\n", clean(u.Path), u.Reason)
		}
	}
}

func writeUnscannedCSV(path string, delim rune, host, stamp string, uns []unscannedEntry) error {
	f, err := createExclusive(path)
	if err != nil {
		return err
	}
	defer f.Close()
	f.WriteString("\xef\xbb\xbf")
	w := csv.NewWriter(f)
	w.Comma = delim
	w.UseCRLF = runtime.GOOS == "windows"
	_ = w.Write([]string{"Hostname", "Path", "Reason", "Scan_Date"})
	for _, u := range uns {
		_ = w.Write([]string{csvSafe(host), csvSafe(u.Path), csvSafe(u.Reason), stamp})
	}
	w.Flush()
	return w.Error()
}

const htmlStyle = ` :root{--bg:#f6f7f9;--card:#fff;--fg:#1d2330;--muted:#5d6778;--line:#e3e6eb;--bad:#c62828;--warn:#b26a00;--ok:#2e7d32}
 *{box-sizing:border-box} body{margin:0;font:14px/1.5 "Segoe UI",system-ui,sans-serif;background:var(--bg);color:var(--fg)}
 header{background:#141a26;color:#fff;padding:24px 32px} header h1{margin:0 0 4px;font-size:22px} header p{margin:0;color:#aab3c2}
 main{max-width:1200px;margin:0 auto;padding:24px 32px}
 .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:24px}
 .card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px}
 .card .n{font-size:28px;font-weight:600} .card .l{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
 .card.bad .n{color:var(--bad)} .card.warn .n{color:var(--warn)}
 section{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px 20px;margin-bottom:20px}
 h2{font-size:16px;margin:0 0 12px} table{width:100%;border-collapse:collapse}
 th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top}
 th{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
 .mono{font-family:Consolas,"DejaVu Sans Mono",monospace} .meta td:first-child{color:var(--muted);width:220px}
 details{border:1px solid var(--line);border-radius:6px;margin-bottom:10px} summary{cursor:pointer;padding:10px 14px;font-weight:600;word-break:break-all}
 summary .pill{float:right;background:#fdecea;color:var(--bad);border-radius:999px;padding:0 10px;font-size:12px;margin-left:8px}
 .note{color:var(--warn);padding:6px 14px 12px;font-size:13px}
 .badge{display:inline-block;padding:2px 10px;border-radius:999px;font-weight:600;font-size:12px}
 .badge.ok{background:#e8f5e9;color:var(--ok)} .badge.warn{background:#fff4e5;color:var(--warn)}
 .empty{color:var(--ok);font-weight:600} footer{color:var(--muted);font-size:12px;text-align:center;padding:16px}`

func writeHTML(path, bodyPath string, s summary, uns []unscannedEntry) error {
	f, err := createExclusive(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	e := html.EscapeString
	badge := "ok"
	if !s.Completed {
		badge = "warn"
	}
	card := func(n int, label, cls string) {
		if n == 0 {
			cls = ""
		}
		fmt.Fprintf(w, " <div class=\"card%s\"><div class=\"n\">%d</div><div class=\"l\">%s</div></div>\n", cls, n, label)
	}
	row := func(k, v string, mono bool) {
		c := ""
		if mono {
			c = ` class="mono"`
		}
		fmt.Fprintf(w, "  <tr><td>%s</td><td%s>%s</td></tr>\n", k, c, e(v))
	}

	fmt.Fprint(w, "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
	fmt.Fprint(w, "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n")
	fmt.Fprint(w, "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
	fmt.Fprintf(w, "<title>"+project+" - %s - %s</title>\n<style>\n%s\n</style>\n</head>\n<body>\n<header>\n", e(s.Host), e(s.Start), htmlStyle)
	fmt.Fprint(w, " <h1>"+project+" - PAN Search Report</h1>\n")
	fmt.Fprintf(w, " <p>%s (Go, %s/%s) &middot; Host: %s &middot; Status: <span class=\"badge %s\">%s</span></p>\n</header>\n<main>\n<div class=\"cards\">\n",
		version, runtime.GOOS, runtime.GOARCH, e(s.Host), badge, e(s.Status))
	card(s.Scanned, "Files scanned", "")
	card(s.WithPans, "Files with PANs", " bad")
	card(s.TotalPans, "PANs found", " bad")
	card(s.TotalUnique, "Unique PANs (per file)", " bad")
	card(s.Unscanned, "Unscanned paths", " warn")
	fmt.Fprint(w, "</div>\n<section>\n <h2>Scan parameters</h2>\n <table class=\"meta\">\n")
	row("Start", s.Start, false)
	row("End", s.End, false)
	row("Duration", s.Duration, false)
	var roots strings.Builder
	for _, p := range s.SearchPaths {
		roots.WriteString(e(p) + "<br>")
	}
	fmt.Fprintf(w, "  <tr><td>Search paths</td><td class=\"mono\">%s</td></tr>\n", roots.String())
	row("Filters", s.Filters, true)
	row("Exclusions", s.Exclude, true)
	row("Max PANs shown per file", s.MaxText, false)
	row("User", s.User, true)
	fmt.Fprint(w, " </table>\n</section>\n<section>\n <h2>Files with possible PANs</h2>\n")
	if s.WithPans == 0 {
		fmt.Fprint(w, " <p class=\"empty\">No possible PANs were found.</p>\n")
	} else if bf, err := os.Open(bodyPath); err == nil {
		_, _ = io.Copy(w, bf)
		bf.Close()
	}
	fmt.Fprintf(w, "</section>\n<section>\n <h2>Unscanned paths (%d)</h2>\n", len(uns))
	if len(uns) == 0 {
		fmt.Fprint(w, " <p class=\"empty\">All paths were scanned successfully.</p>\n")
	} else {
		fmt.Fprint(w, " <details><summary>Show details</summary><table><tr><th>Path</th><th>Reason</th></tr>\n")
		for _, u := range uns {
			fmt.Fprintf(w, "  <tr><td class=\"mono\">%s</td><td>%s</td></tr>\n", e(u.Path), e(u.Reason))
		}
		fmt.Fprint(w, " </table></details>\n")
	}
	fmt.Fprintf(w, "</section>\n</main>\n<footer>%s %s &middot; Author: Erick Roberto Rodriguez Rodriguez &middot; %s</footer>\n</body>\n</html>\n", project, version, projectURL)
	return w.Flush()
}

// writeIntegrity writes the SHA-256 (or HMAC-SHA256 when there is a key) of each report.
func writeIntegrity(path string, files []string, key []byte) error {
	f, err := createExclusive(path)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, g := range files {
		var h hash.Hash
		alg := "SHA256"
		if len(key) > 0 {
			h, alg = hmac.New(sha256.New, key), "HMAC-SHA256"
		} else {
			h = sha256.New()
		}
		src, err := os.Open(g)
		if err != nil {
			return err
		}
		_, err = io.Copy(h, src)
		src.Close()
		if err != nil {
			return err
		}
		fmt.Fprintf(f, "%s  %s  %s\n", alg, hex.EncodeToString(h.Sum(nil)), filepath.Base(g))
	}
	return nil
}
