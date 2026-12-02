// PAN-Hunter-Script (Go) v1.3.0
//
// Searches one or more paths for possible PANs (AMEX, VISA and Mastercard card numbers)
// in text files, Office Open XML documents (.docx/.xlsx/.pptx...) and, on a best-effort
// basis, legacy binary documents (.doc/.xls/.ppt). Every match is validated with Luhn,
// several files are scanned in parallel, and LOG, CSV and/or HTML reports are generated
// with an integrity file (SHA-256 or HMAC-SHA256).
//
// Cross-platform (Windows, Linux, macOS), with no external dependencies.
//
// Author: Erick Roberto Rodriguez Rodriguez
// GitHub: https://github.com/erickrr-bd/PAN-Hunter-Script
//
// Exit codes: 0 = no PANs, 1 = PANs found, 2 = usage error,
// 130 = scan interrupted (partial results).
package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	project     = "PAN-Hunter-Script"
	projectURL  = "https://github.com/erickrr-bd/PAN-Hunter-Script"
	version     = "v1.3.0"
	versionDate = "November 2026"
	maxZipBytes = 256 << 20 // uncompressed content limit per Office document
)

const usageText = `Usage: pan-hunter [options]
       pan-hunter PATHS [FILTERS] [EXCLUSIONS]               (v1.1 compatibility)

  -p, -search_path PATHS         Path or paths to search, comma-separated
                                 (default: C:\ on Windows, / on Linux/macOS)
                                 E.g.: "C:\Users,D:\Data"   or   /home,/srv/data
  -f, -filters FILTERS           Comma-separated extensions (default: txt,csv,log)
                                 E.g.: txt,csv,log,docx,xlsx,doc,xls   (*.txt is also accepted)
  -e, -exclude_path PATHS        Comma-separated paths to exclude (they are not traversed)
  -m, -max_pans_per_file N       Max PANs shown per file (default: 20; 0 = all)
  -r, -report_format FORMATS     Report formats: log,csv,html (default: log)
  -o, -output_path FOLDER        Folder where the reports folder is created (default: current)
  -s, -max_file_size_mb MB       Max file size to scan (default: 0 = no limit)
  -b, -show_bin                  Show the BIN (first 6 digits) in addition to the last 4
  -d, -csv_delimiter CHAR        CSV delimiter (default: ,)
  -k, -hmac_key_file FILE        File containing the HMAC-SHA256 key ("-" = read from standard input)
  -j, -threads N                 Files scanned in parallel (default: available cores)
  -x, -one_file_system           Don't cross into other file systems (Linux/macOS)
      -no_acl                    Don't restrict the permissions of the reports folder
  -h                             Show this help

In PowerShell, quote lists:  -p "C:\Users,D:\Data"  -f "txt,csv,docx"  -r "log,csv,html"

Examples:
  pan-hunter.exe -p "C:\Users,D:\Data" -f "txt,csv,log,docx,xlsx" -e "D:\Data\Backup" -m 10 -r "log,csv,html" -o "C:\Audit"
  sudo ./pan-hunter -p /home,/srv/data -f txt,csv,log,docx -e /srv/data/backup -r log,csv,html -j 8
`

type config struct {
	searchPath string
	filters    string
	exclude    string
	maxPans    int
	formats    string
	outputPath string
	maxSizeMB  int64
	showBin    bool
	csvDelim   string
	keyFile    string
	jobs       int
	xdev       bool
	noACL      bool
}

func parseArgs(args []string) (*config, error) {
	cfg := &config{}
	fl := flag.NewFlagSet("pan-hunter", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	strs := func(p *string, def string, names ...string) {
		for _, n := range names {
			fl.StringVar(p, n, def, "")
		}
	}
	strs(&cfg.searchPath, defaultSearchPath(), "p", "search_path")
	strs(&cfg.filters, "txt,csv,log", "f", "filters")
	strs(&cfg.exclude, "", "e", "exclude_path")
	strs(&cfg.formats, "log", "r", "report_format")
	strs(&cfg.outputPath, ".", "o", "output_path")
	strs(&cfg.csvDelim, ",", "d", "csv_delimiter")
	strs(&cfg.keyFile, "", "k", "hmac_key_file")
	for _, n := range []string{"m", "max_pans_per_file"} {
		fl.IntVar(&cfg.maxPans, n, 20, "")
	}
	for _, n := range []string{"s", "max_file_size_mb"} {
		fl.Int64Var(&cfg.maxSizeMB, n, 0, "")
	}
	for _, n := range []string{"j", "threads"} {
		fl.IntVar(&cfg.jobs, n, runtime.NumCPU(), "")
	}
	for _, n := range []string{"b", "show_bin"} {
		fl.BoolVar(&cfg.showBin, n, false, "")
	}
	for _, n := range []string{"x", "one_file_system"} {
		fl.BoolVar(&cfg.xdev, n, false, "")
	}
	fl.BoolVar(&cfg.noACL, "no_acl", false, "")

	// v1.1 compatibility: PATHS FILTERS EXCLUSIONS (positional, before the options)
	var pos []string
	for len(args) > 0 && len(pos) < 3 && !strings.HasPrefix(args[0], "-") {
		pos = append(pos, args[0])
		args = args[1:]
	}
	if len(pos) > 0 {
		cfg.searchPath = pos[0]
	}
	if len(pos) > 1 && pos[1] != "" {
		cfg.filters = pos[1]
	}
	if len(pos) > 2 {
		cfg.exclude = pos[2]
	}

	if err := fl.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, err
		}
		return nil, fmt.Errorf("%v (use -h for help)", err)
	}
	if fl.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument: %q (use -h for help)", fl.Arg(0))
	}
	switch {
	case cfg.maxPans < 0:
		return nil, errors.New("-m must be an integer >= 0")
	case cfg.maxSizeMB < 0:
		return nil, errors.New("-s must be an integer >= 0")
	case cfg.jobs < 1:
		return nil, errors.New("-j must be an integer >= 1")
	case utf8.RuneCountInString(cfg.csvDelim) != 1 || strings.ContainsAny(cfg.csvDelim, "\"\r\n"):
		return nil, errors.New("-d must be a single character other than a double quote or a line break")
	}
	return cfg, nil
}

// splitList splits a comma-separated list, trimming spaces and quotes.
func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.Trim(strings.TrimSpace(p), `"'`); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func samePath(a, b string) bool {
	if caseInsensitiveFS() {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// within reports whether path is base or is inside base.
func within(path, base string) bool {
	if samePath(path, base) {
		return true
	}
	prefix := base
	if !strings.HasSuffix(prefix, string(filepath.Separator)) {
		prefix += string(filepath.Separator)
	}
	return len(path) > len(prefix) && samePath(path[:len(prefix)], prefix)
}

func normKey(p string) string {
	if caseInsensitiveFS() {
		return strings.ToLower(p)
	}
	return p
}

// absPath returns the absolute path. On Windows "D:" means the root of the drive, not
// "the current folder on D:".
func absPath(p string) (string, error) {
	if runtime.GOOS == "windows" && len(p) == 2 && p[1] == ':' {
		p += `\`
	}
	return filepath.Abs(p)
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func readKey(path string) ([]byte, error) {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	} else {
		var fi os.FileInfo
		if fi, err = os.Stat(path); err == nil && keyFilePermsWarning(fi) {
			fmt.Fprintf(os.Stderr, "Warning: key file %s is readable by other users (%v). Use chmod 600.\n", path, fi.Mode().Perm())
		}
		if err == nil {
			data, err = os.ReadFile(path)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read the HMAC key: %v", err)
	}
	data = []byte(strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")) // ignore a trailing newline
	if len(data) == 0 {
		return nil, errors.New("the HMAC key is empty")
	}
	return data, nil
}

type walkConfig struct {
	exts    map[string]bool
	pruned  map[string]bool
	maxSize int64
	xdev    bool
}

// walk traverses one search path (without following symbolic links or junctions) and
// sends every file that matches the filters to the workers.
func walk(ctx context.Context, root string, w *walkConfig, jobs chan<- job, results chan<- fileResult, queued *atomic.Int64) {
	var rootDev uint64
	haveDev := false
	if w.xdev {
		if fi, err := os.Stat(root); err == nil {
			rootDev, haveDev = deviceID(fi)
		}
	}
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return filepath.SkipAll
		}
		if err != nil {
			reason := describeErr(err)
			if d == nil || d.IsDir() {
				reason = "Folder: " + reason
			}
			results <- fileResult{Path: path, Reason: reason}
			return nil
		}
		if d.IsDir() {
			if path == root {
				return nil
			}
			if w.pruned[normKey(path)] {
				return filepath.SkipDir
			}
			if haveDev {
				if fi, e := d.Info(); e == nil {
					if dev, ok := deviceID(fi); ok && dev != rootDev {
						return filepath.SkipDir
					}
				}
			}
			return nil
		}
		if !d.Type().IsRegular() || !w.exts[strings.ToLower(filepath.Ext(path))] {
			return nil
		}
		info, e := d.Info()
		if e != nil {
			results <- fileResult{Path: path, Reason: describeErr(e)}
			return nil
		}
		if w.maxSize > 0 && info.Size() > w.maxSize {
			results <- fileResult{Path: path, Reason: fmt.Sprintf("Exceeds maximum size (%d MB)", w.maxSize>>20)}
			return nil
		}
		queued.Add(1)
		select {
		case jobs <- job{path: path, size: info.Size()}:
		case <-ctx.Done():
			return filepath.SkipAll
		}
		return nil
	})
}

// resolveRoots validates the search paths and removes duplicates, paths nested inside
// another search path (so no file is scanned twice) and paths inside an exclusion.
func resolveRoots(requested, excluded []string) ([]string, []string, error) {
	var cands, warnings []string
	for _, p := range requested {
		ap, err := absPath(p)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid search path: %s", p)
		}
		if fi, err := os.Stat(ap); err != nil || !fi.IsDir() {
			return nil, nil, fmt.Errorf("search path does not exist or is not a folder: %s", ap)
		}
		cands = append(cands, ap)
	}
	sort.SliceStable(cands, func(i, j int) bool { return len(cands[i]) < len(cands[j]) })
	var roots []string
next:
	for _, c := range cands {
		for _, ex := range excluded {
			if within(c, ex) {
				warnings = append(warnings, fmt.Sprintf("Search path '%s' is inside excluded path '%s'; it will be skipped.", c, ex))
				continue next
			}
		}
		for _, r := range roots {
			if within(c, r) {
				if !samePath(c, r) {
					warnings = append(warnings, fmt.Sprintf("Search path '%s' is already covered by '%s'; it will not be scanned twice.", c, r))
				}
				continue next
			}
		}
		roots = append(roots, c)
	}
	if len(roots) == 0 {
		return nil, warnings, errors.New("no search paths left to scan (all of them are excluded)")
	}
	return roots, warnings, nil
}

func main() { os.Exit(run()) }

func run() int {
	cfg, err := parseArgs(os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		fmt.Print(usageText)
		return 0
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		return 2
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(os.Stderr, "Error: "+format+"\n", a...)
		return 2
	}

	// --- Formats
	var wantLog, wantCSV, wantHTML bool
	for _, f := range splitList(cfg.formats) {
		switch strings.ToLower(f) {
		case "log":
			wantLog = true
		case "csv":
			wantCSV = true
		case "html":
			wantHTML = true
		default:
			return fail("invalid report format: %q (valid: log, csv, html)", f)
		}
	}
	if !wantLog && !wantCSV && !wantHTML {
		return fail("specify at least one report format with -r")
	}

	// --- Filters
	exts := map[string]bool{}
	var extList []string
	for _, e := range splitList(cfg.filters) {
		e = strings.TrimPrefix(strings.TrimPrefix(e, "*"), ".")
		valid := e != ""
		for _, r := range e {
			if !(r == '_' || r == '-' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
				valid = false
			}
		}
		if !valid {
			return fail("invalid extension in -f: %q", e)
		}
		if !exts["."+strings.ToLower(e)] {
			exts["."+strings.ToLower(e)] = true
			extList = append(extList, e)
		}
	}
	if len(exts) == 0 {
		return fail("specify at least one extension with -f")
	}

	// --- Exclusions
	var exNorm []string
	pruned := map[string]bool{}
	for _, p := range splitList(cfg.exclude) {
		ap, err := absPath(p)
		if err != nil {
			return fail("invalid exclusion path: %s", p)
		}
		pruned[normKey(ap)] = true
		exNorm = append(exNorm, ap)
	}
	for _, p := range defaultPrunes() {
		pruned[normKey(p)] = true
	}

	// --- Search paths (one or more)
	requested := splitList(cfg.searchPath)
	if len(requested) == 0 {
		return fail("specify at least one search path with -p")
	}
	roots, warnings, err := resolveRoots(requested, exNorm)
	for _, w := range warnings {
		fmt.Fprintln(os.Stderr, "Warning:", w)
	}
	if err != nil {
		return fail("%v", err)
	}

	var key []byte
	if cfg.keyFile != "" {
		if key, err = readKey(cfg.keyFile); err != nil {
			return fail("%v", err)
		}
	}

	// --- Reports folder: new, randomly named and accessible only by its owner.
	// This rules out symbolic-link attacks on predictable file names.
	if err := os.MkdirAll(cfg.outputPath, 0o700); err != nil {
		return fail("could not create the output folder: %v", err)
	}
	outBase, _ := filepath.Abs(cfg.outputPath)
	host, _ := os.Hostname()
	if host == "" {
		host = "host"
	}
	start := time.Now()
	outDir, err := os.MkdirTemp(outBase, fmt.Sprintf("pan_hunter_%s_%s.*", host, start.Format("2006_01_02_150405")))
	if err != nil {
		return fail("could not create the reports folder in %s: %v", outBase, err)
	}
	if !cfg.noACL {
		if err := secureDir(outDir); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: could not restrict the permissions of %s: %v\n", outDir, err)
		}
	}
	pruned[normKey(outDir)] = true

	logPath := filepath.Join(outDir, "report.log")
	csvPath := filepath.Join(outDir, "report.csv")
	csvSkipPath := filepath.Join(outDir, "unscanned.csv")
	htmlPath := filepath.Join(outDir, "report.html")
	integrityPath := filepath.Join(outDir, "integrity.txt")
	bodyPath := filepath.Join(outDir, ".html_body.tmp")

	runUser := "?"
	if u, err := user.Current(); err == nil {
		runUser = u.Username
	}
	maxText := fmt.Sprint(cfg.maxPans)
	if cfg.maxPans == 0 {
		maxText = "All"
	}
	excludeText := "(none)"
	if len(exNorm) > 0 {
		excludeText = strings.Join(exNorm, ", ")
	}
	var fmts []string
	for _, x := range []struct {
		on   bool
		name string
	}{{wantLog, "log"}, {wantCSV, "csv"}, {wantHTML, "html"}} {
		if x.on {
			fmts = append(fmts, x.name)
		}
	}
	stamp := start.Format("2006-01-02 15:04:05")

	banner := []string{
		"-------------------------------------------------------------------------------",
		fmt.Sprintf("%s (Go) %s - %s - %s/%s", project, version, versionDate, runtime.GOOS, runtime.GOARCH),
		"Author: Erick Roberto Rodriguez Rodriguez",
		"Email: erickrr.tbd93@gmail.com",
		"GitHub: " + projectURL,
		"-------------------------------------------------------------------------------",
	}
	header := []string{
		"Hostname: " + host,
		"User: " + runUser,
		"Scan start date: " + stamp,
		"Search paths: " + strings.Join(roots, ", "),
		"Filters: " + strings.Join(extList, ", "),
		"Exclusions: " + excludeText,
		"Max PANs shown per file: " + maxText,
		"Report formats: " + strings.Join(fmts, ","),
		fmt.Sprintf("Files scanned in parallel: %d", cfg.jobs),
		"Reports folder: " + outDir,
	}

	rep := &reporter{
		maxPans:  cfg.maxPans,
		color:    isTerminal(os.Stdout) && enableVT(),
		progress: isTerminal(os.Stderr),
		host:     host,
		stamp:    stamp,
	}
	fmt.Println(rep.col(cYellow, banner[0]))
	for _, l := range banner[1:5] {
		fmt.Println(rep.col(cGreen, l))
	}
	fmt.Println(rep.col(cYellow, banner[5]))
	for _, l := range header {
		fmt.Println(l)
	}
	fmt.Println()

	var generated []string
	if wantLog {
		if rep.logF, err = createExclusive(logPath); err != nil {
			return fail("could not create the log: %v", err)
		}
		rep.log = bufio.NewWriter(rep.logF)
		for _, l := range append(append(banner, header...), "") {
			fmt.Fprintln(rep.log, l)
		}
		rep.log.Flush()
		generated = append(generated, logPath)
	}
	if wantCSV {
		if rep.csvF, err = createExclusive(csvPath); err != nil {
			return fail("could not create the CSV: %v", err)
		}
		rep.csvF.WriteString("\xef\xbb\xbf") // UTF-8 BOM for Excel
		rep.csv = csv.NewWriter(rep.csvF)
		rep.csv.Comma, _ = utf8.DecodeRuneInString(cfg.csvDelim)
		rep.csv.UseCRLF = runtime.GOOS == "windows"
		_ = rep.csv.Write([]string{"Hostname", "File", "Location", "Brand", "Masked_PAN", "Total_PANs_In_File", "Unique_PANs_In_File", "Scan_Date"})
		rep.csv.Flush()
		generated = append(generated, csvPath)
	}
	if wantHTML {
		if rep.bodyF, err = createExclusive(bodyPath); err != nil {
			return fail("could not create the temporary HTML file: %v", err)
		}
		rep.body = bufio.NewWriter(rep.bodyF)
	}

	// --- Ctrl+C: the first one stops the scan and closes the reports; the second one exits immediately.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var interrupted atomic.Bool
	sigc := make(chan os.Signal, 2)
	signal.Notify(sigc, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigc
		interrupted.Store(true)
		cancel()
		<-sigc
		os.Exit(130)
	}()

	fmt.Println(rep.col(cCyan, "Searching for possible PANs (this may take several minutes)..."))

	// --- Pipeline: 1 walker (all search paths, one after another) -> N workers -> 1 reporter
	sc := &scanConfig{maxPans: cfg.maxPans, showBin: cfg.showBin, maxZip: maxZipBytes}
	jobs := make(chan job, cfg.jobs*8)
	results := make(chan fileResult, cfg.jobs*8)
	var queued atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < cfg.jobs; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if r := scanFile(ctx, j, sc); !r.Interrupted {
					results <- r
				}
			}
		}()
	}
	go func() {
		wc := &walkConfig{exts: exts, pruned: pruned, maxSize: cfg.maxSizeMB << 20, xdev: cfg.xdev}
		for _, root := range roots {
			if ctx.Err() != nil {
				break
			}
			walk(ctx, root, wc, jobs, results, &queued)
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()
	rep.consume(results, &queued)
	signal.Stop(sigc)

	// --- Summary
	end := time.Now()
	secs := int(end.Sub(start).Seconds())
	completed := !interrupted.Load()
	status := "Completed"
	if !completed {
		status = "INTERRUPTED (partial results)"
	}
	sum := summary{
		Host: host, User: runUser, Start: stamp, End: end.Format("2006-01-02 15:04:05"),
		Duration:    fmt.Sprintf("%02d:%02d:%02d", secs/3600, secs%3600/60, secs%60),
		SearchPaths: roots, Filters: strings.Join(extList, ", "), Exclude: excludeText, MaxText: maxText,
		Status: status, Completed: completed, Scanned: rep.scanned, WithPans: rep.withPans,
		TotalPans: rep.totalPans, TotalUnique: rep.totalUnique, Unscanned: len(rep.unscanned),
	}
	summaryLines := []string{
		"=================================== SUMMARY ===================================",
		"Status: " + status,
		"Scan end date: " + sum.End,
		"Duration: " + sum.Duration,
		fmt.Sprintf("Files scanned: %d", sum.Scanned),
		fmt.Sprintf("Files with possible PANs: %d", sum.WithPans),
		fmt.Sprintf("Total possible PANs: %d (unique per file: %d)", sum.TotalPans, sum.TotalUnique),
		fmt.Sprintf("Unscanned paths: %d", sum.Unscanned),
	}
	if sum.TotalPans == 0 {
		summaryLines = append(summaryLines, "No PANs found")
	}

	if rep.log != nil {
		writeLogSummary(rep.log, summaryLines, rep.unscanned)
		rep.log.Flush()
		rep.logF.Close()
	}
	if rep.csv != nil {
		rep.csv.Flush()
		rep.csvF.Close()
		if len(rep.unscanned) > 0 {
			delim, _ := utf8.DecodeRuneInString(cfg.csvDelim)
			if err := writeUnscannedCSV(csvSkipPath, delim, host, stamp, rep.unscanned); err != nil {
				fmt.Fprintln(os.Stderr, "Error writing unscanned.csv:", err)
			} else {
				generated = append(generated, csvSkipPath)
			}
		}
	}
	if rep.body != nil {
		rep.body.Flush()
		rep.bodyF.Close()
		if err := writeHTML(htmlPath, bodyPath, sum, rep.unscanned); err != nil {
			fmt.Fprintln(os.Stderr, "Error writing the HTML report:", err)
		} else {
			generated = append(generated, htmlPath)
		}
		os.Remove(bodyPath)
	}
	if err := writeIntegrity(integrityPath, generated, key); err != nil {
		fmt.Fprintln(os.Stderr, "Error writing integrity.txt:", err)
	}
	for i := range key {
		key[i] = 0
	}

	fmt.Println()
	c := cGreen
	if sum.TotalPans > 0 {
		c = cRed
	}
	for _, l := range summaryLines {
		fmt.Println(rep.col(c, l))
	}
	if sum.Unscanned > 0 {
		fmt.Println(rep.col(cYellow, fmt.Sprintf("Warning: %d paths could not be scanned (see the report).", sum.Unscanned)))
	}
	fmt.Println()
	fmt.Println(rep.col(cCyan, "Reports generated in: "+outDir))
	for _, g := range append(generated, integrityPath) {
		fmt.Println("  " + filepath.Base(g))
	}

	switch {
	case !completed:
		return 130
	case sum.TotalPans > 0:
		return 1
	}
	return 0
}
