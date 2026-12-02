package main

// PAN detection: format matching, Luhn, brand, masking and readers for text,
// UTF-16, Office Open XML and legacy binary files.
//
// Go's regex engine (RE2) doesn't support lookbehind or backreferences, so matching
// is done by hand. It applies exactly the same rules as the regex used by the
// PowerShell and Bash versions:
//
//   (?<![0-9])(?:3[47][0-9]{2}([- ]?)[0-9]{6}\1[0-9]{5}
//     |(?:4[0-9]{3}|5[1-5][0-9]{2}|222[1-9]|22[3-9][0-9]|2[3-6][0-9]{2}|27[01][0-9]|2720)
//      ([- ]?)[0-9]{4}\2[0-9]{4}\2[0-9]{4})(?![0-9])

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Finding is a PAN that was found, already masked.
type Finding struct {
	Location string
	Brand    string
	Masked   string
}

type scanConfig struct {
	maxPans int
	showBin bool
	maxZip  int64
}

// reasonErr is an error whose text is the reason shown in the report.
type reasonErr string

func (e reasonErr) Error() string { return string(e) }

var (
	amexGroups   = []int{4, 6, 5}
	visaMcGroups = []int{4, 4, 4, 4}
)

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// validPrefix16 reports whether the first 4 digits belong to VISA or Mastercard.
func validPrefix16(b []byte) bool {
	for _, c := range b {
		if !isDigit(c) {
			return false
		}
	}
	switch b[0] {
	case '4':
		return true
	case '5':
		return b[1] >= '1' && b[1] <= '5'
	case '2':
		v := int(b[0]-'0')*1000 + int(b[1]-'0')*100 + int(b[2]-'0')*10 + int(b[3]-'0')
		return v >= 2221 && v <= 2720
	}
	return false
}

// matchAt tries to match a PAN starting at buf[i]. The caller guarantees that buf[i]
// is a digit not preceded by another digit (equivalent to (?<![0-9])).
// It returns the (exclusive) end position when there is a match.
func matchAt(buf []byte, i int) (int, bool) {
	n := len(buf)
	if i+4 > n {
		return 0, false
	}
	var groups []int
	switch {
	case buf[i] == '3' && (buf[i+1] == '4' || buf[i+1] == '7'):
		groups = amexGroups
	case validPrefix16(buf[i : i+4]):
		groups = visaMcGroups
	default:
		return 0, false
	}
	j := i
	var sep byte
	for g, size := range groups {
		if g == 1 && j < n && (buf[j] == '-' || buf[j] == ' ') {
			sep = buf[j] // the first gap decides the separator, and it must repeat
		}
		if g > 0 && sep != 0 {
			if j >= n || buf[j] != sep {
				return 0, false
			}
			j++
		}
		for k := 0; k < size; k++ {
			if j >= n || !isDigit(buf[j]) {
				return 0, false
			}
			j++
		}
	}
	if j < n && isDigit(buf[j]) { // (?![0-9])
		return 0, false
	}
	return j, true
}

func luhn(d []byte) bool {
	sum, alt := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

func brand(d []byte) string {
	switch d[0] {
	case '3':
		return "AMEX"
	case '4':
		return "VISA"
	}
	return "MASTERCARD"
}

// mask keeps separators and shows the last 4 digits (and the BIN when keepBin).
func mask(raw []byte, nd int, keepBin bool) string {
	out := make([]byte, len(raw))
	seen := 0
	for i, c := range raw {
		if isDigit(c) {
			seen++
			if seen > nd-4 || (keepBin && seen <= 6) {
				out[i] = c
			} else {
				out[i] = 'X'
			}
		} else {
			out[i] = c
		}
	}
	return string(out)
}

// fileCtx accumulates the findings for one file. Full PANs only live here and are
// discarded when the file is finished.
type fileCtx struct {
	sc     *scanConfig
	total  int
	unique map[string]struct{}
	shown  []Finding
}

func newFileCtx(sc *scanConfig) *fileCtx {
	return &fileCtx{sc: sc, unique: make(map[string]struct{})}
}

func (fc *fileCtx) add(prefix string, line int, raw []byte) {
	var dbuf [19]byte
	d := dbuf[:0]
	for _, c := range raw {
		if isDigit(c) {
			d = append(d, c)
		}
	}
	if !luhn(d) {
		return
	}
	fc.total++
	fc.unique[string(d)] = struct{}{}
	if fc.sc.maxPans == 0 || len(fc.shown) < fc.sc.maxPans {
		loc := "line " + strconv.Itoa(line)
		if prefix != "" {
			loc = prefix + " " + loc
		}
		fc.shown = append(fc.shown, Finding{Location: loc, Brand: brand(d), Masked: mask(raw, len(d), fc.sc.showBin)})
	}
}

const (
	chunkSize = 256 << 10
	// Margin kept at the end of each block: a PAN takes at most 19 bytes, so with 32 a
	// number is never split between two blocks and the next-character check is never lost.
	carryBytes = 32
)

// scanStream reads r in blocks (constant memory, even for a file that is one huge line)
// and records every match with its line number.
func scanStream(ctx context.Context, r io.Reader, prefix string, fc *fileCtx) error {
	buf := make([]byte, 0, chunkSize+carryBytes)
	line := 1
	prevDigit := false
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, rerr := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		final := rerr != nil
		limit := len(buf)
		if !final {
			limit -= carryBytes
			if limit <= 0 {
				continue
			}
		}
		i := 0
		for i < limit {
			c := buf[i]
			if c == '\n' {
				line++
				prevDigit = false
				i++
				continue
			}
			if isDigit(c) {
				if !prevDigit {
					if end, ok := matchAt(buf, i); ok {
						fc.add(prefix, line, buf[i:end])
						i = end
						prevDigit = true
						continue
					}
				}
				prevDigit = true
			} else {
				prevDigit = false
			}
			i++
		}
		if final {
			if rerr == io.EOF {
				return nil
			}
			return rerr
		}
		buf = buf[:copy(buf, buf[i:])]
	}
}

// utf16Reader converts UTF-16 (LE/BE) to bytes: ASCII as is, everything else as '?'.
// That's enough to find digits and keep line breaks.
type utf16Reader struct {
	r  *bufio.Reader
	be bool
}

func (u *utf16Reader) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		b0, err := u.r.ReadByte()
		if err == nil {
			var b1 byte
			b1, err = u.r.ReadByte()
			if err == nil {
				unit := uint16(b0) | uint16(b1)<<8
				if u.be {
					unit = uint16(b1) | uint16(b0)<<8
				}
				if unit < 0x80 {
					p[n] = byte(unit)
				} else {
					p[n] = '?'
				}
				n++
				continue
			}
		}
		if n > 0 {
			return n, nil
		}
		return 0, err
	}
	return n, nil
}

// nulDropReader removes NUL bytes, which turns UTF-16LE digits into ASCII
// (equivalent to `tr -d '\0'` in the Bash version).
type nulDropReader struct{ r io.Reader }

func (z *nulDropReader) Read(p []byte) (int, error) {
	for {
		n, err := z.r.Read(p)
		w := 0
		for _, c := range p[:n] {
			if c != 0 {
				p[w] = c
				w++
			}
		}
		if w > 0 || err != nil {
			return w, err
		}
	}
}

// xmlTextReader turns Office XML into text while streaming: the end of a paragraph,
// cell or row becomes a line break and every other tag is removed (this rejoins the
// "runs" Word sometimes splits a number into).
type xmlTextReader struct {
	r     *bufio.Reader
	inTag bool
	tag   []byte
	last  byte
}

func newXMLText(r io.Reader) *xmlTextReader {
	return &xmlTextReader{r: bufio.NewReaderSize(r, 64<<10), tag: make([]byte, 0, 64)}
}

var (
	closeBreak = map[string]bool{"w:p": true, "a:p": true, "si": true, "c": true, "row": true, "w:tc": true}
	selfBreak  = map[string]bool{"w:tab": true, "w:br": true, "w:cr": true}
)

func isBreakTag(tag []byte, last byte) bool {
	if len(tag) == 0 {
		return false
	}
	if tag[0] == '/' {
		return closeBreak[string(bytes.TrimSpace(tag[1:]))]
	}
	if last != '/' {
		return false
	}
	end := 0
	for end < len(tag) && tag[end] != ' ' && tag[end] != '/' && tag[end] != '\t' && tag[end] != '\n' && tag[end] != '\r' {
		end++
	}
	return selfBreak[string(tag[:end])]
}

func (x *xmlTextReader) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		c, err := x.r.ReadByte()
		if err != nil {
			if n > 0 {
				return n, nil
			}
			return 0, err
		}
		if x.inTag {
			if c == '>' {
				x.inTag = false
				if isBreakTag(x.tag, x.last) {
					p[n] = '\n'
					n++
				}
				x.tag = x.tag[:0]
			} else {
				if len(x.tag) < cap(x.tag) {
					x.tag = append(x.tag, c)
				}
				x.last = c
			}
			continue
		}
		if c == '<' {
			x.inTag = true
			x.last = 0
			continue
		}
		p[n] = c
		n++
	}
	return n, nil
}

var (
	ooxmlExt  = map[string]bool{".docx": true, ".docm": true, ".dotx": true, ".xlsx": true, ".xlsm": true, ".xltx": true, ".pptx": true, ".pptm": true}
	legacyExt = map[string]bool{".doc": true, ".xls": true, ".ppt": true}
)

func scanText(ctx context.Context, path string, fc *fileCtx) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 64<<10)
	if bom, _ := br.Peek(2); len(bom) == 2 && ((bom[0] == 0xFF && bom[1] == 0xFE) || (bom[0] == 0xFE && bom[1] == 0xFF)) {
		be := bom[0] == 0xFE
		_, _ = br.Discard(2)
		return scanStream(ctx, &utf16Reader{r: br, be: be}, "UTF-16", fc)
	}
	return scanStream(ctx, br, "", fc)
}

func scanLegacy(ctx context.Context, path string, fc *fileCtx) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return scanStream(ctx, &nulDropReader{r: bufio.NewReaderSize(f, 64<<10)}, "binary", fc)
}

func scanOOXML(ctx context.Context, path string, fc *fileCtx, maxZip int64) error {
	zr, err := zip.OpenReader(path)
	if err != nil {
		if errors.Is(err, zip.ErrFormat) || errors.Is(err, zip.ErrAlgorithm) || errors.Is(err, io.ErrUnexpectedEOF) {
			return reasonErr("Not a valid Office/ZIP document")
		}
		return err
	}
	defer zr.Close()

	var parts []*zip.File
	var total uint64
	for _, f := range zr.File {
		name := strings.ToLower(f.Name)
		if strings.HasSuffix(name, ".xml") && !strings.Contains(name, "_rels/") {
			parts = append(parts, f)
			total += f.UncompressedSize64
		}
	}
	// archive/zip also checks while reading that the real size doesn't exceed the declared one.
	if total > uint64(maxZip) {
		return reasonErr(fmt.Sprintf("Uncompressed content (%d bytes) exceeds the limit (possible zip bomb)", total))
	}
	for _, f := range parts {
		rc, err := f.Open()
		if err != nil {
			return reasonErr("Damaged document (" + f.Name + ")")
		}
		err = scanStream(ctx, newXMLText(io.LimitReader(rc, maxZip)), f.Name, fc)
		rc.Close()
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return err
			}
			if errors.Is(err, zip.ErrFormat) || errors.Is(err, zip.ErrChecksum) || errors.Is(err, io.ErrUnexpectedEOF) {
				return reasonErr("Damaged document (" + f.Name + ")")
			}
			return err
		}
	}
	return nil
}

type job struct {
	path string
	size int64
}

type fileResult struct {
	Path        string
	Reason      string // non-empty = not scanned (or only partially scanned)
	Total       int
	Unique      int
	Shown       []Finding
	Scanned     bool
	Interrupted bool
}

func scanFile(ctx context.Context, j job, sc *scanConfig) fileResult {
	r := fileResult{Path: j.path}
	if ctx.Err() != nil {
		r.Interrupted = true
		return r
	}
	fc := newFileCtx(sc)
	var err error
	ext := strings.ToLower(filepath.Ext(j.path))
	switch {
	case ooxmlExt[ext]:
		err = scanOOXML(ctx, j.path, fc, sc.maxZip)
	case legacyExt[ext]:
		err = scanLegacy(ctx, j.path, fc)
	default:
		err = scanText(ctx, j.path, fc)
	}
	r.Total, r.Unique, r.Shown = fc.total, len(fc.unique), fc.shown
	fc.unique = nil
	if err != nil {
		if errors.Is(err, context.Canceled) {
			r.Interrupted = true
			return r
		}
		r.Reason = describeErr(err)
		return r // partial findings are still reported
	}
	r.Scanned = true
	return r
}

func describeErr(err error) string {
	var re reasonErr
	switch {
	case errors.As(err, &re):
		return string(re)
	case errors.Is(err, os.ErrPermission):
		return "Permission denied"
	case errors.Is(err, os.ErrNotExist):
		return "The file no longer exists"
	}
	return "Read error: " + err.Error()
}
