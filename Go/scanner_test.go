package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
)

func scanString(t *testing.T, r io.Reader, prefix string, maxPans int) *fileCtx {
	t.Helper()
	fc := newFileCtx(&scanConfig{maxPans: maxPans})
	if err := scanStream(context.Background(), r, prefix, fc); err != nil {
		t.Fatal(err)
	}
	return fc
}

func TestDetection(t *testing.T) {
	cases := []struct {
		in    string
		want  []string // expected masked PANs (already Luhn-validated)
		brand string
	}{
		{"4111111111111111", []string{"XXXXXXXXXXXX1111"}, "VISA"},
		{"4111-1111-1111-1111", []string{"XXXX-XXXX-XXXX-1111"}, "VISA"},
		{"4111 1111 1111 1111", []string{"XXXX XXXX XXXX 1111"}, "VISA"},
		{"378282246310005", []string{"XXXXXXXXXXX0005"}, "AMEX"},
		{"3782 822463 10005", []string{"XXXX XXXXXX X0005"}, "AMEX"},
		{"3782-822463-10005", []string{"XXXX-XXXXXX-X0005"}, "AMEX"},
		{"5555555555554444", []string{"XXXXXXXXXXXX4444"}, "MASTERCARD"},
		{"2223003122003222", []string{"XXXXXXXXXXXX3222"}, "MASTERCARD"},
		{"2720990000000007", []string{"XXXXXXXXXXXX0007"}, "MASTERCARD"},
		{"card:4012888888881881;cvv", []string{"XXXXXXXXXXXX1881"}, "VISA"},
		{"4111-1111 1111-1111", nil, ""}, // mixed separators
		{"94111111111111111", nil, ""},   // inside a longer number
		{"41111111111111110", nil, ""},   // followed by a digit
		{"4111111111111112", nil, ""},    // fails Luhn
		{"6011111111111117", nil, ""},    // Discover: out of scope
		{"3530111333300000", nil, ""},    // JCB: used to be reported as AMEX
		{"5011111111111111", nil, ""},    // 50xx is not Mastercard
		{"2220990000000000", nil, ""},    // outside 2221-2720
		{"4111_1111_1111_1111", nil, ""}, // '_' is not a valid separator
		{"411111111111111", nil, ""},     // 15 digits with a VISA prefix
		{"4111111111111111 4111111111111111", []string{"XXXXXXXXXXXX1111", "XXXXXXXXXXXX1111"}, "VISA"},
	}
	for _, c := range cases {
		fc := scanString(t, strings.NewReader(c.in), "", 0)
		if len(fc.shown) != len(c.want) {
			t.Errorf("%q: expected %d PANs, got %d (%v)", c.in, len(c.want), len(fc.shown), fc.shown)
			continue
		}
		for i, f := range fc.shown {
			if f.Masked != c.want[i] || f.Brand != c.brand {
				t.Errorf("%q: got %s %s, expected %s %s", c.in, f.Brand, f.Masked, c.brand, c.want[i])
			}
		}
	}
}

func TestShowBin(t *testing.T) {
	fc := newFileCtx(&scanConfig{showBin: true})
	_ = scanStream(context.Background(), strings.NewReader("4111 1111 1111 1111"), "", fc)
	if fc.shown[0].Masked != "4111 11XX XXXX 1111" {
		t.Fatalf("BIN: %s", fc.shown[0].Masked)
	}
}

func TestLineNumbersAndLimit(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 30; i++ {
		b.WriteString("visa line 4012888888881881\n")
	}
	fc := scanString(t, strings.NewReader(b.String()), "", 5)
	if fc.total != 30 || len(fc.unique) != 1 || len(fc.shown) != 5 {
		t.Fatalf("total=%d unique=%d shown=%d", fc.total, len(fc.unique), len(fc.shown))
	}
	if fc.shown[4].Location != "line 5" {
		t.Fatalf("location: %s", fc.shown[4].Location)
	}
}

// A PAN that falls right on the boundary between two read blocks, 1-byte reads, and
// a single huge line with no line breaks.
func TestChunkBoundaries(t *testing.T) {
	for _, off := range []int{chunkSize - carryBytes - 10, chunkSize - carryBytes, chunkSize - 5, chunkSize, chunkSize + 3} {
		data := bytes.Repeat([]byte("a"), off)
		data = append(data, "4111 1111 1111 1111"...)
		data = append(data, bytes.Repeat([]byte("b"), 1000)...)
		data = append(data, " 5555555555554444"...)
		fc := scanString(t, bytes.NewReader(data), "", 0)
		if fc.total != 2 {
			t.Errorf("offset %d: expected 2 PANs, got %d", off, fc.total)
		}
	}
	// Digits before the boundary: no PAN must be detected "inside" a longer number.
	data := append(bytes.Repeat([]byte("a"), chunkSize-carryBytes-1), "94111111111111111"...)
	if fc := scanString(t, bytes.NewReader(data), "", 0); fc.total != 0 {
		t.Errorf("false positive at the boundary: %d", fc.total)
	}
	// 1-byte reads
	fc := scanString(t, iotest.OneByteReader(strings.NewReader("x\n4111111111111111\ny")), "", 0)
	if fc.total != 1 || fc.shown[0].Location != "line 2" {
		t.Errorf("OneByteReader: %+v", fc.shown)
	}
}

func TestXMLText(t *testing.T) {
	xml := `<?xml version="1.0"?><w:document><w:body><w:p><w:r><w:t>Tarjeta 4111 </w:t></w:r><w:r><w:t>1111 1111 1111</w:t></w:r></w:p>` +
		`<w:p><w:r><w:t>AMEX 378282246310005</w:t></w:r><w:br/><w:r><w:t>4012888888881881</w:t></w:r></w:p></w:body></w:document>`
	fc := scanString(t, newXMLText(strings.NewReader(xml)), "word/document.xml", 0)
	if fc.total != 3 {
		t.Fatalf("expected 3 PANs, got %d: %+v", fc.total, fc.shown)
	}
	if fc.shown[0].Location != "word/document.xml line 1" || fc.shown[2].Location != "word/document.xml line 3" {
		t.Fatalf("locations: %+v", fc.shown)
	}
	// Adjacent Excel cells must not be joined into a fake number
	cells := `<row><c><v>4111</v></c><c><v>111111111111</v></c></row>`
	if fc := scanString(t, newXMLText(strings.NewReader(cells)), "", 0); fc.total != 0 {
		t.Fatalf("cells joined: %+v", fc.shown)
	}
}

func TestUTF16AndNul(t *testing.T) {
	le := []byte{}
	for _, c := range []byte("x\r\npan: 5105105105105100\r\n") {
		le = append(le, c, 0)
	}
	fc := scanString(t, &utf16Reader{r: newBufReader(le)}, "UTF-16", 0)
	if fc.total != 1 || fc.shown[0].Location != "UTF-16 line 2" {
		t.Fatalf("UTF-16 LE: %+v", fc.shown)
	}
	be := []byte{}
	for _, c := range []byte("5105105105105100") {
		be = append(be, 0, c)
	}
	if fc := scanString(t, &utf16Reader{r: newBufReader(be), be: true}, "", 0); fc.total != 1 {
		t.Fatalf("UTF-16 BE: %d", fc.total)
	}
	if fc := scanString(t, &nulDropReader{r: bytes.NewReader(le)}, "", 0); fc.total != 1 {
		t.Fatalf("nulDrop: %d", fc.total)
	}
}

func TestClean(t *testing.T) {
	if got := clean("a\x1b[31mb\nc"); got != `a\x1b[31mb\x0ac` {
		t.Fatalf("clean: %q", got)
	}
	if csvSafe("=cmd") != "'=cmd" || csvSafe("/ruta") != "/ruta" {
		t.Fatal("csvSafe")
	}
}

func newBufReader(b []byte) *bufio.Reader { return bufio.NewReader(bytes.NewReader(b)) }

func TestResolveRoots(t *testing.T) {
	base := t.TempDir()
	mk := func(p string) string {
		full := filepath.Join(base, p)
		if err := os.MkdirAll(full, 0o700); err != nil {
			t.Fatal(err)
		}
		return full
	}
	a, ab, c, ex := mk("a"), mk("a/b"), mk("c"), mk("ex")
	req := splitList(" " + a + " ," + ab + "," + a + ",'" + c + "'," + ex + ",")
	roots, warns, err := resolveRoots(req, []string{ex})
	if err != nil {
		t.Fatal(err)
	}
	if len(roots) != 2 || roots[0] != a || roots[1] != c {
		t.Fatalf("roots: %v", roots)
	}
	if len(warns) != 2 {
		t.Fatalf("warnings: %v", warns)
	}
	if _, _, err := resolveRoots([]string{ex}, []string{ex}); err == nil {
		t.Fatal("expected an error when every path is excluded")
	}
	if _, _, err := resolveRoots([]string{filepath.Join(base, "missing")}, nil); err == nil {
		t.Fatal("expected an error for a missing path")
	}
}
