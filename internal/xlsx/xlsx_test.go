package xlsx

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// parts reads the file and checks that every part is XML that can be read.
func parts(t *testing.T, data []byte) map[string]string {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		text, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		for d := xml.NewDecoder(bytes.NewReader(text)); ; {
			if _, err := d.Token(); err == io.EOF {
				break
			} else if err != nil {
				t.Fatal(f.Name, err)
			}
		}
		out[f.Name] = string(text)
	}
	return out
}

var strange = []string{"=1+1", "+1", "-2+3", "@SUM(A1)", `=HYPERLINK("http://x","y")`, "Ünïcödé – ăîșț 漢字 😀", "a<b>&\"c'", "]]>", "_x0041_ stays", "two\r\nlines\tand a tab", "bell\x07 null\x00 bad\xff \uFFFF", " spaces ", strings.Repeat("x", 40000), strings.Repeat("😀", 20000), "007", "12345678901234567890", "CVE-2026-1", "1.10", "2026-13-45", "1899-01-01", "NaN", "1e5"}

func every(t *testing.T) []byte {
	var out bytes.Buffer
	w := New(&out)
	w.Sheet("Every [kind]: of/cell*?", []Column{{"Text", Text}, {"Number", Number}, {"Date", Date}, {"Auto", Auto}})
	for i, text := range strange {
		number, date := []string{"0", "-3.5", "0.00042", "1204", "no data"}[i%5], []string{"2026-12-25", "2026-12-25T13:14:15Z", "2026-12-25T13:14:15.250+02:00", "never"}[i%4]
		if err := w.Row([]string{text, number, date, []string{number, date}[i%2]}); err != nil {
			t.Fatal(err)
		}
	}
	w.Sheet("Empty", []Column{{"CVE", Text}, {"Hosts", Number}})
	w.Sheet("empty", []Column{{"CVE", Text}})
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestEveryKindOfCell(t *testing.T) {
	data := every(t)
	if to := os.Getenv("XLSX_OUT"); to != "" {
		if err := os.WriteFile(to, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p := parts(t, data)
	first := p["xl/worksheets/sheet1.xml"]
	for _, want := range []string{`<c r="A2" s="4" t="inlineStr"><is><t xml:space="preserve">=1+1<`, `<c r="B2"><v>0</v>`, `<c r="C2" s="2"><v>46381</v>`, `s="3"><v>46381.55`, "_x005F_x0041_ stays", "&#13;\nlines", "bell� null� bad� �", ">007<", ">12345678901234567890<", `<c r="C6" s="2">`, `<pane ySplit="1"`, `<autoFilter ref="A1:D23"/>`} {
		if !strings.Contains(first, want) {
			t.Error("not there:", want)
		}
	}
	if strings.Contains(first, "<f>") {
		t.Error("a formula")
	}
	for _, want := range []string{`name="Every  kind   of cell"`, `name="Empty"`, `name="empty (2)"`} {
		if !strings.Contains(p["xl/workbook.xml"], want) {
			t.Error("not there:", want, p["xl/workbook.xml"])
		}
	}
	var long struct {
		Rows []struct {
			Cells []struct {
				Text string `xml:"is>t"`
			} `xml:"c"`
		} `xml:"sheetData>row"`
	}
	if err := xml.Unmarshal([]byte(first), &long); err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{13, 14} {
		units := 0
		text := long.Rows[i].Cells[0].Text
		for _, r := range text {
			units += 1 + int(r>>16)
		}
		if units > mostChars || units < mostChars-2 || !strings.HasSuffix(text, cutMark) {
			t.Error("cut wrongly:", units)
		}
	}
}

func TestAFullSheetGoesOn(t *testing.T) {
	var out bytes.Buffer
	w := New(&out)
	w.most = 4 // the head and three rows
	w.Sheet(strings.Repeat("a", 31), []Column{{"N", Number}})
	for i := range 7 {
		if err := w.Row([]string{strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	p := parts(t, out.Bytes())
	if last := p["xl/worksheets/sheet3.xml"]; !strings.Contains(last, `<c r="A2"><v>6</v>`) || !strings.Contains(last, ">N<") || strings.Contains(last, `r="3"`) {
		t.Error(last)
	}
	if !strings.Contains(p["xl/workbook.xml"], strings.Repeat("a", 27)+" (3)") || p["xl/worksheets/sheet4.xml"] != "" {
		t.Error(p["xl/workbook.xml"])
	}
}

// XLSX_MILLION=file measures a long list: go test -run Million -v
func TestAMillionRows(t *testing.T) {
	to := os.Getenv("XLSX_MILLION")
	if to == "" {
		t.Skip("set XLSX_MILLION to a file")
	}
	f, err := os.Create(to)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	start, peak := time.Now(), uint64(0)
	var m runtime.MemStats
	w := New(f)
	w.Sheet("Findings", []Column{{"CVE", Text}, {"Host", Text}, {"Severity", Text}, {"CVSS", Number}, {"First seen", Date}, {"Package", Text}})
	const rows = 1_100_000
	for i := range rows {
		n := strconv.Itoa(i)
		if err := w.Row([]string{"CVE-2026-" + n, "host-" + n, "High", "7.5", "2026-12-25T13:14:15Z", "openssl 3.0.2-0ubuntu1.18"}); err != nil {
			t.Fatal(err)
		}
		if i%50_000 == 0 {
			runtime.ReadMemStats(&m)
			peak = max(peak, m.HeapAlloc)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	at, _ := f.Seek(0, io.SeekCurrent)
	t.Logf("%d rows in %s, heap at most %d MB, file %d MB", rows, time.Since(start), peak>>20, at>>20)
}
