// Package xlsx writes Excel files, row by row, with the standard library alone. A cell is a number, a date or a text,
// never a formula.
package xlsx

import (
	"archive/zip"
	"bufio"
	"compress/flate"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Kind says what the cells of a column are. A cell that does not look like it stays a text.
type Kind int

const (
	Text Kind = iota
	Number
	Date // 2026-12-31, or a time such as 2026-12-31T23:59:59Z
	Auto // a number or a date, where a column has both
)

type Column struct {
	Name string
	Kind Kind
}

const (
	mostRows  = 1 << 20 // of a sheet, with the head
	mostChars = 32767   // of a cell, in the units of UTF-16
	cutMark   = " … [cut: too long for a cell of Excel]"
	sample    = 100 // rows that the widths are made for

	// The styles, in the order of styles.xml.
	bold     = 1
	day      = 2
	moment   = 3
	asText   = 4
	mostWide = 60
)

// Writer writes one file. Close finishes it.
type Writer struct {
	zip    *zip.Writer
	sheets []sheet
	taken  map[string]bool
	err    error
	most   int // rows of a sheet, less in a test

	title string
	cols  []Column
	held  [][]string // until the widths are known
	out   *bufio.Writer
	rows  int // of the sheet that is being written, with the head
	part  int
	open  bool
}

type sheet struct {
	name string
	area string // of the filter
}

func New(w io.Writer) *Writer {
	z := zip.NewWriter(w)
	z.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) { return flate.NewWriter(out, flate.BestSpeed) })
	return &Writer{zip: z, taken: map[string]bool{}, most: mostRows}
}

// Sheet begins a sheet with its head. The one before is finished.
func (w *Writer) Sheet(name string, cols []Column) {
	w.finish()
	w.title, w.cols, w.part, w.open = name, cols, 1, true
}

// Row adds a row to the sheet. When the sheet is full, another one with the same head begins.
func (w *Writer) Row(cells []string) error {
	if w.out == nil {
		if w.held = append(w.held, cells); len(w.held) >= min(sample, w.most-1) {
			w.begin()
		}
		return w.err
	}
	if w.rows >= w.most {
		w.end()
		w.part++
		w.begin()
	}
	w.row(cells)
	return w.err
}

// Close finishes the file.
func (w *Writer) Close() error {
	w.finish()
	if len(w.sheets) == 0 {
		w.Sheet("Sheet1", nil)
		w.finish()
	}
	w.book()
	if err := w.zip.Close(); w.err == nil {
		w.err = err
	}
	return w.err
}

func (w *Writer) finish() {
	if !w.open {
		return
	}
	if w.out == nil {
		w.begin()
	}
	w.end()
	w.open = false
}

func (w *Writer) create(name string) *bufio.Writer {
	part, err := w.zip.Create(name)
	if err != nil {
		if w.err == nil {
			w.err = err
		}
		part = io.Discard
	}
	return bufio.NewWriterSize(part, 32<<10)
}

func (w *Writer) flush(out *bufio.Writer) {
	if err := out.Flush(); w.err == nil {
		w.err = err
	}
}

const (
	head  = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\n"
	main  = ` xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"`
	links = ` xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"`
	rels  = `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`
	rel   = `http://schemas.openxmlformats.org/officeDocument/2006/relationships/`
	kind  = `application/vnd.openxmlformats-officedocument.spreadsheetml.`
)

// Type is what a browser is told about the file.
const Type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"

func (w *Writer) begin() {
	w.sheets = append(w.sheets, sheet{name: w.name()})
	w.out = w.create("xl/worksheets/sheet" + strconv.Itoa(len(w.sheets)) + ".xml")
	o := w.out
	o.WriteString(head + `<worksheet` + main + `><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/><selection pane="bottomLeft" activeCell="A2" sqref="A2"/></sheetView></sheetViews><sheetFormatPr defaultRowHeight="15"/>`)
	if len(w.cols) > 0 {
		o.WriteString("<cols>")
		for i, c := range w.cols {
			wide := utf8.RuneCountInString(c.Name) + 4 // the button of the filter
			for _, row := range w.held {
				if i < len(row) {
					wide = max(wide, utf8.RuneCountInString(row[i][:min(len(row[i]), 4*mostWide)])+2)
				}
			}
			n := strconv.Itoa(i + 1)
			o.WriteString(`<col min="` + n + `" max="` + n + `" width="` + strconv.Itoa(min(max(wide, 10), mostWide)) + `" customWidth="1"/>`)
		}
		o.WriteString("</cols>")
	}
	o.WriteString("<sheetData>")
	w.rows = 0
	names := make([]string, len(w.cols))
	for i, c := range w.cols {
		names[i] = c.Name
	}
	w.cells(names, true)
	held := w.held
	w.held = nil
	for _, row := range held {
		w.row(row)
	}
}

func (w *Writer) row(cells []string) { w.cells(cells, false) }

func (w *Writer) cells(cells []string, heading bool) {
	w.rows++
	o, r := w.out, strconv.Itoa(w.rows)
	o.WriteString(`<row r="` + r + `">`)
	for i, cell := range cells {
		if cell == "" {
			continue
		}
		o.WriteString(`<c r="`)
		o.WriteString(letters(i))
		o.WriteString(r)
		kind := Text
		if !heading && i < len(w.cols) {
			kind = w.cols[i].Kind
		}
		if (kind == Number || kind == Auto) && isNumber(cell) {
			o.WriteString(`"><v>` + cell + `</v></c>`)
			continue
		}
		if kind == Date || kind == Auto {
			if serial, style, ok := date(cell); ok {
				o.WriteString(`" s="` + strconv.Itoa(style) + `"><v>` + serial + `</v></c>`)
				continue
			}
		}
		switch {
		case heading:
			o.WriteString(`" s="` + strconv.Itoa(bold))
		case strings.IndexByte("=+-@", cell[0]) >= 0: // stays a text also when somebody edits the cell
			o.WriteString(`" s="` + strconv.Itoa(asText))
		}
		o.WriteString(`" t="inlineStr"><is><t xml:space="preserve">`)
		write(o, cell)
		o.WriteString(`</t></is></c>`)
	}
	if _, err := o.WriteString("</row>"); w.err == nil {
		w.err = err
	}
}

func (w *Writer) end() {
	area := "A1:" + letters(max(len(w.cols), 1)-1) + strconv.Itoa(w.rows)
	w.out.WriteString("</sheetData>")
	if len(w.cols) > 0 {
		w.out.WriteString(`<autoFilter ref="` + area + `"/>`)
		w.sheets[len(w.sheets)-1].area = "$A$1:$" + letters(len(w.cols)-1) + "$" + strconv.Itoa(w.rows)
	}
	w.out.WriteString("</worksheet>")
	w.flush(w.out)
	w.out = nil
}

// name makes a name that Excel takes: up to 31 characters, without some of them, and no second one like it.
func (w *Writer) name() string {
	base := strings.Map(func(r rune) rune {
		if r < 0x20 || strings.ContainsRune(`[]:*?/\'`, r) || r == 0xFFFE || r == 0xFFFF {
			return ' '
		}
		return r
	}, w.title)
	if base = strings.TrimSpace(base); base == "" || strings.EqualFold(base, "History") {
		base = "Sheet"
	}
	for n := w.part; ; n++ {
		end := ""
		if n > 1 {
			end = " (" + strconv.Itoa(n) + ")"
		}
		r := []rune(base)
		for len(string(r))+len(end) > 31 {
			r = r[:len(r)-1]
		}
		name := string(r) + end
		if !w.taken[strings.ToLower(name)] {
			w.taken[strings.ToLower(name)] = true
			return name
		}
	}
}

// book writes what holds the sheets together.
func (w *Writer) book() {
	part := func(name, text string) {
		o := w.create(name)
		o.WriteString(head + text)
		w.flush(o)
	}
	var types, book, names, ties strings.Builder
	for i, s := range w.sheets {
		n := strconv.Itoa(i + 1)
		types.WriteString(`<Override PartName="/xl/worksheets/sheet` + n + `.xml" ContentType="` + kind + `worksheet+xml"/>`)
		book.WriteString(`<sheet name="`)
		escape(&book, s.name)
		book.WriteString(`" sheetId="` + n + `" r:id="rId` + n + `"/>`)
		ties.WriteString(`<Relationship Id="rId` + n + `" Type="` + rel + `worksheet" Target="worksheets/sheet` + n + `.xml"/>`)
		if s.area != "" {
			names.WriteString(`<definedName name="_xlnm._FilterDatabase" localSheetId="` + strconv.Itoa(i) + `" hidden="1">'`)
			escape(&names, s.name)
			names.WriteString(`'!` + s.area + `</definedName>`)
		}
	}
	defined := ""
	if names.Len() > 0 {
		defined = "<definedNames>" + names.String() + "</definedNames>"
	}
	part("[Content_Types].xml", `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="`+kind+`sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="`+kind+`styles+xml"/>`+types.String()+`</Types>`)
	part("_rels/.rels", rels+`<Relationship Id="rId1" Type="`+rel+`officeDocument" Target="xl/workbook.xml"/></Relationships>`)
	part("xl/workbook.xml", `<workbook`+main+links+`><sheets>`+book.String()+`</sheets>`+defined+`</workbook>`)
	part("xl/_rels/workbook.xml.rels", rels+ties.String()+`<Relationship Id="rId`+strconv.Itoa(len(w.sheets)+1)+`" Type="`+rel+`styles" Target="styles.xml"/></Relationships>`)
	part("xl/styles.xml", `<styleSheet`+main+`><numFmts count="2"><numFmt numFmtId="164" formatCode="yyyy\-mm\-dd"/><numFmt numFmtId="165" formatCode="yyyy\-mm\-dd\ hh:mm:ss"/></numFmts><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="5"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/><xf numFmtId="164" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/><xf numFmtId="165" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" quotePrefix="1"/></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>`)
}

// letters names a column: A, B, up to Z, then AA.
func letters(i int) string {
	if i < 26 {
		return "ABCDEFGHIJKLMNOPQRSTUVWXYZ"[i : i+1]
	}
	return letters(i/26-1) + letters(i%26)
}

// isNumber tells whether Excel keeps a text as it is when it takes it for a number: no zeros in front, no more digits
// than it has.
func isNumber(s string) bool {
	s = strings.TrimPrefix(s, "-")
	whole, part, point := strings.Cut(s, ".")
	digits := func(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }
	return digits(whole) && (whole == "0" || whole[0] != '0') && (!point || digits(part)) && len(whole)+len(part) <= 15
}

var first = time.Date(1899, 12, 30, 0, 0, 0, 0, time.UTC).Unix()

// date gives a day or a time the way Excel counts it, in UTC.
func date(s string) (serial string, style int, ok bool) {
	if len(s) < 10 || s[4] != '-' {
		return "", 0, false
	}
	layout, style := time.DateOnly, day
	if len(s) > 10 {
		layout, style = time.RFC3339, moment
	}
	t, err := time.Parse(layout, s)
	if t = t.UTC(); err != nil || t.Year() < 1901 || t.Year() > 9999 { // before March 1900 Excel counts wrong
		return "", 0, false
	}
	return strconv.FormatFloat(float64(t.Unix()-first)/86400, 'f', -1, 64), style, true
}

// write writes the text of a cell, cut where Excel would refuse the file.
func write(o io.StringWriter, s string) {
	if len(s) > mostChars {
		units, fits := 0, 0
		for i, r := range s {
			if units <= mostChars-utf8.RuneCountInString(cutMark) {
				fits = i
			}
			if units++; r > 0xFFFF {
				units++
			}
		}
		if units > mostChars {
			s = s[:fits] + cutMark
		}
	}
	escape(o, s)
}

// escape writes text into XML. What XML does not allow is replaced, and what Excel would read as the code of a
// character, such as _x0041_, stays as it is.
func escape(o io.StringWriter, s string) {
	done := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		with := ""
		switch {
		case r == '&':
			with = "&amp;"
		case r == '<':
			with = "&lt;"
		case r == '>':
			with = "&gt;"
		case r == '"':
			with = "&quot;"
		case r == '\r':
			with = "&#13;"
		case r == '_' && coded(s[i:]):
			with = "_x005F_"
		case r < 0x20 && r != '\t' && r != '\n', r == 0xFFFE, r == 0xFFFF, r == utf8.RuneError && size == 1:
			with = "\uFFFD"
		}
		if with != "" {
			o.WriteString(s[done:i])
			o.WriteString(with)
			done = i + size
		}
		i += size
	}
	o.WriteString(s[done:])
}

func coded(s string) bool {
	return len(s) >= 7 && s[1] == 'x' && s[6] == '_' && strings.Trim(s[2:6], "0123456789abcdefABCDEF") == ""
}
