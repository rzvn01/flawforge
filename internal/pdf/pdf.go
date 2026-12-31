// Package pdf writes simple PDF files of text, lines and tables, on A4, with the standard fonts. The same input gives
// the same bytes.
package pdf

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	pageWidth, pageHeight = 595, 842
	margin                = 42
	// Width is what a line of text or a table can take.
	Width  = pageWidth - 2*margin
	bottom = margin + 22 // above the page number
	// A longer text is cut, and says so.
	longest = 2000
	cut     = " [cut here, the Excel file has all of it]"

	regular, bold = 0, 1
)

// Column is one column of a table.
type Column struct {
	Name  string
	Width float64
	Right bool // for numbers
}

// Document is a file that is being written.
type Document struct {
	title string
	pages []*bytes.Buffer
	y     float64         // where the next line goes on the last page
	lost  map[string]bool // words with characters that the fonts do not have
}

// New begins a document with one page. The title is also its heading.
func New(title string) *Document {
	d := &Document{title: title, lost: map[string]bool{}}
	d.newPage()
	d.paragraph(title, bold, 18, 0)
	return d
}

func (d *Document) newPage() {
	d.pages = append(d.pages, &bytes.Buffer{})
	d.y = pageHeight - margin
}

// room begins a new page when there is not this much left on the last one.
func (d *Document) room(height float64) bool {
	if d.y-height >= bottom {
		return false
	}
	d.newPage()
	return true
}

// convert encodes a text and notes what could not be written.
func (d *Document) convert(text string) []byte {
	if len(text) > longest {
		n := longest
		for n > 0 && !utf8.RuneStart(text[n]) {
			n-- // not in the middle of a character
		}
		text = text[:n] + cut
	}
	for _, word := range strings.Fields(text) {
		if _, lost := encode(word); lost {
			d.lost[strings.TrimFunc(word, func(r rune) bool { return r < 128 && unicode.IsPunct(r) })] = true
		}
	}
	out, _ := encode(text)
	return out
}

func measure(text []byte, font int, size float64) float64 {
	n := 0
	for _, b := range text {
		n += width(font, b)
	}
	return float64(n) * size / 1000
}

// wrap breaks a text into lines of a width, at spaces, and inside a word that is wider than a line.
func wrap(text []byte, font int, size, max float64) (lines [][]byte) {
	var line []byte
	for _, word := range bytes.Split(text, []byte(" ")) {
		if len(word) == 0 {
			continue
		}
		if len(line) > 0 {
			if with := append(append(bytes.Clone(line), ' '), word...); measure(with, font, size) <= max {
				line = with
				continue
			}
			lines, line = append(lines, line), nil
		}
		for measure(word, font, size) > max && len(word) > 1 {
			n := 1
			for n < len(word) && measure(word[:n+1], font, size) <= max {
				n++
			}
			lines, word = append(lines, word[:n]), word[n:]
		}
		line = word
	}
	if len(line) > 0 {
		lines = append(lines, line)
	}
	return lines
}

// escape writes a string of PDF.
func escape(text []byte) string {
	var out strings.Builder
	out.WriteByte('(')
	for _, b := range text {
		switch {
		case b == '(' || b == ')' || b == '\\':
			out.WriteByte('\\')
			out.WriteByte(b)
		case b < 32 || b > 126:
			fmt.Fprintf(&out, "\\%03o", b)
		default:
			out.WriteByte(b)
		}
	}
	out.WriteByte(')')
	return out.String()
}

func write(page *bytes.Buffer, text []byte, font int, size, x, y float64) {
	fmt.Fprintf(page, "BT /F%d %g Tf %.2f %.2f Td %s Tj ET\n", font+1, size, x, y, escape(text))
}

func (d *Document) page() *bytes.Buffer { return d.pages[len(d.pages)-1] }

func (d *Document) paragraph(text string, font int, size, before float64) {
	d.y -= before
	for _, line := range wrap(d.convert(text), font, size, Width) {
		d.room(size * 1.35)
		d.y -= size * 1.35
		write(d.page(), line, font, size, margin, d.y+size*0.3)
	}
}

// Text adds a paragraph.
func (d *Document) Text(text string) { d.paragraph(text, regular, 10, 4) }

// Lead adds a paragraph that stands out.
func (d *Document) Lead(text string) { d.paragraph(text, bold, 12, 8) }

// Heading begins a part. It does not stay alone at the end of a page.
func (d *Document) Heading(text string) {
	d.room(90)
	d.paragraph(text, bold, 12, 14)
}

func (d *Document) rule(gray float64) {
	fmt.Fprintf(d.page(), "%g G 0.5 w %d %.2f m %d %.2f l S\n", gray, margin, d.y, pageWidth-margin, d.y)
}

// Table adds a table. Its head is there again on every page that it goes on to.
func (d *Document) Table(cols []Column, rows [][]string) {
	const size, line, pad = 9, 12, 4
	cells := func(row []string, font int) ([][][]byte, int) {
		out, most := make([][][]byte, len(cols)), 1
		for i := range cols {
			if i < len(row) {
				out[i] = wrap(d.convert(row[i]), font, size, cols[i].Width-2*pad)
				most = max(most, len(out[i]))
			}
		}
		return out, most
	}
	// draw writes the lines from and to of a row.
	draw := func(row [][][]byte, font, from, to int) {
		x := float64(margin)
		for i, col := range cols {
			for k := from; k < to && k < len(row[i]); k++ {
				at := x + pad
				if col.Right {
					at = x + col.Width - pad - measure(row[i][k], font, size)
				}
				write(d.page(), row[i][k], font, size, at, d.y-float64(k-from+1)*line+3)
			}
			x += col.Width
		}
		d.y -= float64(to-from)*line + 3
	}
	names := make([]string, len(cols))
	for i := range cols {
		names[i] = cols[i].Name
	}
	head, high := cells(names, bold)
	heading := func() {
		draw(head, bold, 0, high)
		d.rule(0)
	}
	d.y -= 4
	d.room(float64(high+2)*line + 6)
	heading()
	for _, row := range rows {
		out, most := cells(row, regular)
		// A row stays on one page when a page can take it.
		if whole := float64(most)*line + 3; whole < pageHeight/2 && d.room(whole) {
			heading()
		}
		for from := 0; from < most; {
			fit := int((d.y - bottom - 3) / line)
			if fit < 1 {
				d.newPage()
				heading()
				continue
			}
			to := min(most, from+fit)
			draw(out, regular, from, to)
			from = to
		}
		d.rule(0.8)
	}
}

// Bytes is the file. When characters were lost, its last page says so. It is called once, at the end.
func (d *Document) Bytes() []byte {
	if n := len(d.lost); n > 0 {
		names := fmt.Sprintf("%d names or words have", n)
		if n == 1 {
			names = "1 name or word has"
		}
		d.paragraph(names+` characters that the fonts of this PDF do not have. They are written as "?". The Excel file has them as they are.`, bold, 10, 14)
	}
	var out bytes.Buffer
	var at []int
	object := func(format string, args ...any) {
		at = append(at, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n", len(at))
		fmt.Fprintf(&out, format, args...)
		out.WriteString("\nendobj\n")
	}
	out.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	// 1 the catalog, 2 the list of pages, 3 and 4 the fonts, 5 the title, then each page and its content.
	const first = 6
	kids := make([]string, len(d.pages))
	for i := range d.pages {
		kids[i] = fmt.Sprintf("%d 0 R", first+2*i)
	}
	object("<< /Type /Catalog /Pages 2 0 R >>")
	object("<< /Type /Pages /Count %d /Kids [%s] >>", len(d.pages), strings.Join(kids, " "))
	object("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	object("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	title, _ := encode(d.title)
	object("<< /Title %s /Producer (FlawForge) >>", escape(title))
	for i, page := range d.pages {
		number := []byte(fmt.Sprintf("Page %d of %d", i+1, len(d.pages)))
		content := bytes.NewBuffer(bytes.Clone(page.Bytes()))
		write(content, number, regular, 8, pageWidth-margin-measure(number, regular, 8), margin)
		object("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>", pageWidth, pageHeight, first+2*i+1)
		object("<< /Length %d >>\nstream\n%sendstream", content.Len(), content.Bytes())
	}
	id := sha256.Sum256(out.Bytes())
	table := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(at)+1)
	for _, x := range at {
		fmt.Fprintf(&out, "%010d 00000 n \n", x)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R /Info 5 0 R /ID [<%x> <%x>] >>\nstartxref\n%d\n%%%%EOF\n", len(at)+1, id[:16], id[:16], table)
	return out.Bytes()
}
