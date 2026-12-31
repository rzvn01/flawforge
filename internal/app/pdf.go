package app

import (
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/pdf"
)

// PDF writes the report as a PDF file: the rows of its table, a table for each part with the columns that the part
// fills. The figures of each day are only in the file of Excel.
func (m *Management) PDF() []byte {
	table := m.Table()
	heads, rows := table[0], table[1:]
	d := pdf.New("Vulnerability report")
	d.Text(m.Scope.Name + ", " + m.Period.First + " to " + m.Period.Last + ". Made on " + m.Made + ".")
	d.Lead(m.Sentence)
	var parts []string
	by := map[string][][]string{}
	for _, row := range rows {
		if row[0] == "Report" {
			switch row[1] {
			case "Counted more than once":
				// Cell 3 has the open findings on these images, cell 8 the number of the images.
				findings, images := " open findings on ", " images. "
				if row[3] == "1" {
					findings = " open finding on "
				}
				if row[8] == "1" {
					images = " image. "
				}
				d.Text(row[1] + ": " + row[3] + findings + row[8] + images + row[9])
			case "Old data":
				d.Text(row[1] + ": " + row[9])
			case "History begins":
				d.Text("The history begins on " + row[2] + ": what happened before that day is not known here.")
			}
			continue
		}
		if by[row[0]] == nil {
			parts = append(parts, row[0])
		}
		by[row[0]] = append(by[row[0]], row)
	}
	for _, part := range parts {
		var shown []int
		var cols []pdf.Column
		texts, left := 0, float64(pdf.Width)
		for i := 1; i < len(heads); i++ {
			if heads[i] != "Name" && !slices.ContainsFunc(by[part], func(row []string) bool { return row[i] != "" }) {
				continue
			}
			col := pdf.Column{Name: heads[i]}
			// Only a part with two dates has something before and after.
			if heads[i] == "After" && !slices.ContainsFunc(by[part], func(row []string) bool { return row[2] != "" }) {
				if col.Name = "Value"; part == endOfLife {
					col.Name = "Until"
				}
			}
			if heads[i] == "Name" || heads[i] == "Note" {
				texts++
			} else {
				col.Width, col.Right = 56, true
				left -= col.Width
			}
			shown, cols = append(shown, i), append(cols, col)
		}
		for k := range cols {
			switch {
			case cols[k].Width > 0:
			case texts == 1:
				cols[k].Width = left
			case cols[k].Name == "Name":
				cols[k].Width = left * 0.4
			default:
				cols[k].Width = left * 0.6
			}
		}
		cells := make([][]string, len(by[part]))
		for n, row := range by[part] {
			for _, i := range shown {
				cells[n] = append(cells[n], row[i])
			}
		}
		d.Heading(strings.TrimSpace(part))
		d.Table(cols, cells)
	}
	if len(m.Trend) > 0 {
		d.Text("The open and past-due findings of each day are in the Excel file of this report.")
	}
	return d.Bytes()
}
