package app

import (
	"bytes"
	"regexp"
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/triage"
	"github.com/rzvn01/flawforge/internal/xlsx"
)

// The columns of the lists that are numbers or dates, by their heads. All others are text, also IDs and versions. A cell
// with words in one of these, such as "no data", stays text too.
var columnKinds = func() map[string]xlsx.Kind {
	out := map[string]xlsx.Kind{}
	for _, name := range []string{"CVEs", "Critical awaiting review", "Awaiting review", "Past due", "Hosts", "Findings", "Known exploited CVEs", "Past due findings", "Hosts covered", "Past-due hosts", "In scope", "In scope awaiting review", "Images", "Apps", "CVSS", "EPSS", "EPSS percentile", "Overdue hosts", "Hosts without an update", "Hosts to correct", "Findings removed", "Critical removed", "Known exploited removed", "Past due removed", "Days to fix", "Hosts left", "Hosts when saved", "No."} {
		out[name] = xlsx.Number
	}
	for _, level := range triage.Levels {
		out[string(level)] = xlsx.Number
	}
	for _, name := range []string{"Last seen", "Saved at", "Expires", "Earliest due", "When", "Ends", "Day", "First seen", "Due", "Created", "State read", "Next window"} {
		out[name] = xlsx.Date
	}
	return out
}()

// Excel writes a list, its head in the first row, as a file of Excel with the same cells.
func Excel(name string, rows [][]string) ([]byte, error) {
	var out bytes.Buffer
	w := xlsx.New(&out)
	if len(rows) > 0 {
		cols := make([]xlsx.Column, len(rows[0]))
		for i, head := range rows[0] {
			cols[i] = xlsx.Column{Name: head, Kind: columnKinds[head]}
		}
		w.Sheet(name, cols)
		for _, row := range rows[1:] {
			if err := w.Row(row); err != nil {
				return nil, err
			}
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

var grouped = regexp.MustCompile(`^\d{1,3}(,\d{3})+$`)

// Excel writes the report as one file of Excel: a sheet for each part of its table, with the columns that the part
// fills, and one with the figures of each day.
func (m *Management) Excel() ([]byte, error) {
	table := m.Table()
	heads, rows := table[0], table[1:]
	var parts []string
	by := map[string][][]string{}
	for _, row := range rows {
		if by[row[0]] == nil {
			parts = append(parts, row[0])
		}
		by[row[0]] = append(by[row[0]], row)
	}
	var out bytes.Buffer
	w := xlsx.New(&out)
	for _, part := range parts {
		var shown []int
		var cols []xlsx.Column
		for i := 1; i < len(heads); i++ {
			if !slices.ContainsFunc(by[part], func(row []string) bool { return row[i] != "" }) {
				continue
			}
			kind := xlsx.Text
			switch heads[i] {
			case "Before", "After":
				kind = xlsx.Auto
			case "New", "Came back", "Fixed", "Other", "Hosts":
				kind = xlsx.Number
			}
			shown, cols = append(shown, i), append(cols, xlsx.Column{Name: heads[i], Kind: kind})
		}
		w.Sheet(part, cols)
		for _, row := range by[part] {
			cells := make([]string, len(shown))
			for k, i := range shown {
				cells[k] = row[i]
				if cols[k].Kind != xlsx.Text && grouped.MatchString(cells[k]) {
					cells[k] = strings.ReplaceAll(cells[k], ",", "")
				}
			}
			if err := w.Row(cells); err != nil {
				return nil, err
			}
		}
	}
	if len(m.Trend) > 0 {
		w.Sheet("By day", []xlsx.Column{{Name: "Day", Kind: xlsx.Date}, {Name: "Open", Kind: xlsx.Number}, {Name: "Past due", Kind: xlsx.Number}})
		for _, d := range m.Trend {
			if err := w.Row([]string{d.Day, number(d.Open), number(d.Overdue)}); err != nil {
				return nil, err
			}
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
