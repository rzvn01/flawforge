package app

import (
	"cmp"
	"net/url"
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/assets"
	"github.com/rzvn01/flawforge/internal/columns"
	"github.com/rzvn01/flawforge/internal/triage"
)

// OtherResult is something that a scanner found on a host and that is no vulnerability with an identifier. People only read
// it: there is no deadline and no decision for it, and it is there as long as the last report has it.
type OtherResult struct {
	Title    string       `json:"title"`
	Check    string       `json:"check" about:"What the scanner calls its check."`
	Severity triage.Level `json:"severity"`
	Scanner  string       `json:"scanner"`
	Host     string       `json:"host" about:"The ID of the host, image or app."`
	Name     string       `json:"name"`
	Where    string       `json:"where,omitempty" about:"A port or a file."`
	Scanned  string       `json:"scanned,omitempty"`
}

// Others lists them for the hosts that this world has, the most severe first.
func (w *World) Others(all []*assets.Asset) []OtherResult {
	out := []OtherResult{}
	for _, a := range all {
		n := w.Inv.Host(a.Host)
		if n < 0 {
			continue
		}
		for _, o := range a.Other {
			r := OtherResult{Title: o.Title, Check: o.Check, Severity: triage.Level(o.Severity), Scanner: a.Scanner, Host: w.Inv.Hosts[n].ID, Name: w.Inv.Hosts[n].Name, Where: o.Where}
			if !a.Scanned.IsZero() {
				r.Scanned = a.Scanned.UTC().Format(timeText)
			}
			out = append(out, r)
		}
	}
	slices.SortFunc(out, func(a, b OtherResult) int {
		return cmp.Or(rankOf(b.Severity)-rankOf(a.Severity), triage.CompareText(a.Title, b.Title), triage.CompareText(a.Name, b.Name), strings.Compare(a.Host, b.Host), strings.Compare(a.Scanner, b.Scanner), strings.Compare(a.Check, b.Check), triage.CompareNumeric(a.Where, b.Where))
	})
	return out
}

// OwnOthers are those of the hosts that this world has, which is a part of another one.
func (w *World) OwnOthers(all []OtherResult) []OtherResult {
	out := []OtherResult{}
	for _, r := range all {
		if w.Inv.Exactly(r.Host) >= 0 {
			out = append(out, r)
		}
	}
	return out
}

func rankOf(l triage.Level) int { return slices.Index(triage.Levels, l) }

func filterOthers(q url.Values, all []OtherResult) []OtherResult {
	search, host, scanner, levels := strings.ToLower(strings.TrimSpace(q.Get("q"))), q.Get("host"), q.Get("scanner"), levelsOf(q.Get("severity"))
	rows := []OtherResult{}
	for _, r := range all {
		if (host == "" || r.Host == host) && (scanner == "" || r.Scanner == scanner) && (len(levels) == 0 || slices.Contains(levels, r.Severity)) && contains(search, r.Title, r.Check, r.Name, r.Where, r.Scanner) {
			rows = append(rows, r)
		}
	}
	return orderBy(columns.Narrow(rows, columnsOf(q, "others"), otherSays), q, otherColumns)
}

func levelsOf(text string) (out []triage.Level) {
	for _, l := range triage.Levels {
		if slices.Contains(strings.Split(text, ","), strings.ToLower(string(l))) {
			out = append(out, l)
		}
	}
	return
}

// OtherList answers the list.
func OtherList(q url.Values, all []OtherResult) *List {
	rows := filterOthers(q, all)
	return &List{Total: len(rows), Items: boxed(pageOf(rows, q, false))}
}

// OtherTable is the list as rows of a spreadsheet.
func OtherTable(q url.Values, all []OtherResult) [][]string {
	out := [][]string{{"Result", "Check", "Severity", "Scanner", "Host", "Host ID", "Where", "Scanned"}}
	for _, r := range filterOthers(q, all) {
		out = append(out, []string{r.Title, r.Check, string(r.Severity), r.Scanner, r.Name, r.Host, r.Where, r.Scanned})
	}
	return out
}

// OtherValues lists what the rows say in a column.
func OtherValues(q url.Values, all []OtherResult, column string) []columns.Value {
	return columns.Values(filterOthers(ToChoose(q, "others", column), all), otherSays[column])
}

var otherSays = columns.Says[OtherResult]{
	"result":   func(r *OtherResult) string { return r.Title },
	"severity": func(r *OtherResult) string { return string(r.Severity) },
	"scanner":  func(r *OtherResult) string { return r.Scanner },
	"host":     func(r *OtherResult) string { return r.Name },
	"where":    func(r *OtherResult) string { return r.Where },
}

var otherColumns = map[string]column[OtherResult]{
	"result":   byText(func(r *OtherResult) string { return r.Title }),
	"severity": byNumber(func(r *OtherResult) int { return rankOf(r.Severity) }),
	"scanner":  byText(func(r *OtherResult) string { return r.Scanner }),
	"host":     byText(func(r *OtherResult) string { return r.Name }),
	"where":    byText(func(r *OtherResult) string { return r.Where }),
	"scanned":  byText(func(r *OtherResult) string { return r.Scanned }),
}
