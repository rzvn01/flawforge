package app

import (
	"cmp"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/columns"
	"github.com/rzvn01/flawforge/internal/triage"
)

// What the rows of the lists say in their columns, in the words of the pages, for the filters in the headings.

// columnsIn are the filters of an address. What they may be is checked before a list is asked for.
func columnsIn(q url.Values) columns.Filters { return columnsOf(q, q.Get("kind")) }

func columnsOf(q url.Values, kind string) columns.Filters {
	text := q.Get("columns")
	if text == "" {
		return nil
	}
	f, err := columns.Read(text, ColumnNames(kind))
	if err != nil { // then nothing fits, and not everything
		return columns.Filters{"": {}}
	}
	return f
}

// ColumnNames are the columns that can be filtered in a list, by its kind.
func ColumnNames(kind string) []string {
	switch kind {
	case "assets":
		return sortedKeys(hostSays)
	case "packages":
		return sortedKeys(packageSays)
	case "sca":
		return sortedKeys(checkSays)
	case "others":
		return sortedKeys(otherSays)
	case "tickets":
		return sortedKeys(ticketSays)
	case "mine", "expiring", "waiting", "events", "rules":
		return sortedKeys(decisionSays)
	}
	return cveColumns
}

// ColumnValues lists what the rows of a list say in a column, in its order. The other filters count.
func (w *World) ColumnValues(q url.Values, u *User, column string) ([]columns.Value, error) {
	q = ToChoose(q, q.Get("kind"), column)
	search := strings.ToLower(strings.TrimSpace(q.Get("q")))
	switch q.Get("kind") {
	case "assets":
		return columns.Values(w.hosts(q, u, search), hostSays[column]), nil
	case "packages":
		return columns.Values(w.packageList(q, search), packageSays[column]), nil
	case "mine", "expiring", "waiting", "events", "rules":
		return columns.Values(w.decisions(q, u, search), decisionSays[column]), nil
	}
	f, err := w.newFilter(q, u, search)
	if err != nil {
		return nil, err
	}
	return columns.Values(w.rowsFor(f, q), f.says()[column]), nil
}

// ToChoose is the address with which the values of a column are listed, the smallest first.
func ToChoose(q url.Values, kind, column string) url.Values {
	out := url.Values{}
	for name, values := range q {
		out[name] = values
	}
	out.Set("columns", columnsOf(q, kind).ToChoose(column).String())
	out.Set("sort", column)
	out.Set("direction", "asc")
	return out
}

// ColumnValues does it for the failed checks.
func (c *Checks) ColumnValues(q url.Values, column string) []columns.Value {
	return columns.Values(c.filter(ToChoose(q, "sca", column)), checkSays[column])
}

// TicketValues does it for the tickets.
func TicketValues(q url.Values, all []TicketRow, column string) []columns.Value {
	return columns.Values(filterTickets(ToChoose(q, "tickets", column), all), ticketSays[column])
}

// pageDay is a day as the pages write it: 2 Jan 2027.
func pageDay(day string) string {
	if t, err := time.Parse(time.DateOnly, day[:min(len(day), 10)]); err == nil {
		return t.Format("2 Jan 2006")
	}
	return ""
}

// ofHost is a figure of a host: without findings the page has a dash.
func ofHost(get func(*HostRow) int) func(*HostRow) string {
	return func(h *HostRow) string {
		if h.Total == 0 {
			return ""
		}
		return thousands(get(h))
	}
}

var hostSays = columns.Says[HostRow]{
	"name":     func(h *HostRow) string { return h.Name },
	"group":    func(h *HostRow) string { return h.Group },
	"os":       func(h *HostRow) string { return h.OS },
	"kind":     func(h *HostRow) string { return kindOf(&h.Host) },
	"reported": func(h *HostRow) string { return pageDay(value(h.Reported)) },
	"team":     func(h *HostRow) string { return cmp.Or(value(h.Team), "None") },
	"agent":    func(h *HostRow) string { return triage.Word(value(h.Agent).Status) },
	"seen":     func(h *HostRow) string { return pageDay(value(h.Agent).LastSeen) },
	"scanner":  func(h *HostRow) string { return strings.Join(h.Scanners, ", ") },
	"total": func(h *HostRow) string {
		switch {
		case h.Total > 0:
			return thousands(h.Total)
		case h.HadFindings || h.Reported != nil:
			return "No open findings"
		case h.NoPrograms:
			return "Not checked"
		}
		return "No data"
	},
	"critical":   ofHost(func(h *HostRow) int { return h.Critical }),
	"pending":    ofHost(func(h *HostRow) int { return h.Pending }),
	"overdue":    ofHost(func(h *HostRow) int { return h.Overdue }),
	"unreported": func(h *HostRow) string { return thousands(h.Lost) },
	"restart":    func(h *HostRow) string { return thousands(h.Restart) },
}

// severityText is the severity as the pages write it.
func severityText(code int) string {
	word := string(triage.Levels[code>>7])
	return strings.ToUpper(word[:1]) + word[1:]
}

func figureOf[T any](get func(*T) int) func(*T) string {
	return func(x *T) string { return thousands(get(x)) }
}

var packageSays = columns.Says[*Package]{
	"pkg":     func(p **Package) string { return (*p).Pkg },
	"scanner": func(p **Package) string { return strings.Join((*p).Scanners, ", ") },
	"version": func(p **Package) string { // of several systems all of them: the page shows the first or says "depends"
		var out []string
		for _, os := range sortedKeys((*p).FixVersions) {
			if v := (*p).FixVersions[os]; v != "" && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
		return cmp.Or(strings.Join(out, ", "), "Unknown")
	},
	"severity": func(p **Package) string { return severityText((*p).Top) },
	"cves":     figureOf(func(p **Package) int { return (*p).CVEs }),
	"hosts":    figureOf(func(p **Package) int { return (*p).Hosts }),
	"pending":  figureOf(func(p **Package) int { return (*p).Pending }),
	"critical": figureOf(func(p **Package) int { return (*p).Critical }),
	"kev":      figureOf(func(p **Package) int { return (*p).KEV }),
	"overdue":  figureOf(func(p **Package) int { return (*p).Overdue }),
	"due":      func(p **Package) string { return pageDay(value((*p).Due)) },
}

var checkSays = columns.Says[*CheckRow]{
	"check":      func(c **CheckRow) string { return (*c).Title },
	"policy":     func(c **CheckRow) string { return (*c).PolicyName },
	"failing":    figureOf(func(c **CheckRow) int { return (*c).Hosts }),
	"compliance": func(c **CheckRow) string { return strings.Join((*c).Compliance, ", ") },
}

var ticketSays = columns.Says[TicketRow]{
	"ticket": func(t *TicketRow) string { return t.Number },
	"cve":    func(t *TicketRow) string { return cmp.Or(t.CVE, t.Pkg) },
	"title":  func(t *TicketRow) string { return t.Title },
	"state": func(t *TicketRow) string {
		at := cmp.Or(t.In, "the ticket system")
		switch t.State {
		case "closed":
			return "Closed in " + at
		case "gone":
			return "Not in " + at + " any more"
		case "unsure":
			return "Not known yet whether " + at + " has it"
		case "lost":
			return "Did not arrive in " + at
		case "open":
			return cmp.Or(t.Word, "Open")
		}
		return "Not known"
	},
	"team":    func(t *TicketRow) string { return t.TeamName },
	"created": func(t *TicketRow) string { return pageDay(t.At) },
	"by":      func(t *TicketRow) string { return cmp.Or(t.Name, t.Actor) },
	"left":    figureOf(func(t *TicketRow) int { return t.Left }),
}

var decisionSays = columns.Says[Decision]{
	"cve": func(d *Decision) string {
		if d.Many != nil {
			return several(d.Many.Findings, "finding")
		}
		return d.CVE
	},
	"scope": func(d *Decision) string {
		switch {
		case d.Value == "*":
			return "Everything"
		case len(d.HostNames) > 0:
			return strings.Join(d.HostNames, ", ")
		}
		return cmp.Or(d.Label, d.Value)
	},
	"state": func(d *Decision) string { return d.State.Shown() },
	"note":  func(d *Decision) string { return d.Reason },
	"owner": func(d *Decision) string { return d.Owner },
	"saved": func(d *Decision) string { return cmp.Or(d.Name, d.Actor) },
	"hosts": func(d *Decision) string {
		if d.Covered == nil {
			return ""
		}
		return thousands(*d.Covered)
	},
	"due": func(d *Decision) string { return pageDay(value(d.Due)) },
	"expires": func(d *Decision) string {
		return cmp.Or(pageDay(d.Expires), "No end date")
	},
}

var cveColumns = []string{"critical", "due", "epss", "high", "hosts", "id", "low", "medium", "pkg", "scanner", "score", "severity", "unknown"}

// says is what the rows of vulnerabilities say, for the findings that the filters let through.
func (f *filter) says() columns.Says[triage.Row] {
	w := f.w
	at := func(level int) func(*triage.Row) string {
		return func(r *triage.Row) string {
			n := 0
			f.each(r.CVE, func(_ int, x finding) {
				if x.level == level {
					n++
				}
			})
			return thousands(n)
		}
	}
	return columns.Says[triage.Row]{
		"id":  func(r *triage.Row) string { return w.Inv.CVEs[r.CVE].ID },
		"pkg": func(r *triage.Row) string { return f.listedUnder(r.CVE) },
		"scanner": func(r *triage.Row) string {
			seen := uint8(0)
			f.each(r.CVE, func(p int, _ finding) { seen |= w.Inv.Of(p) })
			return strings.Join(w.Inv.Names(seen), ", ")
		},
		"severity": func(r *triage.Row) string { return severityText(r.Top) },
		"score": func(r *triage.Row) string {
			if r.Top&127 == 0 {
				return ""
			}
			return strconv.FormatFloat(float64(r.Top&127-1)/10, 'f', 1, 64)
		},
		"hosts": func(r *triage.Row) string { return thousands(r.Total) },
		"epss": func(r *triage.Row) string {
			p, ok := w.Chance[w.Inv.CVEs[r.CVE].ID]
			if !ok {
				return ""
			}
			score, digits := p.unpack().Score, 0
			if score < 0.1 {
				digits = 1
			}
			return strconv.FormatFloat(score*100, 'f', digits, 64) + "%"
		},
		"due":     func(r *triage.Row) string { return pageDay(value(dueDay(r.Due))) },
		"unknown": at(0), "low": at(1), "medium": at(2), "high": at(3), "critical": at(4),
	}
}
