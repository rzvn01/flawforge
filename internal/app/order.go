package app

import (
	"cmp"
	"net/url"
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Sorting the lists by a column. Rows that say nothing there come last in both directions, and rows that say the same stay
// in the usual order of their list.

// column compares two rows by one column; dir is 1 for the smallest first and -1 for the largest.
type column[T any] func(a, b *T, dir int) int

func byText[T any](get func(*T) string) column[T] {
	return func(a, b *T, dir int) int {
		x, y := get(a), get(b)
		if x == "" || y == "" {
			return cmp.Compare(btoi(x == ""), btoi(y == ""))
		}
		return dir * triage.CompareNumeric(strings.ToLower(x), strings.ToLower(y))
	}
}

func byNumber[T any](get func(*T) int) column[T] {
	return func(a, b *T, dir int) int { return dir * cmp.Compare(get(a), get(b)) }
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// orderBy sorts rows by the column that a query asks for. The rows may belong to somebody else, so it returns a copy then.
func orderBy[T any](rows []T, q url.Values, columns map[string]column[T]) []T {
	by := columns[q.Get("sort")]
	if by == nil {
		return rows
	}
	rows = slices.Clone(rows)
	dir := direction(q)
	slices.SortStableFunc(rows, func(a, b T) int { return by(&a, &b, dir) })
	return rows
}

var ticketColumns = map[string]column[TicketRow]{
	"ticket":  byText(func(t *TicketRow) string { return t.Number }),
	"cve":     byText(func(t *TicketRow) string { return cmp.Or(t.CVE, t.Pkg) }),
	"title":   byText(func(t *TicketRow) string { return t.Title }),
	"state":   byText(func(t *TicketRow) string { return cmp.Or(t.Word, t.State) }),
	"team":    byText(func(t *TicketRow) string { return t.TeamName }),
	"created": byText(func(t *TicketRow) string { return t.At }),
	"by":      byText(func(t *TicketRow) string { return cmp.Or(t.Name, t.Actor) }),
	"left":    byNumber(func(t *TicketRow) int { return t.Left }),
}

var checkColumns = map[string]column[*CheckRow]{
	"check":      byText(func(c **CheckRow) string { return (*c).Title }),
	"policy":     byText(func(c **CheckRow) string { return (*c).PolicyName }),
	"failing":    byNumber(func(c **CheckRow) int { return (*c).Hosts }),
	"compliance": byText(func(c **CheckRow) string { return strings.Join((*c).Compliance, ", ") }),
}

var decisionColumns = map[string]column[Decision]{
	"cve": byText(func(d *Decision) string { return d.CVE }),
	"scope": byText(func(d *Decision) string { // as the page says it: a host, a group, or how many hosts
		if d.Label == "" && d.Scope == "selection" {
			return number(value(d.Covered)) + " of " + number(value(d.Count))
		}
		return cmp.Or(d.Label, d.Value, d.Scope)
	}),
	"state":   byText(func(d *Decision) string { return string(d.State) }),
	"note":    byText(func(d *Decision) string { return d.Reason }),
	"owner":   byText(func(d *Decision) string { return d.Owner }),
	"saved":   byText(func(d *Decision) string { return cmp.Or(d.Name, d.Actor) }),
	"hosts":   byNumber(func(d *Decision) int { return value(d.Covered) }),
	"due":     byText(func(d *Decision) string { return value(d.Due) }),
	"expires": byText(func(d *Decision) string { return d.Expires }),
}
