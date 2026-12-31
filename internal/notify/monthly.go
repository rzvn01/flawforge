package notify

import (
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/foreign"
)

// Table is rows of cells under a head. Numbers begin in the second column. Mail shows it as a table; everything else has
// a line for each row.
type Table struct {
	Head []string
	Rows [][]string
}

// lines are the rows as text: "Critical: 480 on 31 Oct 2026, 440 on 30 Nov 2026, change -40".
func (t *Table) lines() (out []string) {
	if t == nil {
		return
	}
	for _, row := range t.Rows {
		var parts []string
		for i, cell := range row[1:] {
			switch head := t.Head[i+1]; {
			case cell == "":
			case head[0] >= '0' && head[0] <= '9': // a day
				parts = append(parts, cell+" on "+head)
			default:
				parts = append(parts, strings.ToLower(head)+" "+cell)
			}
		}
		out = append(out, row[0]+": "+strings.Join(parts, ", "))
	}
	return
}

// all are the lines of a section with those of its table.
func (s *Section) all() []string {
	if s.Table == nil {
		return s.Lines
	}
	return append(s.Table.lines(), s.Lines...)
}

// File goes along with a mail.
type File struct {
	Name, Type string
	Content    []byte
}

const (
	cell = `style="padding:5px 8px;border-bottom:1px solid #d8dee4;`
	// The lines of a table in a mail stay on one line each, as far as there is room.
	head = `<th align="%" ` + cell + `font-size:12px;color:#57606a;font-weight:600">`
	data = `<td align="%" ` + cell + `">`
)

func (t *Table) html(put func(...string)) {
	side := func(tag string, i int) string {
		if i == 0 {
			return strings.Replace(tag, "%", "left", 1)
		}
		return strings.Replace(tag, "%", "right", 1)
	}
	put(`<table cellspacing="0" cellpadding="0" style="border-collapse:collapse;width:100%;font-size:14px;margin:4px 0 8px"><tr>`)
	for i, text := range t.Head {
		put(side(head, i), forHTML.Replace(text), `</th>`)
	}
	put(`</tr>`)
	for _, row := range t.Rows {
		put(`<tr>`)
		for i, text := range row {
			put(side(data, i), fill(text, forHTML.Replace, mailName), `</td>`)
		}
		put(`</tr>`)
	}
	put(`</table>`)
}

// Figure is one number at both ends of a month, as text. Those that nobody recorded are empty.
type Figure struct{ Name, Then, Now, Change string }

// Cause is a package behind many of the changes, or an update to install.
type Cause struct {
	Pkg, Version       string
	Places             string
	Critical, Findings string
}

// Risk is an accepted one.
type Risk struct {
	CVE, Pkg, Severity, Hosts, Until string
	Exploited                        bool
}

// Monthly is the report for people who do not work with the app: a month compared with the one before.
type Monthly struct {
	Name, Month       string // the team; such as "November 2026"
	Link              string // to the same report in the app
	Sentence, Why     string
	Sources, Rules    []string
	ThenDay, NowDay   string
	Figures, Levels   []Figure
	Fixed, New, Steps []Cause
	FixedAll, NewAll  string
	Deadlines, Hosts  []string
	Risks             []Risk
	RiskCount         string // more than are listed
	Today             string // the day of the next steps
	Work, Late        string
	Files             []File
	Support           string // systems and programs without support, or soon
}

// Message writes it as a mail that says everything itself, because its readers may have no account.
func (r *Monthly) Message(origin string) *Message {
	m := &Message{Title: r.Name + ": vulnerability report for " + r.Month, Link: origin + r.Link, Sections: []Section{}, Wide: true}
	size, tooLarge := 0, false
	for _, f := range r.Files {
		if size += len(f.Content); size > largestFiles {
			tooLarge = true
			break
		}
		m.Files = append(m.Files, f)
	}
	add := func(s Section) {
		if len(s.Lines) > 0 || s.Table != nil && len(s.Table.Rows) > 0 {
			if s.Lines == nil {
				s.Lines = []string{}
			}
			m.Sections = append(m.Sections, s)
		}
	}
	notes := []string{}
	if r.Why != "" {
		notes = append(notes, "Open findings: "+foreign.Line(r.Why))
	}
	for _, text := range append(append([]string{}, r.Rules...), r.Sources...) {
		notes = append(notes, foreign.Line(text))
	}
	m.Sections = append(m.Sections, Section{Head: foreign.Line(r.Sentence), Lines: notes})
	figures := func(list []Figure) *Table {
		t := &Table{Head: []string{"", "Before", "Now", "Change"}}
		if r.ThenDay != "" && r.NowDay != "" {
			t.Head[1], t.Head[2] = day(r.ThenDay), day(r.NowDay)
		}
		for _, f := range list {
			t.Rows = append(t.Rows, []string{f.Name, f.Then, f.Now, f.Change})
		}
		return t
	}
	causes := func(list []Cause, version bool) *Table {
		t := &Table{Head: []string{"Package", "On", "Critical", "Findings"}}
		if version {
			t.Head = []string{"Update", "To at least", "On", "Critical", "Findings"}
		}
		for _, c := range list {
			row := []string{name(c.Pkg)}
			if version {
				row = append(row, name(c.Version))
			}
			t.Rows = append(t.Rows, append(row, c.Places, c.Critical, c.Findings))
		}
		return t
	}
	add(Section{Head: "Figures", Table: figures(r.Figures)})
	add(Section{Head: "Findings by severity", Table: figures(r.Levels)})
	add(Section{Head: "Fixed: " + r.FixedAll, Table: causes(r.Fixed, false)})
	add(Section{Head: "New: " + r.NewAll, Table: causes(r.New, false)})
	add(Section{Head: "Deadlines and hosts", Lines: append(append([]string{}, r.Deadlines...), r.Hosts...)})
	risks := &Table{Head: []string{"Accepted risk", "Severity", "Hosts", "Until"}}
	for _, x := range r.Risks {
		text := name(x.CVE) + " (" + name(x.Pkg) + ")"
		if x.Exploited {
			text += ", known exploited"
		}
		until := "no end date"
		if x.Until != "" {
			until = day(x.Until)
		}
		risks.Rows = append(risks.Rows, []string{text, x.Severity, x.Hosts, until})
	}
	accepted := Section{Head: "Accepted risks", Table: risks}
	if r.RiskCount != "" {
		accepted.Lines = []string{"And " + r.RiskCount + " more"}
	}
	add(accepted)
	next := Section{Head: "What to do next, as of " + day(r.Today), Table: causes(r.Steps, true)}
	for _, text := range []string{r.Work, r.Late, r.Support} {
		if text != "" {
			next.Lines = append(next.Lines, foreign.Line(text))
		}
	}
	add(next)
	if tooLarge {
		add(Section{Head: "The file with the figures", Link: m.Link, Lines: []string{"It is too large for a mail. The report in FlawForge has it, under Export"}})
	}
	return m
}

const (
	monthlyBlob = "monthly"
	// largestFiles is what may go along with one mail. Many servers refuse more than 10 MB, and base64 adds a third.
	largestFiles = 5_000_000
	// How long one replica has for all teams, and when a team whose mail failed gets another try.
	monthlyTries = time.Hour
	// A month without a report is worse than one that comes late.
	latestMonthly = 7 * 24 * time.Hour
)

// monthlySent says for which month the report went out, and which teams it did not reach.
type monthlySent struct {
	Month   string   `json:"month"` // in which it was due
	Missing []string `json:"missing,omitempty"`
}

// monthly sends the report about the last whole month, once to each team.
func (r *Round) monthly(ctx context.Context) error {
	due := MonthSlot(r.Plan.MonthDay, r.Plan.Hour, r.Now)
	if r.Now.Sub(due) > latestMonthly {
		return nil
	}
	var done monthlySent
	saved, err := r.Store.LoadBlob(ctx, monthlyBlob, &done)
	month := due.Format("2006-01")
	if err != nil || done.Month > month || done.Month == month && len(done.Missing) == 0 {
		return err
	}
	claim, err := r.Store.ClaimBlob(ctx, monthlyBlob, monthlyTries, r.Now)
	if err != nil || claim == nil {
		return err
	}
	// Another replica can have sent it since the first look.
	if _, err := r.Store.LoadBlob(ctx, monthlyBlob, &done); err != nil {
		return err
	}
	again := done.Month == month
	if done.Month > month || again && len(done.Missing) == 0 {
		return nil
	}
	sent := monthlySent{Month: month}
	remember := func() error { return r.Store.SaveHeld(ctx, claim, monthlyBlob, sent) }
	// Switched on some days after the day of this month: the first one comes next month.
	if saved.IsZero() && r.Now.Sub(due) > latest {
		return remember()
	}
	ok, missing := r.broadcast(ctx, config.Monthly, func(team string) (*Message, error) {
		if again && !slices.Contains(done.Missing, team) {
			return nil, nil
		}
		return r.Monthly(ctx, team)
	}, remember)
	if !ok {
		return nil // it is tried again
	}
	sent.Missing = slices.Sorted(maps.Keys(missing))
	return remember()
}

// MonthSlot is the latest moment a monthly message was due.
func MonthSlot(dayOfMonth, hour int, now time.Time) time.Time {
	now = now.UTC()
	slot := time.Date(now.Year(), now.Month(), dayOfMonth, hour, 0, 0, 0, time.UTC)
	if slot.After(now) {
		slot = slot.AddDate(0, -1, 0)
	}
	return slot
}
