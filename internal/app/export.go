package app

import (
	"bytes"
	"cmp"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/rzvn01/flawforge/internal/triage"
)

// formula is what a spreadsheet would run: at the start of a cell, or behind something that some of them take for the end
// of one, which depends on the language of the computer. Quotes in between are an empty text to
// them, and what nobody sees is nothing.
var formula = regexp.MustCompile(`(^|[;\t\r\n])([\s"\p{Z}\p{C}]*)([=+\-@＝＋－＠])`)

// negative is a cell that is a number below zero and nothing else. No spreadsheet runs anything in it, and with a quote
// in front it would be a text: no sum would count it, and no script could read it.
var negative = regexp.MustCompile(`^-\d+(\.\d+)?$`)

// CSV writes a table for spreadsheets. What a spreadsheet would run as a formula gets a quote in front.
func CSV(rows [][]string) []byte {
	size := 3
	for _, row := range rows {
		size += len(row) + 1
		for _, cell := range row {
			size += len(cell)
		}
	}
	var b bytes.Buffer
	b.Grow(size + size/50) // growing step by step takes three times as much memory
	b.WriteString("\ufeff")
	for _, row := range rows {
		for i, cell := range row {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(csvCell(cell))
		}
		b.WriteString("\r\n")
	}
	return b.Bytes()
}

// unchecked is what the file says about the system of a host.
func unchecked(h *HostRow) string {
	if h.Unsure != "" {
		return "perhaps"
	}
	return yes(h.Unchecked != "")
}

// csvCell writes one cell. Most begin with a letter or a digit and have nothing special in them.
func csvCell(cell string) string {
	if cell == "" {
		return cell
	}
	plain := strings.ContainsAny(cell[:1], "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
	if special := strings.ContainsAny(cell, "\",;\t\n\r"); !special && (plain || negative.MatchString(cell)) {
		return cell
	}
	cell = formula.ReplaceAllString(cell, "$1$2'$3")
	if strings.ContainsAny(cell, "\",;\t\n\r") {
		cell = `"` + strings.ReplaceAll(cell, `"`, `""`) + `"`
	}
	return cell
}

func yes(b bool) string {
	if b {
		return "yes"
	}
	return ""
}

func number(n int) string { return strconv.Itoa(n) }

func optional(n *int) string {
	if n == nil {
		return ""
	}
	return number(*n)
}

// score is the CVSS score inside a code, with no digits after the point when there are none.
func score(code int) string {
	if code&127 == 0 {
		return ""
	}
	return strconv.FormatFloat(float64(code&127-1)/10, 'f', -1, 64)
}

// scopeName is what a decision applies to, in words.
func scopeName(label, value string) string {
	if value == "*" {
		return "All hosts"
	}
	return cmp.Or(label, value)
}

// ofWhich gives the columns that say how many of the counted hosts are images and apps, when there are any at all. They
// come last, so that scripts find the others where they were.
func (w *World) ofWhich() (heads []string, cells func(kinds map[string]int) []string) {
	all := w.kinds()
	var shown []string
	for _, kind := range assetKinds[1:] {
		if all[kind] > 0 {
			shown, heads = append(shown, kind), append(heads, strings.ToUpper(kind[:1])+kind[1:]+"s")
		}
	}
	return heads, func(kinds map[string]int) (out []string) {
		for _, kind := range shown {
			out = append(out, number(kinds[kind]))
		}
		return
	}
}

// covering counts by kind what is not a host among what each decision covers.
func (w *World) covering() map[string]map[string]int {
	out := map[string]map[string]int{}
	for i := range w.Inv.CVEs {
		if w.Sum.Applied[i] == nil || !inImages(w.Inv, i) {
			continue
		}
		first := int(w.Inv.First[i])
		for k, e := range w.Sum.Applied[i] {
			if e == nil {
				continue
			}
			if kind := kindOf(&w.Inv.Hosts[w.Inv.On[first+k]]); kind != assetKinds[0] {
				if out[e.ID] == nil {
					out[e.ID] = map[string]int{}
				}
				out[e.ID][kind]++
			}
		}
	}
	return out
}

// Table returns a list as rows of a spreadsheet, all pages of it.
func (w *World) Table(q url.Values, u *User) ([][]string, error) {
	return w.TableWith(q, u, func([]*Empty) error { return nil })
}

// TableWith asks the history why decisions cover nothing, see Prove.
func (w *World) TableWith(q url.Values, u *User, prove func([]*Empty) error) ([][]string, error) {
	search := strings.ToLower(strings.TrimSpace(q.Get("q")))
	heads, cells := w.ofWhich()
	switch q.Get("kind") {
	case "findings":
		return w.findingsTable(q, u, search)
	case "assets":
		out := [][]string{{"Host", "Group", "Operating system", "Owner team", "Agent status", "Last seen", "Out of date", "Business-critical", "Compensating control", "Maintenance window", "CVEs", "Critical awaiting review", "Awaiting review", "Past due", "Kind", "Scanners", "System seems unchecked", "No list of programs", "End of support", "Findings of versions not installed", "Programs without findings, unlike most hosts", "Kernel flaws can be missing", "Reachable from the internet"}}
		for _, h := range w.hosts(q, u, search) {
			agent, facts := value(h.Agent), value(h.Context)
			found := []string{number(h.Total), number(h.Critical), number(h.Pending), number(h.Overdue)}
			if h.Total == 0 && !h.HadFindings && h.SeenBy() == triage.ByWazuh {
				found = []string{"no data", "", "", ""} // it was never scanned as far as anybody can tell, so 0 would be wrong
			}
			out = append(out, slices.Concat([]string{h.Name, h.Group, h.OS, value(h.Team), string(agent.Status), agent.LastSeen, value(h.Stale), yes(facts.Critical), facts.Control, facts.Window}, found, []string{kindOf(&h.Host), strings.Join(h.Scanners, ", "), unchecked(&h), yes(h.NoPrograms), w.supportCell(h.N), h.ReportedOld.cell(), h.NotJudged.cell(), yes(h.KernelGap), yes(facts.Exposed)}))
		}
		return out, nil
	case "packages":
		out := [][]string{{"Package", "CVEs", "Hosts", "Findings", "Awaiting review", "Critical awaiting review", "Known exploited CVEs", "Past due findings", "Earliest due", "Highest severity", "Scanners"}}
		out[0] = append(out[0], heads...)
		for _, p := range w.packageList(q, search) {
			out = append(out, append([]string{p.Pkg, number(p.CVEs), number(p.Hosts), number(p.Findings), number(p.Pending), number(p.Critical), number(p.KEV), number(p.Overdue), value(p.Due), string(triage.Levels[p.Top>>7]), strings.Join(p.Scanners, ", ")}, cells(p.Kinds)...))
		}
		return out, nil
	case "events", "rules", "expiring", "mine", "waiting":
		out := [][]string{{"CVE", "Scope", "Applies to", "Severity", "Decision", "Justification", "Note", "Owner", "Owner group ID", "Saved by", "Saved at", "Expires", "Active", "Hosts covered", "Past-due hosts", "Earliest due"}}
		out[0] = append(append(out[0], heads...), "In scope", "In scope awaiting review", "Why it covers nothing", "Username", "Approved by", "Username of the approver", "Approved at")
		covering, rows := w.covering(), w.decisions(q, u, search)
		empty := make([]*Empty, len(rows))
		for i := range rows {
			empty[i] = w.empty(&rows[i].Event)
		}
		if err := prove(empty); err != nil {
			return nil, err
		}
		for i, d := range rows {
			active, covered := "no", d.Covered
			if d.Active {
				active = "yes"
			}
			if d.Waiting && !d.Future {
				covered = d.Count
			}
			kinds := covering[d.ID]
			if d.Waiting && !d.Future {
				kinds = map[string]int{}
				for _, id := range d.Event.Hosts {
					kinds[kindOfID(id)]++
				}
			}
			if d.Many != nil && d.Waiting {
				covered = d.Covered
			}
			who := w.decidedCells(w.decidedBy(&d.Event), u)
			row := []string{d.CVE, d.Scope, w.appliesTo(&d.Event, d.Active || d.Waiting, &d.Reach), string(d.Severity), d.State.Shown(), Justifications[d.Justification], d.Reason, d.Owner, d.OwnerGroup, cmp.Or(d.Name, d.Actor), d.At, d.Expires, active, optional(covered), optional(d.Overdue), value(d.Due)}
			out = append(out, append(append(row, cells(kinds)...), optional(d.InScope), optional(d.Unreviewed), empty[i].String(), who[1], who[3], who[4], who[5]))
		}
		return out, nil
	}
	list, err := w.vulnerabilities(q, u, search, true, true)
	if err != nil {
		return nil, err
	}
	var levels []string
	for _, level := range slices.Backward(triage.Levels) {
		levels = append(levels, string(level))
	}
	out := [][]string{append([]string{"CVE", "Package", "Highest severity", "CVSS", "Known exploited", "EPSS", "EPSS percentile", "Hosts", "Overdue hosts", "Earliest due"}, append(levels, "Scanners")...)}
	out[0] = append(append(out[0], heads...), "Hosts without an update", "Why there is no update", "Assigned to")
	for _, item := range list.Items {
		v := item.(Vulnerability)
		exploited, chance, percentile := "no", "", ""
		if v.KEV {
			exploited = "yes"
		}
		if v.EPSS != nil {
			chance, percentile = strconv.FormatFloat(v.EPSS.Score, 'f', -1, 64), strconv.FormatFloat(v.EPSS.Percentile, 'f', -1, 64)
		}
		row := []string{v.ID, v.Pkg, string(triage.Levels[v.Top>>7]), score(v.Top), exploited, chance, percentile, number(v.Total), number(v.Overdue), value(v.Due)}
		for _, n := range slices.Backward(v.Counts[:]) {
			row = append(row, number(n))
		}
		row = append(append(row, strings.Join(v.Scanners, ", ")), cells(v.Kinds)...)
		row = append(row, number(v.NoFix), noFixText[v.NoFixWhy], v.Taken.cell())
		out = append(out, row)
	}
	return out, nil
}

// mostFindings keeps the memory for a file within limits.
var mostFindings = 200000

// findingsTable is the list of vulnerabilities with a row for each finding that the filters let through.
func (w *World) findingsTable(q url.Values, u *User, search string) ([][]string, error) {
	f, err := w.newFilter(q, u, search)
	if err != nil {
		return nil, err
	}
	rows, total := w.rowsFor(f, q), 0
	for _, r := range rows {
		if total += r.Total; total > mostFindings {
			return nil, fail(http.StatusConflict, "This list has more than "+thousands(mostFindings)+" findings, which is too much for one file. Narrow it with a filter, for example to one severity or team.")
		}
	}
	out := make([][]string, 1, total+1)
	out[0] = []string{"CVE", "Host", "Kind", "Group", "Operating system", "Owner team", "Package", "Severity", "CVSS", "Known exploited", "EPSS", "First seen", "Due", "Past due", "Decision", "Note", "Ends", "Update available", "Why there is no update", "Scanners", "Host ID"}
	left := w.left()
	for _, r := range rows {
		id, chance := w.Inv.CVEs[r.CVE].ID, ""
		_, exploited := w.Exploited[id]
		if p, ok := w.Chance[id]; ok {
			chance = strconv.FormatFloat(p.unpack().Score, 'f', -1, 64)
		}
		f.each(r.CVE, func(p int, x finding) {
			h, note, ends, why := &w.Inv.Hosts[x.host], "", "", ""
			if x.applied != nil {
				note, ends = x.applied.Reason, x.applied.Expires
			}
			if by := left[p]; !by.fixable() {
				why = noFixText[triage.NoFixes[by-1]]
			}
			out = append(out, []string{id, h.Name, kindOf(h), h.Group, h.OS, w.TeamName(w.TeamOf(x.host)), w.packageAt(r.CVE, p), string(triage.Levels[x.level]), score(int(w.Inv.Code[p])), yes(exploited), chance, isoDay(int(w.Inv.Seen[p])), value(dueDay(x.due)), yes(x.late), triage.States[x.state].Shown(), note, ends, yes(why == ""), why, strings.Join(w.Inv.Names(w.Inv.Of(p)), ", "), h.ID})
		})
	}
	return out, nil
}

// decidedCells are who made a decision and who approved it, each with the username and the time. Only the file of an
// administrator has a username with its domain.
func (w *World) decidedCells(by *DecidedBy, u *User) []string {
	out, whole := make([]string, 6), u != nil && u.Admin
	if by == nil {
		return out
	}
	out[0], out[1], out[2] = cmp.Or(by.Name, by.Actor), w.username(by.Actor, whole), by.At
	if a := by.Approval; a != nil {
		out[3], out[4], out[5] = cmp.Or(a.Name, a.Actor), w.username(a.Actor, whole), a.At
	}
	return out
}

// HostTable is the panel of a CVE as rows of a spreadsheet. Versions tells what is installed on a host and what fixes it.
func (w *World) HostTable(d *Detail, u *User, versions func(host string) (installed, fixed string)) [][]string {
	out := [][]string{{"CVE", "Host", "Kind", "Group", "Operating system", "Owner team", "Severity", "Custom rating", "CVSS", "Installed", "Fixed in", "First seen", "Due", "Past due", "Decision", "Decided by team", "Ends", "Note", "Scanners", "Assigned to", "Decided by", "Username", "Decided at", "Approved by", "Username of the approver", "Approved at"}}
	for i := range d.Hosts {
		h := &d.Hosts[i]
		has, fixed := versions(h.ID)
		out = append(out, append([]string{d.ID, h.Name, kindOf(&h.Host), h.Group, h.OS, w.Settings.Owners[value(h.Team)], string(triage.Levels[h.Code>>7]), string(h.Rated), score(h.Code), has, fixed, h.Seen, value(h.Due), yes(h.Overdue), h.State.Shown(), h.Owner, h.Expires, h.Reason, strings.Join(h.Scanners, ", "), h.Taken.who()}, w.decidedCells(h.By, u)...))
	}
	return out
}

// AuditEntry is a line of the audit trail that is not a decision, such as a change of the settings.
type AuditEntry []string

// Audit returns the whole history, oldest first: every decision, edit, approval and revocation, and the other entries.
func (w *World) Audit(others []AuditEntry, u *User) [][]string {
	whole := u != nil && u.Admin
	approved, revoked, replaced, saved := map[string]*triage.Event{}, map[string]*triage.Event{}, map[string]*triage.Event{}, map[string]*triage.Event{}
	for _, e := range w.Events.All() {
		saved[e.ID] = e
		if e.Approves != "" {
			approved[e.Approves] = e
		}
		if e.Revokes != "" {
			revoked[e.Revokes] = e
		}
	}
	for _, e := range w.Events.All() {
		// An edit nobody approved left the earlier version as it was.
		if e.Replaces != "" && (!e.Waiting || approved[e.ID] != nil) {
			replaced[e.Replaces] = cmp.Or(approved[e.ID], e)
		}
	}
	what := func(e *triage.Event) string {
		text := "Decided"
		switch {
		case e.Approves != "":
			return "Approved"
		case e.Rejected:
			return string(e.State)
		case e.Revokes != "":
			return "Revoked"
		case e.Replaces != "":
			text = "Edited"
		}
		if e.Waiting {
			text += ", needs approval"
		}
		return text
	}
	rows := make([][]string, 0, w.Events.Len()+len(others))
	for _, e := range w.Events.All() {
		state, about := e.State, e
		// An approval or a revocation is about the hosts of its decision.
		if of := saved[cmp.Or(e.Revokes, e.Approves)]; of != nil {
			about = of
		}
		if e.Revokes != "" || e.Approves != "" {
			state = ""
		}
		later := ""
		if a := approved[e.ID]; a != nil {
			later = "approved " + a.At
			if revoked[e.ID] != nil || replaced[e.ID] != nil {
				later += ", "
			}
		}
		if r := revoked[e.ID]; r != nil {
			end := "revoked"
			if r.Rejected {
				end = strings.ToLower(string(r.State))
			}
			later += end + " " + r.At
		} else if r := replaced[e.ID]; r != nil {
			later += "edited " + r.At
		}
		note := e.Reason
		if e.Approves != "" && sameName(e, saved[e.Approves]) {
			note = strings.TrimPrefix(note+". Both accounts have the same name or mail address", ". ")
		}
		rows = append(rows, []string{e.At, what(e), cmp.Or(e.Name, e.Actor), e.Actor, e.CVE, e.Scope, w.appliesTo(about, false, nil), string(cmp.Or(e.MaxSeverity, e.Severity)), state.Shown(), Justifications[e.Justification], note, e.Owner, e.Expires, yes(e.Future),
			optional(e.Count), e.ID, cmp.Or(e.Revokes, e.Replaces, e.Approves), later, w.username(e.Actor, whole)})
	}
	for _, o := range others {
		line := slices.Concat(o, make([]string, auditColumns-len(o))) // some programs refuse a file with short lines
		line[auditColumns-1] = w.username(line[3], whole)
		rows = append(rows, line)
	}
	slices.SortStableFunc(rows, func(a, b []string) int { return cmp.Compare(a[0], b[0]) })
	return append([][]string{{"When", "What", "Who", "Account", "CVE", "Scope", "Applies to", "Severity", "Decision", "Justification", "Note", "Owner", "Ends", "Rule", "Hosts when saved", "ID", "Refers to", "Later", "Username"}}, rows...)
}

const auditColumns = 19

// OtherEntries makes lines of the audit trail from tickets and from changes of the settings, also of those outside of the app.
func OtherEntries(rules []RuleChange, tickets []TicketRow) (out []AuditEntry) {
	for _, x := range rules {
		what := "Settings changed"
		if x.Name == byConfiguration && x.Actor == "" {
			what = "Changed in the configuration"
		}
		out = append(out, AuditEntry{x.At, what, x.Name, x.Actor, "", "", "", "", "", "", x.Text})
	}
	for _, t := range tickets {
		out = append(out, AuditEntry{t.At, "Ticket created", cmp.Or(t.Name, t.Actor), t.Actor, t.CVE, "", t.TeamName, "", "", "", t.Title, "", "", "", number(t.Count), cmp.Or(t.Number, t.ID)})
	}
	return out
}

// Ruling is a decision in force with the hosts it decides now.
type Ruling struct {
	CVE, State, Justification, Reason, At string
	Hosts                                 []HostName
}

type HostName struct{ ID, Name string }

// InForce lists the decisions for VEX documents. A more specific decision takes a host away from a wider one.
func (w *World) InForce() []Ruling {
	// An approved decision counts from its approval, not from the request.
	at := map[string]string{}
	for _, e := range w.Events.All() {
		if e.Approves != "" {
			at[e.Approves] = e.At
		}
	}
	hosts := map[string][]HostName{}
	for i, applied := range w.Sum.Applied {
		for k, e := range applied {
			if e != nil && e.Scope != triage.ManyScope {
				h := &w.Inv.Hosts[w.Inv.On[int(w.Inv.First[i])+k]]
				hosts[e.ID] = append(hosts[e.ID], HostName{h.ID, h.Name})
			}
		}
	}
	out := make([]Ruling, 0, len(w.Sum.Active))
	for _, e := range w.Sum.Active {
		reason := e.Reason
		if reason == triage.ReasonNotShown { // the document is for programs
			reason = ""
		}
		out = append(out, Ruling{e.CVE, string(e.State), e.Justification, reason, cmp.Or(at[e.ID], e.At), hosts[e.ID]})
	}
	return append(out, w.setRulings()...)
}
