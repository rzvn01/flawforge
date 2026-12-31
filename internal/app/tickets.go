package app

import (
	"cmp"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/columns"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/tickets"
	"github.com/rzvn01/flawforge/internal/triage"
)

// allTeams stands for every host.
const allTeams = "all"

// TicketRow is a ticket with its progress: the hosts it was made for that still have the CVE.
type TicketRow struct {
	store.Ticket
	Hosts    []string `json:"hosts,omitempty"` // never sent: there can be thousands
	CVEs     []string `json:"cves,omitempty"`  // the same
	On       [][]int  `json:"on,omitempty"`    // the same
	Count    int      `json:"count"`
	Left     int      `json:"left"`
	Findings int      `json:"findings,omitempty"` // CVEs of a step
	Kind     string   `json:"kind,omitempty" about:"Only of a ticket for an update: host, image or app. An update is for one of them, so all hosts of the ticket are of this kind."`
	In       string   `json:"in,omitempty"` // the name of the ticket system in a sentence: "Jira"

	about []string // the CVEs of an update, for the search
}

// Ticket adds the progress to a ticket. The row does not keep the hosts.
func (w *World) Ticket(t store.Ticket) TicketRow {
	row := TicketRow{Ticket: t, Count: len(t.Hosts), Findings: len(t.CVEs), In: tickets.Name(t.System), about: t.CVEs}
	row.Ticket.Hosts, row.Ticket.CVEs, row.Ticket.On = nil, nil, nil
	if t.CVE == "" {
		row.Count, row.Left = w.stepLeft(&t)
		if len(t.Hosts) > 0 {
			row.Kind = kindOfID(t.Hosts[0]) // known also when they are all gone
		}
		return row
	}
	i := w.Inv.CVE(t.CVE)
	if i < 0 {
		return row
	}
	has := make([]bool, len(w.Inv.Hosts))
	for _, n := range w.Inv.On[w.Inv.First[i]:w.Inv.First[i+1]] {
		has[n] = true
	}
	for _, id := range t.Hosts {
		if n := w.Inv.Host(id); n >= 0 && has[n] {
			row.Left++
		}
	}
	return row
}

func filterTickets(q url.Values, all []TicketRow) []TicketRow {
	search, rows := strings.ToLower(strings.TrimSpace(q.Get("q"))), []TicketRow{}
	for _, t := range all {
		if (contains(search, t.CVE, t.Number, t.Title, t.TeamName, t.Name, t.Pkg) || contains(search, t.about...)) && (q.Get("open") != "yes" || t.Left > 0) && (q.Get("update") == "" || t.Update == q.Get("update")) {
			rows = append(rows, t)
		}
	}
	return orderBy(columns.Narrow(rows, columnsOf(q, "tickets"), ticketSays), q, ticketColumns)
}

// TicketList answers the list of tickets.
func TicketList(q url.Values, all []TicketRow) *List {
	rows := filterTickets(q, all)
	return &List{Total: len(rows), Items: boxed(pageOf(rows, q, false))}
}

// TicketTable is the list as rows of a spreadsheet.
func TicketTable(q url.Values, all []TicketRow) [][]string {
	out := [][]string{{"Ticket", "CVE", "Package", "Title", "Team", "Created", "Created by", "Hosts", "Hosts left", "Link", "System", "State", "State read"}}
	for _, t := range filterTickets(q, all) {
		out = append(out, []string{t.Number, t.CVE, t.Pkg, t.Title, t.TeamName, t.At, cmp.Or(t.Name, t.Actor), number(t.Count), number(t.Left), value(t.URL), t.In, cmp.Or(t.Word, t.State), t.Read})
	}
	return out
}

// TeamName names a team for people. It can also be "all" or "none".
func (w *World) TeamName(id string) string {
	switch id {
	case allTeams:
		return "All teams"
	case noTeam:
		return "Hosts without a team"
	}
	return cmp.Or(w.Settings.Owners[id], id)
}

// TicketDraft is a ticket for the open findings of a CVE. The record of it needs the answer of the ticket system.
type TicketDraft struct {
	tickets.Ticket
	Record store.Ticket

	world *World
}

// TicketRequest is what somebody asks for.
type TicketRequest struct {
	Title, Note string
	Team        *string // nil: all hosts
	// Again makes a ticket also for hosts that have one of which nobody can say whether it is still open.
	Again bool
	// Others are the tickets that there are. With an open one, a finding does not get a second.
	Others []store.Ticket
}

func (r *TicketRequest) check() error {
	r.Title = strings.TrimSpace(r.Title)
	if r.Title == "" || length(r.Title) > 200 || strings.ContainsAny(r.Title, "\r\n") {
		return fail(bad, "A ticket needs a title of up to 200 characters")
	}
	if length(r.Note) > 2000 {
		return fail(bad, "Notes can be up to 2,000 characters")
	}
	return nil
}

// DraftTicket checks a request and collects what goes into the ticket, all but the text.
func (w *World) DraftTicket(cve string, r *TicketRequest, u *User, origin string) (*TicketDraft, error) {
	at := w.Inv.CVE(cve)
	if at < 0 {
		return nil, fail(notFound, "Unknown CVE")
	}
	if err := r.check(); err != nil {
		return nil, err
	}
	team := allTeams
	if r.Team != nil {
		team = *r.Team
	}
	if team != allTeams && team != noTeam && !has(w.Settings.Owners, team) {
		return nil, fail(conflict, "This team no longer exists. Reload the page.")
	}
	page, err := w.Detail(cve)
	if err != nil {
		return nil, err
	}
	d := &TicketDraft{world: w, Ticket: tickets.Ticket{CVE: cve, Pkg: page.Pkg, KEV: page.KEV != nil, Link: origin + "/vulnerabilities/" + url.PathEscape(cve), Title: r.Title, Team: team, TeamName: w.TeamName(team)}}
	held, highest := w.held(r), 0
	var ids []string
	var last *store.Ticket
	kinds := map[string]int{}
	for _, h := range page.Hosts {
		if team != allTeams && cmp.Or(value(h.Team), noTeam) != team {
			continue
		}
		if h.Due == nil {
			d.Accepted++
			continue
		}
		if t := held.by[spot{at, w.Inv.Host(h.ID)}]; t != nil {
			d.Covered++
			last = t
			continue
		}
		highest = max(highest, h.Code>>7)
		ids = append(ids, h.ID)
		kinds[kindOf(&h.Host)]++
		d.Hosts = append(d.Hosts, tickets.Host{Name: h.Name, Group: h.Group, Severity: string(triage.Levels[h.Code>>7]), Due: *h.Due, Waiting: h.Waiting != nil})
	}
	if last != nil && len(ids) == 0 {
		return nil, hasTicket(last)
	}
	all := "" // the packages, for people
	if i := w.Inv.CVE(cve); len(ids) > 0 {
		about := map[string]bool{}
		for _, id := range ids {
			about[id] = true
		}
		on := func(p int) bool { return about[w.Inv.Hosts[w.Inv.On[p]].ID] }
		d.Pkg, all = w.listing(i, on).pkg(&w.Inv.CVEs[i]), w.packagesOn(i, on)
	}
	if len(ids) == 0 {
		return nil, fail(bad, "No open findings on these hosts")
	}
	d.Earlier = held.earlier(func(t *store.Ticket) bool {
		return slices.ContainsFunc(t.Hosts, func(id string) bool { return slices.Contains(ids, id) })
	})
	d.Severity, d.Places = string(triage.Levels[highest]), placesUnlessHosts(kinds)
	d.Record = store.Ticket{ID: newID(), CVE: cve, Pkg: all, Team: team, TeamName: d.TeamName, Title: r.Title, Hosts: ids, Actor: u.Actor, Name: u.Name, At: w.Now().UTC().Format(timeText)}
	d.ID = d.Record.ID
	return d, nil
}

// Describe writes the text of the ticket. The details of the CVE may be missing.
func (d *TicketDraft) Describe(info *scan.Detail, note, by string) {
	about := tickets.Details{Note: strings.TrimSpace(note), By: by}
	if info != nil {
		about.Info = info.Description
	}
	if d.Step != nil {
		// It names its packages itself.
	} else if about.Packages = d.world.packagesIn(d.CVE, info, d.Record.Hosts); len(about.Packages) == 1 && about.Packages[0].Name == d.Pkg {
		about.Fix, about.Packages = about.Packages[0].Fix, nil
	}
	d.Details = about
	d.Text = d.Ticket.Describe(about)
}

// packagesIn returns the packages behind a CVE on some hosts with the version that fixes each, those on most hosts first.
// What the scanners say about a host counts. For a host without an answer it is what is known here.
func (w *World) packagesIn(cve string, info *scan.Detail, hosts []string) (out []tickets.Package) {
	i, among := w.Inv.CVE(cve), w.Inv.Among()
	version := func(f *triage.Fix) string {
		switch {
		case f == nil:
			return ""
		case !f.Exact:
			return "after " + f.Version
		}
		return f.Version
	}
	type key struct {
		name, fix string
		perhaps   bool
	}
	on := map[key]int{}
	for _, id := range hosts {
		here := map[key]bool{}
		add := func(p *scan.Installed) {
			if p.Pkg != "" {
				here[key{p.Pkg, version(triage.FixedIn(p.Condition)), false}] = true
			}
		}
		if info != nil {
			for k := range info.Hosts[id] {
				add(&info.Hosts[id][k])
			}
			for k := range info.Reports[id] {
				add(&info.Reports[id][k].Installed)
			}
		}
		n := w.Inv.Host(id)
		if len(here) == 0 && i >= 0 && n >= 0 {
			if at := w.Inv.Finding(i, n); at >= 0 {
				for _, name := range among.At(i, at) {
					fixes := among.Fixes(i, name, slices.Values([]int{at}))
					here[key{name, version(fixes[triage.OSFamily(w.Inv.Hosts[n].OS)]), !among.Knows(i, at)}] = true
				}
			}
		}
		for k := range here {
			// The same package from a scanner that knows no version adds nothing.
			if k.fix == "" && slices.ContainsFunc(slices.Collect(maps.Keys(here)), func(o key) bool { return o.name == k.name && o.fix != "" }) {
				continue
			}
			on[k]++
		}
	}
	for k, n := range on {
		out = append(out, tickets.Package{Name: k.name, Fix: k.fix, Hosts: n, Perhaps: k.perhaps})
	}
	slices.SortFunc(out, func(a, b tickets.Package) int {
		return cmp.Or(b.Hosts-a.Hosts, strings.Compare(a.Name, b.Name), triage.CompareVersions(a.Fix, b.Fix), strings.Compare(a.Fix, b.Fix))
	})
	return out
}
