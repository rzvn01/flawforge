package app

import (
	"cmp"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/tickets"
	"github.com/rzvn01/flawforge/internal/triage"
)

// spot is a finding by the places of its CVE and its host in the inventory.
type spot struct{ cve, host int }

// heldFindings are the findings that open tickets have, and the closed tickets.
type heldFindings struct {
	by      map[spot]*store.Ticket
	updates map[string]map[int]*store.Ticket // the hosts of open tickets for a step, by the package of the step
	closed  []*store.Ticket
}

// covers tells whether a ticket stands in the way of a second one. A ticket that cannot be read does so until somebody
// says that it does not.
func covers(t *store.Ticket, again bool) bool {
	return t.State == store.TicketOpen || t.State == store.TicketUnsure || t.State == "" && !again
}

func (w *World) held(r *TicketRequest) *heldFindings {
	h := &heldFindings{map[spot]*store.Ticket{}, map[string]map[int]*store.Ticket{}, nil}
	cves := map[string]int{}
	for i := range r.Others {
		t := &r.Others[i]
		if !covers(t, r.Again) {
			if t.State == store.TicketClosed || t.State == store.TicketGone {
				h.closed = append(h.closed, t)
			}
			continue
		}
		hosts, left := make([]int, len(t.Hosts)), false
		for n, id := range t.Hosts {
			hosts[n] = w.Inv.Host(id)
		}
		t.Findings(func(n int, cve string) {
			i, ok := cves[cve]
			if !ok {
				i = w.Inv.CVE(cve)
				cves[cve] = i
			}
			if i < 0 || hosts[n] < 0 || w.Inv.Finding(i, hosts[n]) < 0 {
				return
			}
			left = true
			if at := (spot{i, hosts[n]}); h.by[at] == nil {
				h.by[at] = t
			}
		})
		if t.Update == "" || !left {
			continue
		}
		if h.updates[t.Update] == nil {
			h.updates[t.Update] = map[int]*store.Ticket{}
		}
		for _, n := range hosts {
			h.updates[t.Update][n] = t
		}
	}
	return h
}

// earlier names the last closed tickets that somebody should know about.
func (h *heldFindings) earlier(same func(*store.Ticket) bool) (out []tickets.Made) {
	for _, t := range h.closed {
		if len(out) < 5 && t.Number != "" && same(t) {
			out = append(out, tickets.Made{Number: t.Number, URL: t.URL})
		}
	}
	return out
}

func hasTicket(t *store.Ticket) error {
	switch t.State {
	case store.TicketUnsure:
		return fail(conflict, "It is not known yet whether there is a ticket for this already. FlawForge is looking for it. Try again in some minutes.")
	case "":
		return fail(conflict, "Ticket "+cmp.Or(t.Number, "of "+t.At[:min(10, len(t.At))])+" is about this already. FlawForge cannot see whether it is still open.")
	}
	return fail(conflict, "Ticket "+t.Number+" is about this already.")
}

// stepLeft counts the hosts of a ticket for a step, and those that still have one of its findings.
func (w *World) stepLeft(t *store.Ticket) (count, left int) {
	on, open := make([]bool, len(t.Hosts)), make([]bool, len(t.Hosts))
	cves := map[string]int{}
	t.Findings(func(n int, cve string) {
		if on[n] = true; open[n] {
			return
		}
		i, ok := cves[cve]
		if !ok {
			i = w.Inv.CVE(cve)
			cves[cve] = i
		}
		if host := w.Inv.Host(t.Hosts[n]); i >= 0 && host >= 0 {
			open[n] = w.Inv.Finding(i, host) >= 0
		}
	})
	for n := range on {
		if on[n] {
			count++
		}
		if open[n] {
			left++
		}
	}
	return count, left
}

// stepHostText says where an image runs and when a host can be patched.
func stepHostText(h *StepHost) string {
	text := ""
	if len(h.Used) > 0 {
		text = ", runs in " + strings.Join(h.Used, ", ")
	}
	if c := h.Context; c != nil && c.Window != "" {
		next := ", passed"
		if c.Next != nil {
			next = ", next " + dayText(*c.Next)
		}
		text += " (window: " + c.Window + next + ")"
	}
	return text
}

// dayText writes a day as the pages do: "27 Dec 2026".
func dayText(day string) string {
	at, err := time.Parse(time.DateOnly, day)
	if err != nil {
		return day
	}
	return at.Format("2 Jan 2006")
}

func (t *Tally) removes() string {
	text := thousands(t.Findings) + " finding" + plural(t.Findings)
	var parts []string
	for _, p := range []struct {
		n    int
		name string
	}{{t.Critical, "critical"}, {t.Exploited, "known exploited"}, {t.Late, "past due"}} {
		if p.n > 0 {
			parts = append(parts, thousands(p.n)+" "+p.name)
		}
	}
	if len(parts) > 0 {
		text += ": " + strings.Join(parts, ", ")
	}
	return text
}

// DraftStep is DraftTicket for a step of the patch plan: for the hosts of the plan, and what the step removes there.
func (w *World) DraftStep(q url.Values, update string, r *TicketRequest, u *User, origin string) (*TicketDraft, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	waiting := map[string][]*triage.Event{}
	for _, e := range w.Sum.Waiting {
		waiting[e.CVE] = append(waiting[e.CVE], e)
	}
	type host struct {
		StepHost
		tally    Tally
		on       []int
		code     int
		due      int
		waits    bool
		withheld bool
	}
	held := w.held(r)
	w.planner.mu.Lock()
	defer w.planner.mu.Unlock()
	plan, k, err := w.planWith(q, update)
	if err != nil {
		return nil, err
	}
	if k < 0 {
		return nil, planChanged
	}
	step := &plan.Steps[k]
	var hosts []*host
	at := map[int]*host{}
	for _, h := range w.stepHosts(plan, k) {
		one := &host{StepHost: h, due: triage.Never}
		at[h.n] = one
		hosts = append(hosts, one)
	}
	scope, _ := scopeOf(q)
	in, _ := w.hostsIn(scope)
	var cves []int
	var last *store.Ticket
	today := w.today()
	w.planner.known.walk(w, in, map[int32]int{step.group: k}, func(x *openFinding) {
		h := at[x.host]
		if h == nil || x.need < 0 || plan.gone[x.need] != k {
			return
		}
		if t := held.updates[update][x.host]; t != nil {
			h.withheld, last = true, t
			return
		}
		if t := held.by[spot{x.cve, x.host}]; t != nil {
			last = t
			return
		}
		if len(cves) == 0 || cves[len(cves)-1] != x.cve {
			cves = append(cves, x.cve)
		}
		h.on = append(h.on, len(cves)-1)
		h.tally.add(x.Tally)
		p := w.Inv.Finding(x.cve, x.host)
		_, exploited := w.Exploited[w.Inv.CVEs[x.cve].ID]
		f := w.finding(x.cve, p, today, exploited)
		h.code, h.due = max(h.code, f.level), min(h.due, f.due)
		h.waits = h.waits || slices.ContainsFunc(waiting[w.Inv.CVEs[x.cve].ID], func(e *triage.Event) bool { return slices.Contains(e.Hosts, h.ID) })
	})
	team := cmp.Or(q.Get("team"), allTeams)
	address := url.Values{}
	for name, value := range q {
		if name == "asset" {
			name = "kind"
		}
		address[name] = value
	}
	address.Set("step", update)
	d := &TicketDraft{Ticket: tickets.Ticket{Pkg: step.Name, Update: update, Link: origin + "/plan?" + address.Encode(), Title: r.Title, Team: team, TeamName: w.TeamName(team)}}
	record := store.Ticket{ID: newID(), Pkg: step.Name, Update: update, Team: team, TeamName: d.TeamName, Title: r.Title, Actor: u.Actor, Name: u.Name, At: w.Now().UTC().Format(timeText)}
	var all Tally
	highest := 0
	for _, h := range hosts {
		if h.withheld || len(h.on) == 0 && h.Findings > 0 {
			d.Covered++
			continue
		}
		all.add(h.tally)
		highest = max(highest, h.code)
		about := tickets.Host{Name: h.Name, Group: h.Group, Severity: string(triage.Levels[h.code]), Due: value(dueDay(h.due)), Waiting: h.waits, About: stepHostText(&h.StepHost)}
		d.Hosts = append(d.Hosts, about)
		record.Hosts, record.On = append(record.Hosts, h.ID), append(record.On, h.on)
	}
	if all.Findings == 0 {
		if last != nil {
			return nil, hasTicket(last)
		}
		return nil, planChanged
	}
	for _, i := range cves {
		id := w.Inv.CVEs[i].ID
		record.CVEs = append(record.CVEs, id)
		if _, known := w.Exploited[id]; known {
			d.KEV = true
		}
	}
	d.CVEs = record.CVEs
	d.Step = &tickets.Step{Name: step.Name, Kind: plan.Kind, Packages: step.Packages, Removes: all.removes()}
	for _, os := range sortedKeys(step.FixVersions) {
		d.Step.Releases = append(d.Step.Releases, tickets.Release{Version: strings.TrimPrefix(step.FixVersions[os], "0:"), OS: cmp.Or(os, "Any")})
	}
	d.Earlier = held.earlier(func(t *store.Ticket) bool {
		return (t.Update == update || slices.ContainsFunc(record.CVEs, func(cve string) bool { return t.CVE == cve })) && slices.ContainsFunc(t.Hosts, func(id string) bool { return slices.Contains(record.Hosts, id) })
	})
	d.Severity, d.Record, d.ID = string(triage.Levels[highest]), record, record.ID
	return d, nil
}
