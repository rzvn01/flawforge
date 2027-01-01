package app

import (
	"context"
	"slices"
	"time"

	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Which decisions began or ended between two days is counted finding by finding. The difference of the two totals would also
// have what was fixed or left while a decision closed it, and what came under a decision that was there before.

// fate is what the decisions make of a finding.
type fate uint8

const (
	fateOpen fate = iota
	fateAccepted
	fateClosed // by another decision
)

func fateOf(e *triage.Event) fate {
	switch {
	case e == nil || isOpen(e):
		return fateOpen
	case e.State == accepted:
		return fateAccepted
	}
	return fateClosed
}

// vanished is a finding that was there at the end of a time and is not any more.
type vanished struct {
	day, seen, level int
	before, after    bool // a decision for many findings held it then
}

// decidedBetween counts the findings that a decision has closed since one day, below 0, and those that it does not close any
// more at the end of the other one, above 0: accepted risks, and all other decisions.
func (w *World) decidedBetween(ctx context.Context, db *store.Store, s *scope, then, last int) (risks, others int, err error) {
	gone := map[string]map[int]*vanished{} // by CVE and host
	approval, approvalThen := w.Settings.Approval, w.Settings.Approval
	if len(w.Configured) > 0 {
		old, now, _, err := rulesOf(ctx, w.Configured, db, isoDay(then), isoDay(last))
		if err != nil {
			return 0, 0, err
		}
		approvalThen, approval = old.after.Approval, now.after.Approval
	}
	after := func(i int) func(p int) fate {
		applied, first := w.Sum.Applied[i], int(w.Inv.First[i])
		if applied == nil {
			return nil
		}
		return func(p int) fate { return fateOf(applied[p-first]) }
	}
	var later func(cve string) func(host, level, p int) *triage.Event
	if last < w.today() {
		if gone, err = w.goneSince(ctx, db, s, then, last); err != nil {
			return
		}
		after, later = w.fatesOn(last, approval, gone, func(x *vanished) { x.after = true })
	}
	before, earlier := w.fatesOn(then, approvalThen, gone, func(x *vanished) { x.before = true })
	count := func(was, is fate, there bool) {
		if was == is {
			return
		}
		for _, x := range []struct {
			fate
			n *int
		}{{fateAccepted, &risks}, {fateClosed, &others}} {
			if is == x.fate {
				*x.n--
			} else if was == x.fate && there {
				*x.n++
			}
		}
	}
	for i := range w.Inv.CVEs {
		was, is := before(i), after(i)
		if was == nil && is == nil {
			continue
		}
		for p := int(w.Inv.First[i]); p < int(w.Inv.First[i+1]); p++ {
			n, seen := int(w.Inv.On[p]), int(w.Inv.Seen[p])
			if seen > last || !s.holds(n) {
				continue
			}
			delete(gone[w.Inv.CVEs[i].ID], n) // it is back
			var a, b fate
			if was != nil {
				a = was(p)
			}
			if is != nil {
				b = is(p)
			}
			count(a, b, seen <= then)
		}
	}
	of := func(decided func(string) func(host, level, p int) *triage.Event, cve string, n, level int, many bool) fate {
		if single := decided(cve); single != nil {
			if e := single(n, level, -1); e != nil {
				return fateOf(e)
			}
		}
		if many {
			return fateAccepted
		}
		return fateOpen
	}
	for cve, on := range gone {
		for n, x := range on {
			count(of(earlier, cve, n, x.level, x.before), of(later, cve, n, x.level, x.after), x.seen <= then)
		}
	}
	return
}

// fatesOn tells for the findings of a CVE that are there now what the decisions made of them at the end of a day, or nil for a
// CVE without any. Approval is the setting of that day. Single has the decisions on one CVE alone, for findings that are gone.
// Hold is called for those of them that a decision for many findings held then.
func (w *World) fatesOn(day int, approval string, gone map[string]map[int]*vanished, hold func(*vanished)) (of func(i int) func(p int) fate, single func(cve string) func(host, level, p int) *triage.Event) {
	end := time.Unix(int64(day+1)*86400, 0).UTC()
	o := w.rules
	o.Now, o.Held, o.Exploited, o.Approval = end.Add(-time.Second), nil, map[string]bool{}, needsAgreement(approval)
	for cve := range w.rules.Exploited {
		if w.rules.Listed[cve] <= isoDay(day) {
			o.Exploited[cve] = true
		}
	}
	if day < w.today() { // since when a fix is known, nobody noted
		o.Fixable = nil
	}
	single = triage.Decided(w.Inv, w.eventsUntil(end), o)
	many := map[int][]bool{} // by CVE, for each of its findings
	for _, s := range w.setsAt(o.Now) {
		list, _, out, when, err := s.Signed()
		if err != nil {
			continue // it cannot be read, so its findings were open
		}
		hosts, newest := make([]int, len(s.Pairs.Hosts)), make([]int, len(s.Pairs.Hosts))
		for k := range s.Pairs.Hosts {
			h := &s.Pairs.Hosts[k]
			hosts[k], newest[k] = w.Inv.Exactly(h.ID), -1
			if h.Image != "" {
				newest[k] = w.hostOf("image:" + h.Image)
			}
		}
		for from := 0; from < len(list); {
			to := from
			for to < len(list) && list[to].CVE == list[from].CVE {
				to++
			}
			cve, on := s.Pairs.CVEs[list[from].CVE], map[int]bool{}
			for k := from; k < to; k++ {
				if out[k] != 0 && when[k] < store.Stamp(end) {
					continue
				}
				x := list[k].Host
				on[hosts[x]] = true
				for _, n := range []int{hosts[x], newest[x]} {
					if g := gone[cve][n]; g != nil {
						hold(g)
					}
				}
			}
			if i := w.Inv.CVE(cve); i >= 0 {
				here := w.Inv.On[w.Inv.First[i]:w.Inv.First[i+1]]
				if many[i] == nil {
					many[i] = make([]bool, len(here))
				}
				for k, n := range here {
					if on[int(n)] {
						many[i][k] = true
					}
				}
			}
			from = to
		}
	}
	return func(i int) func(p int) fate {
		alone, held := single(w.Inv.CVEs[i].ID), many[i]
		if alone == nil && held == nil {
			return nil
		}
		return func(p int) fate {
			if alone != nil {
				if e := alone(int(w.Inv.On[p]), int(w.Inv.Code[p]>>7), p); e != nil {
					return fateOf(e)
				}
			}
			if held != nil && held[p-int(w.Inv.First[i])] {
				return fateAccepted
			}
			return fateOpen
		}
	}, single
}

// goneSince finds the findings with a decision that were there at the end of a day and went after it. Their hosts are still
// there; nobody notes the findings of a host that leaves.
func (w *World) goneSince(ctx context.Context, db *store.Store, s *scope, then, last int) (map[string]map[int]*vanished, error) {
	var cves []string
	for _, e := range w.Events.All() {
		if e.State != "" && e.Approves == "" && e.Revokes == "" && !isOpen(e) {
			cves = append(cves, e.CVE)
		}
	}
	for _, day := range []int{then, last} {
		for _, x := range w.setsAt(time.Unix(int64(day+1)*86400-1, 0)) {
			cves = append(cves, x.Pairs.CVEs...)
		}
	}
	slices.Sort(cves)
	out, hosts := map[string]map[int]*vanished{}, map[string]int{}
	err := db.EachGone(ctx, isoDay(last), slices.Compact(cves), func(c *store.Change) {
		day, _ := dayNumber(c.Day)
		n, known := hosts[c.Host]
		if !known {
			n = w.hostOf(c.Host)
			hosts[c.Host] = n
		}
		if day-*c.Days > last || n < 0 || !s.holds(n) {
			return
		}
		if out[c.CVE] == nil {
			out[c.CVE] = map[int]*vanished{}
		}
		if x := out[c.CVE][n]; x == nil || day < x.day {
			out[c.CVE][n] = &vanished{day: day, seen: day - *c.Days, level: c.Severity}
		}
	})
	return out, err
}
