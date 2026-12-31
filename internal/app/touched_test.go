package app

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// standing plays the history from its beginning and returns what is in force or asked for on every finding, in words.
func standing(events []triage.Event, on func(*triage.Event) []string) map[string]string {
	type entry struct {
		e     *triage.Event
		waits bool
	}
	var list []entry
	drop := func(id string) { list = slices.DeleteFunc(list, func(x entry) bool { return x.e.ID == id }) }
	for i := range events {
		e := &events[i]
		switch {
		case e.Revokes != "":
			drop(e.Revokes)
		case e.Approves != "":
			for k := range list {
				if list[k].e.ID == e.Approves {
					list[k].waits = false
					if old := list[k].e.Replaces; old != "" {
						drop(old)
					}
					break
				}
			}
		default:
			if e.Replaces != "" && !e.Waiting {
				drop(e.Replaces)
			}
			list = append(list, entry{e, e.Waiting})
		}
	}
	slices.SortFunc(list, func(a, b entry) int { return strings.Compare(a.e.ID, b.e.ID) })
	out := map[string]string{}
	for _, x := range list {
		for _, finding := range on(x.e) {
			out[finding] += fmt.Sprint(x.e.ID, x.waits, " ")
		}
	}
	return out
}

// Four people look at the page, decide on something each, and save one after the other. Whoever touches a finding on
// which another one has decided in between is refused, and nobody else is.
func TestSeveralPeopleDecide(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	hosts := []triage.Host{}
	for i := range 6 {
		hosts = append(hosts, triage.Host{ID: fmt.Sprint(i, "@h"), Name: "h", Group: []string{"web", "db"}[i%2]})
	}
	where := map[string][]int{"CVE-1": {0, 1, 2, 3, 4, 5}, "CVE-2": {0, 1}, "CVE-3": {2, 4, 5}, "CVE-4": {1, 3, 5}}
	found := map[string][]triage.Finding{}
	for cve, on := range where {
		for _, h := range on {
			found[cve] = append(found[cve], triage.Finding{Host: h, Level: 3})
		}
	}
	// The findings that a decision is about.
	about := func(e *triage.Event) (out []string) {
		for _, h := range where[e.CVE] {
			if e.Future && (e.Scope == "all" || hosts[h].Group == e.Value) || !e.Future && slices.Contains(e.Hosts, hosts[h].ID) {
				out = append(out, fmt.Sprint(e.CVE, " ", h))
			}
		}
		return
	}
	saved, refused, others := 0, 0, 0
	for seed := range uint64(60) {
		r := rand.New(rand.NewPCG(seed, 5))
		s := config.Standard()
		s.Approval = pick(r, "off", "analyst")
		var events []triage.Event
		world := func() *World {
			return NewWorld(triage.Make(slices.Clone(hosts), found), slices.Clone(events), &s, nil, nil, 7, 7, func() time.Time { return now })
		}
		for range 25 {
			type act struct {
				what    string
				before  int
				touches []string
				save    func(w *World) ([]triage.Event, error)
			}
			var acts []act
			w := world()
			state := func() Terms {
				x := pick(r, triage.State("Investigating"), "Risk accepted", "False positive")
				return Terms{State: &x, Owner: text("me"), Reason: text(fmt.Sprint(r.Int())), Expires: text("2027-06-01")}
			}
			for k := range 4 {
				u, terms, before := &User{Name: "N", Actor: fmt.Sprint("person ", k), Edit: true, Admin: true}, state(), len(events)
				one := act{before: before}
				old := func(list []*triage.Event) *triage.Event {
					if len(list) == 0 {
						return nil
					}
					return pick(r, list...)
				}
				switch n := r.IntN(8); {
				case n < 4:
					cve := pick(r, "CVE-1", "CVE-2", "CVE-3", "CVE-4")
					q := &Request{Terms: terms, CVE: cve, Severity: "all", Scope: pick(r, "all", "group", "selection", "host"), Future: *terms.State != "Investigating" && r.IntN(2) == 0}
					h := hosts[pick(r, where[cve]...)]
					switch q.Scope {
					case "all":
						q.Value = "*"
					case "group":
						q.Value = h.Group
					case "host":
						q.Value, q.Future = h.ID, false
					case "selection":
						q.Value, q.Hosts, q.Future = "Selected hosts", []string{h.ID}, false
					}
					p, err := w.Propose(q, u)
					if err != nil {
						t.Fatal(err)
					}
					q.Fingerprint = p.Fingerprint
					e := p.Event
					one.what, one.touches = "decide "+q.Scope, about(&e)
					one.save = func(w *World) ([]triage.Event, error) { return w.Decide(q, u) }
				case n == 4:
					h := r.IntN(6)
					var cves []string
					for _, cve := range []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4"} {
						if slices.Contains(where[cve], h) && r.IntN(3) > 0 {
							cves = append(cves, cve)
							one.touches = append(one.touches, fmt.Sprint(cve, " ", h))
						}
					}
					if cves == nil {
						continue
					}
					one.what = "several on a host"
					one.save = func(w *World) ([]triage.Event, error) {
						made, _, err := w.Bulk(hosts[h].ID, false, cves, before, terms, u)
						return made, err
					}
				case n == 5:
					e := old(w.Sum.Active)
					if e == nil || slices.ContainsFunc(w.Sum.Waiting, func(x *triage.Event) bool { return x.Replaces == e.ID }) {
						continue
					}
					one.what, one.touches = "edit", about(e)
					one.save = func(w *World) ([]triage.Event, error) { return w.Edit(e.ID, before, Terms{Reason: terms.Reason}, u) }
				case n == 6:
					e := old(append(slices.Clone(w.Sum.Active), w.Sum.Waiting...))
					if e == nil {
						continue
					}
					one.what, one.touches = "revoke", about(e)
					one.save = func(w *World) ([]triage.Event, error) { return w.Revoke(e.ID, "", before, u) }
				default:
					e := old(w.Sum.Waiting)
					if e == nil || e.Actor == u.Actor {
						continue
					}
					// It has no revision: it is refused when nothing waits any more.
					one.what = "approve"
					one.save = func(w *World) ([]triage.Event, error) { return w.Approve([]string{e.ID}, u) }
				}
				acts = append(acts, one)
			}
			r.Shuffle(len(acts), func(i, j int) { acts[i], acts[j] = acts[j], acts[i] })
			for _, a := range acts {
				made, err := a.save(world())
				if a.what != "approve" {
					then, today := standing(events[:a.before], about), standing(events, about)
					void := slices.ContainsFunc(a.touches, func(f string) bool { return then[f] != today[f] })
					if void != (err != nil) {
						t.Fatalf("seed %d: %s, void %v, answer %v", seed, a.what, void, err)
					}
					switch {
					case err != nil:
						refused++
					case len(events) > a.before:
						others++
						fallthrough
					default:
						saved++
					}
				}
				if err == nil {
					events = append(events, made...)
				}
			}
		}
	}
	if saved < 500 || refused < 100 || others < 300 {
		t.Errorf("%d saved, %d of them after somebody else, %d refused: that proves little", saved, others, refused)
	}
}
