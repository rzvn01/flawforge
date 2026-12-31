package app

import (
	"flag"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

var manySeeds = flag.Int("manyseeds", 150, "how many random histories of decisions for many findings")

// signature is what somebody signed about one finding, in the plainest form there is.
type signature struct {
	set, cve string
	host     triage.Host
	pkgs     []string
	level    int
	noFix    bool // somebody who signed it was told that no fix is known
	day      time.Time
	choice   triage.Choice
	events   int  // decisions before it
	over     bool // once is for good
}

// TestManyAgainstThePlainRule has a random site live for some weeks. After every step, a finding is accepted by a set when somebody has
// signed it and nothing has happened to it since, and never otherwise. Where a second person has to agree, what is accepted was seen
// like this or worse by both of them. The rule here is written down once more and looks at the raw data.
func TestManyAgainstThePlainRule(t *testing.T) {
	accepted, over, approved, milder := 0, 0, 0, 0
	for seed := range *manySeeds {
		r := rand.New(rand.NewPCG(uint64(seed), 231))
		s := newManySite(t)
		for i := range 6 {
			s.hosts = append(s.hosts, triage.Host{ID: fmt.Sprintf("1%d@db-%d", i, i), Name: fmt.Sprintf("db-%d", i), Group: pick(r, "Test", "Live"), OS: pick(r, "Ubuntu 22.04", "Debian 12")})
		}
		gone := []triage.Host{}
		for range 60 {
			s.add(fmt.Sprintf("CVE-%d", r.IntN(12)), r.IntN(len(s.hosts)), pick(r, "openssl", "openssl", "bash"), r.IntN(5), r.IntN(2) == 0)
		}
		var signed []*signature
		// A fix is known when each package of the finding has a version that repairs it on this system, on whatever host.
		fixKnown := func(cve string, h *triage.Host, pkgs []string) bool {
			return !slices.ContainsFunc(pkgs, func(pkg string) bool {
				return !slices.ContainsFunc(s.found, func(f flaw) bool {
					return f.cve == cve && f.pkg == pkg && f.fix && slices.ContainsFunc(s.hosts, func(o triage.Host) bool { return o.ID == f.host && o.OS == h.OS })
				})
			})
		}
		facts := func(cve, host string) (pkgs []string, level int, first time.Time) {
			for _, f := range s.found {
				if f.cve != cve || f.host != host {
					continue
				}
				if !slices.Contains(pkgs, f.pkg) {
					pkgs = append(pkgs, f.pkg)
				}
				level = max(level, f.level)
				if first.IsZero() || f.seen.Before(first) {
					first = f.seen
				}
			}
			slices.Sort(pkgs)
			return pkgs, level, first
		}
		team := func(h *triage.Host) string { return map[string]string{"Test": "a", "Live": "b"}[h.Group] }
		alone := func(cve, host string, since int, ended bool) bool {
			return slices.ContainsFunc(s.events[since:], func(e triage.Event) bool {
				return e.CVE == cve && slices.Contains(e.Hosts, host) && (ended || e.Expires > s.now.Format(time.DateOnly))
			})
		}
		check := func(step string) {
			t.Helper()
			w := s.look()
			for _, x := range signed {
				if x.over {
					continue
				}
				at := slices.IndexFunc(s.hosts, func(h triage.Host) bool { return h.ID == x.host.ID })
				if at < 0 {
					continue // away
				}
				h := &s.hosts[at]
				pkgs, level, first := facts(x.cve, h.ID)
				set := w.set(x.set)
				x.over = len(pkgs) == 0 || h.Name != x.host.Name || level > x.level || level == 0 || x.noFix && fixKnown(x.cve, h, pkgs) || listedIn(s.exploited, x.cve) || s.chance[x.cve]/100000 >= 1000 || alone(x.cve, h.ID, x.events, true) ||
					slices.ContainsFunc(pkgs, func(p string) bool { return !slices.Contains(x.pkgs, p) }) || first.Format(time.DateOnly) > x.day.Format(time.DateOnly) ||
					x.choice.Group != "" && h.Group != x.choice.Group || x.choice.Team != "" && team(h) != x.choice.Team || x.choice.System != "" && h.OS != x.choice.System || set.Over(s.now)
			}
			for i := range w.Inv.CVEs {
				for p := int(w.Inv.First[i]); p < int(w.Inv.First[i+1]); p++ {
					h, cve := &w.Inv.Hosts[w.Inv.On[p]], w.Inv.CVEs[i].ID
					by := ""
					if applied := w.Sum.Applied[i]; applied != nil && applied[p-int(w.Inv.First[i])] != nil && applied[p-int(w.Inv.First[i])].Scope == triage.ManyScope {
						by = applied[p-int(w.Inv.First[i])].ID
					}
					var mine *signature
					for _, x := range signed {
						if x.cve == cve && x.host.ID == h.ID && !x.over && w.set(x.set).InForce(s.now) {
							mine = x
						}
					}
					want := ""
					if mine != nil {
						want = mine.set
					}
					if by != "" {
						accepted++
					}
					if by == want {
						continue
					}
					// Other hosts can bring another package under which a finding with several is listed. It is open then, and stays so.
					if by == "" && len(mine.pkgs) > 1 && mine.choice.Package != "" {
						mine.over = true
						continue
					}
					t.Fatalf("seed %d, after %q: %s on %s is accepted by %q and should be by %q: %+v", seed, step, cve, h.Name, by, want, w.backsOf(w.set(by+want)))
				}
			}
			for _, x := range signed {
				if x.over {
					over++
				}
			}
		}
		var again []func()
		before := "" // the last step
		if seed%2 == 1 {
			s.settings.Approval = "analyst"
		}
		for range 40 {
			step := ""
			f := &s.found[r.IntN(len(s.found))]
			h := &s.hosts[r.IntN(len(s.hosts))]
			// Mostly, a request is followed by something that looks better, then by the approval, and then it is as bad as before.
			what := r.IntN(27)
			if follows, ok := map[string]int{"save": 21, "milder": 18, "approve": 24}[before]; ok && s.settings.Approval != "off" && r.IntN(4) > 0 {
				what = follows
			}
			// And a decision for a group by the move of one of its hosts, and then by a list on which that could be.
			if follows, ok := map[string]int{"alone": 8, "moved": 0}[before]; ok && r.IntN(2) == 0 {
				if what = follows; before == "alone" {
					if at := slices.IndexFunc(s.hosts, func(h triage.Host) bool {
						return h.ID == s.events[len(s.events)-1].Value || slices.Contains(s.events[len(s.events)-1].Hosts, h.ID)
					}); at >= 0 {
						h = &s.hosts[at]
					}
				}
			}
			before = ""
			switch what {
			case 21, 22, 23:
				// Something about a finding that waits for the second person looks better for a while.
				step = "milder"
				var waiting []*signature
				for _, x := range signed {
					if !x.over && s.world().set(x.set).Asks(s.now) {
						waiting = append(waiting, x)
					}
				}
				if len(waiting) == 0 {
					continue
				}
				x := pick(r, waiting...)
				if k := slices.IndexFunc(waiting, func(x *signature) bool { return len(x.pkgs) > 1 }); k >= 0 && r.IntN(2) == 0 {
					x = waiting[k]
				}
				mine := func(f *flaw) bool { return f.cve == x.cve && f.host == x.host.ID }
				switch op := r.IntN(3); {
				case len(x.pkgs) > 1 && op > 0:
					if k := slices.IndexFunc(s.found, func(f flaw) bool { return mine(&f) && f.pkg != x.choice.Package }); k >= 0 {
						was := s.found[k]
						s.found = slices.DeleteFunc(s.found, func(f flaw) bool { return mine(&f) && f.pkg == was.pkg })
						again = append(again, func() { s.found = append(s.found, was) })
					}
				case op == 0:
					for k := range s.found {
						if f := &s.found[k]; mine(f) && f.level > 1 {
							was := *f
							f.level--
							again = append(again, func() { s.each(was, func(f *flaw) { f.level = was.level }) })
						}
					}
				default:
					for k := range s.found {
						if f := &s.found[k]; f.cve == x.cve && f.fix {
							was := *f
							f.fix = false
							again = append(again, func() { s.each(was, func(f *flaw) { f.fix = true }) })
						}
					}
				}
			case 24, 25, 26:
				step = "as bad as before"
				for _, f := range again {
					f()
				}
				again = nil
			case 18, 19, 20:
				step = "approve"
				k := slices.IndexFunc(s.sets, func(e triage.SetEntry) bool { return e.Kind == triage.SetSaved && s.look().set(e.ID).Asks(s.now) })
				if k < 0 {
					continue
				}
				id := s.sets[k].ID
				w := s.look()
				today := w.OneManySet(id, bob).Today
				e, err := w.ApproveMany(id, today.Fingerprint, bob)
				if err != nil {
					if today.Count == 0 {
						continue
					}
					t.Fatal(err)
				}
				s.sets = append(s.sets, *e)
				approved++
				for _, x := range signed { // the second person signs what is there now
					if x.set != id || x.over {
						continue
					}
					at := slices.IndexFunc(s.hosts, func(h triage.Host) bool { return h.ID == x.host.ID })
					if at < 0 {
						x.over = true
						continue
					}
					pkgs, level, _ := facts(x.cve, x.host.ID)
					if len(x.pkgs) > 1 && x.choice.Package != "" && !slices.ContainsFunc(mustList(t, e.Pairs), func(y triage.Pair) bool {
						return e.Pairs.CVEs[y.CVE] == x.cve && e.Pairs.Hosts[y.Host].ID == x.host.ID
					}) {
						x.over = true // as below: it was listed under another package while it waited
						continue
					}
					if level < x.level || len(pkgs) < len(x.pkgs) || !x.noFix && !fixKnown(x.cve, &s.hosts[at], pkgs) {
						milder++
					}
					x.pkgs, x.level, x.noFix = pkgs, min(level, x.level), x.noFix || !fixKnown(x.cve, &s.hosts[at], pkgs)
				}
			case 0, 1, 2:
				step = "save"
				m := &Many{Choice: triage.Choice{Package: pick(r, "openssl", "bash"), Severity: pick[triage.Level](r, "Low", "Medium", "High"), Group: pick(r, "", "", "Test"), Team: pick(r, "", "", "a"), System: pick(r, "", "", "Debian 12")}, Owner: "a", Reason: "x", Expires: s.now.AddDate(0, 0, 1+r.IntN(25)).Format(time.DateOnly)}
				if r.IntN(3) == 0 {
					m.Choice.Package, m.Choice.NoFix = "", true
					if m.Choice.Severity == "High" {
						m.Choice.Severity = "Medium"
					}
				}
				w := s.look()
				p, list, err := w.PreviewMany(m)
				if err != nil {
					t.Fatal(err)
				}
				if m.Fingerprint = p.Fingerprint; p.Count == 0 {
					continue
				}
				e, err := w.SaveMany(m, list, ann)
				if err != nil {
					t.Fatal(err)
				}
				s.sets = append(s.sets, *e)
				all, _ := e.Pairs.List()
				for _, x := range all {
					at := slices.IndexFunc(s.hosts, func(h triage.Host) bool { return h.ID == e.Pairs.Hosts[x.Host].ID })
					cve := e.Pairs.CVEs[x.CVE]
					pkgs, level, _ := facts(cve, s.hosts[at].ID)
					signed = append(signed, &signature{set: e.ID, cve: cve, host: s.hosts[at], pkgs: pkgs, level: level, noFix: x.NoFix, day: s.now, choice: m.Choice, events: len(s.events)})
					if level == 4 || level == 0 || listedIn(s.exploited, cve) || alone(cve, s.hosts[at].ID, 0, false) {
						t.Fatalf("seed %d: %s on %s can be signed", seed, cve, s.hosts[at].Name)
					}
				}
			case 3:
				step, f.level = "rating", r.IntN(5)
			case 4:
				step = "exploited"
				if cve := f.cve; !listedIn(s.exploited, cve) {
					s.exploited[cve] = Exploit{Added: s.now.Format(time.DateOnly)}
				} else {
					delete(s.exploited, cve)
				}
			case 5:
				step, s.chance[f.cve] = "chance", Probability(r.IntN(2000))*100000
			case 6, 7:
				step = "new finding"
				s.add(fmt.Sprintf("CVE-%d", r.IntN(12)), r.IntN(len(s.hosts)), pick(r, "openssl", "bash"), r.IntN(5), r.IntN(2) == 0)
				s.found[len(s.found)-1].seen = s.now
			case 8:
				step, h.Group = "moved", pick(r, "Test", "Live")
			case 9:
				step = "enrolled again"
				old := h.ID
				h.ID = fmt.Sprintf("%d@%s", 200+r.IntN(1000), h.Name)
				for i := range s.found {
					if s.found[i].host == old {
						s.found[i].host = h.ID
					}
				}
			case 10:
				step = "away or back"
				if len(gone) > 0 {
					s.hosts = append(s.hosts, gone...)
					gone = nil
				} else {
					k := r.IntN(len(s.hosts))
					gone = append(gone, s.hosts[k])
					s.hosts = slices.Delete(s.hosts, k, k+1)
				}
			case 11:
				step, h.OS = "system", pick(r, "Ubuntu 22.04", "Debian 12")
			case 12:
				step, h.Name = "name", pick(r, h.Name, h.Name+"x", strings.ToUpper(h.Name))
				if len(signed) > 0 { // upper and lower case are the same name
					for _, x := range signed {
						if x.host.ID == h.ID && strings.EqualFold(x.host.Name, h.Name) {
							x.host.Name = h.Name
						}
					}
				}
			case 13:
				step = "alone"
				scope, value, on := "host", f.host, []string{f.host}
				if at := slices.IndexFunc(s.hosts, func(h triage.Host) bool { return h.ID == f.host }); at >= 0 && r.IntN(2) == 0 {
					// For a group, with the hosts that are in it now: they stay in the decision when they move.
					scope, value = "group", s.hosts[at].Group
					for _, h := range s.hosts {
						if pkgs, _, _ := facts(f.cve, h.ID); h.Group == value && h.ID != f.host && len(pkgs) > 0 {
							on = append(on, h.ID)
						}
					}
				}
				s.events = append(s.events, triage.Event{ID: fmt.Sprint("e", len(s.events)), CVE: f.cve, Scope: scope, Value: value, Hosts: on, State: pick[triage.State](r, "Risk accepted", "Investigating", "Duplicate"), MaxSeverity: pick[triage.Level](r, "Low", "Critical"), Severity: "Low", Actor: "bob", At: s.now.Format(timeText), Expires: s.now.AddDate(0, 0, 1+r.IntN(3)).Format(time.DateOnly)})
			case 14, 15:
				step = "repaired"
				s.found = slices.Delete(s.found, 0, 1+r.IntN(2))
			case 16:
				step = "days"
				s.now = s.now.AddDate(0, 0, 1+r.IntN(4))
				s.kev.Read, s.epss.Read = s.now, s.now
			case 17:
				step = "revoke"
				if k := len(s.sets); k > 0 {
					if e, err := s.look().EndMany(s.sets[r.IntN(k)].ID, "", false, bob); err == nil {
						s.sets = append(s.sets, *e)
					}
				}
			}
			check(step)
			before = step
		}
	}
	if accepted < 1000 || over < 1000 || approved < 50 || milder < 50 {
		t.Errorf("only %d were accepted, %d came back, %d were approved and %d were milder then, so this shows nothing", accepted, over, approved, milder)
	}
	t.Logf("%d accepted, %d out again, %d approvals, %d milder at the approval", accepted, over, approved, milder)
}

func mustList(t *testing.T, p *triage.Pairs) []triage.Pair {
	t.Helper()
	list, err := p.List()
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// each changes the finding of a package, wherever it stands in the list now.
func (s *manySite) each(was flaw, change func(*flaw)) {
	for k := range s.found {
		if f := &s.found[k]; f.cve == was.cve && f.host == was.host && f.pkg == was.pkg {
			change(f)
		}
	}
}

func listedIn(list map[string]Exploit, cve string) bool {
	_, ok := list[cve]
	return ok
}
