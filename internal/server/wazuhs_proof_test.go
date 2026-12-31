package server

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Only a list of the server that reported a finding proves its repair. In these tests the list of the other server has the
// program in a version without the flaw: from before, or because it is another machine with the same name and address.

const (
	early = "CVE-2026-1" // both servers can have it
	late  = "CVE-2026-2" // one of them reports it
)

func onDuo(t *testing.T, do func(t *testing.T, d *duo)) {
	quietly(t)
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(26 * 365 * 24 * time.Hour)
		d := newDuo(t, 24*time.Hour)
		defer d.db.Close()
		d.clock = time.Hour
		do(t, d)
	})
}

// twinAgent adds an agent. Programs are "name version", and none means that the server has no lists.
func twinAgent(w *wazuhtest.Server, id, name string, programs ...string) {
	w.SetAgent(agentAt(id, name, "10.0.0.5"))
	if len(programs) == 0 {
		return
	}
	for i := range 40 {
		w.SetProgram(id, fmt.Sprintf("base-%d", i), "1")
	}
	for _, p := range programs {
		program, version, _ := strings.Cut(p, " ")
		w.SetProgram(id, program, version)
	}
}

// others are hosts of a server without lists.
func others(w *wazuhtest.Server, prefix string) {
	for n := 101; n < 106; n++ {
		id, name := fmt.Sprint(n), fmt.Sprint(prefix, n)
		w.SetAgent(agentAt(id, name, fmt.Sprintf("10.%d.0.%d", len(prefix), n)))
		w.Write(flaw(id, name, "CVE-2026-900", "common"), false)
	}
}

func disconnect(w *wazuhtest.Server, id, name string) {
	a := agentAt(id, name, "10.0.0.5")
	a.Status, a.Seen = "disconnected", time.Now()
	w.SetAgent(a)
}

func loseRecord(w *wazuhtest.Server, id, cve, pkg string) {
	w.Delete((&wazuhtest.Record{Agent: id, Package: pkg, CVE: cve}).Key(), false)
}

func (d *duo) on(cve string) (hosts []string) {
	d.Helper()
	for f := range d.open() {
		if c, host, _ := strings.Cut(f, " "); c == cve {
			hosts = append(hosts, host)
		}
	}
	slices.Sort(hosts)
	return hosts
}

// expect tells where a finding is open and that nothing counts as fixed.
func (d *duo) expect(when, cve string, hosts ...string) {
	d.Helper()
	equal(d.T, when+": open", d.on(cve), hosts)
	equal(d.T, when+": fixed", d.fixes(), []string(nil))
}

// shared is a machine that both servers know. The second one reports a flaw, and the list of the first one has its program
// in a repaired version.
func shared(d *duo) {
	fill(d.x, "pc-")
	fill(d.y, "other-machine-")
	twinAgent(d.x, "001", "pc", "early 1", "late 9")
	twinAgent(d.y, "007", "pc", "early 1", "late 1")
	d.x.Write(flaw("001", "pc", early, "early"), false)
	d.y.Write(flaw("007", "pc", early, "early"), false)
	d.y.Write(flaw("007", "pc", late, "late"), false)
	d.rounds(8)
	d.expect("at first", late, "001@pc")
}

func (d *duo) remove() {
	d.Helper()
	before := d.before()
	next, err := d.putTogether(d.Context(), before, &handed{part: triage.Part{Key: secondKey}, gone: true})
	ok(d.T, err)
	d.keep(before, next, time.Now())
	d.links.all = nil
}

func (d *duo) first(n int) {
	d.Helper()
	for range n {
		ok(d.T, d.readX())
		time.Sleep(d.clock)
	}
}

// What only a server reported that is removed from the settings leaves with it. It is not open, and it is no fix.
func TestFindingsLeaveWithTheirServer(t *testing.T) {
	for _, waits := range []bool{false, true} {
		t.Run(fmt.Sprint("waits: ", waits), func(t *testing.T) {
			onDuo(t, func(t *testing.T, d *duo) {
				shared(d)
				if waits {
					loseRecord(d.y, "007", late, "late")
					d.rounds(3)
					d.expect("lost", late, "001@pc")
				}
				d.remove()
				d.expect("removed", late)
				d.first(24 * 5)
				d.expect("days later", late)
				d.expect("what the first reports", early, "001@pc")
				rows, err := d.db.Pending(t.Context())
				ok(t, err)
				equal(t, "what waits", len(rows), 0)
				d.links.all = []*link{d.link()}
				d.rounds(8)
				if !waits {
					d.expect("added again", late, "001@pc")
				}
			})
		})
	}
}

// A server without lists of programs proves nothing, and the list of another server does not either, in both directions.
func TestAListOfAnotherServerProvesNothing(t *testing.T) {
	for _, first := range []bool{false, true} {
		t.Run(fmt.Sprint("the first one has no lists: ", first), func(t *testing.T) {
			onDuo(t, func(t *testing.T, d *duo) {
				with, without, id, old := d.x, d.y, "007", "001"
				if first {
					with, without, id, old = d.y, d.x, "001", "007"
				}
				fill(with, "pc-")
				others(without, "other-machine-")
				twinAgent(with, old, "pc", "early 1", "late 9")
				twinAgent(without, id, "pc")
				without.Write(flaw(id, "pc", early, "early"), false)
				without.Write(flaw(id, "pc", late, "late"), false)
				d.rounds(4)
				disconnect(with, old, "pc")
				d.rounds(4)
				d.expect("at first", late, "001@pc")
				loseRecord(without, id, late, "late")
				d.rounds(24 * 5)
				d.expect("lost", late, "001@pc")
			})
		})
	}
}

// The agent that was reported is deleted, or has another name. The machine is still known to the other server, and what is
// open there stays open: nobody has seen a repair. A new agent at the same server decides again.
func TestAnAgentLeavesItsServer(t *testing.T) {
	for _, how := range []string{"deleted", "renamed", "deleted while it waits", "renamed while it waits"} {
		t.Run(how, func(t *testing.T) {
			onDuo(t, func(t *testing.T, d *duo) {
				shared(d)
				disconnect(d.x, "001", "pc")
				if strings.HasSuffix(how, "waits") {
					loseRecord(d.y, "007", late, "late")
					d.rounds(80)
					d.expect("lost", late, "001@pc")
				}
				if strings.HasPrefix(how, "deleted") {
					d.y.SetAgent(wazuhtest.Agent{ID: "007"})
					d.y.Wipe("007")
				} else {
					d.y.SetAgent(agentAt("007", "new-name", "10.0.0.5"))
					d.y.Wipe("007")
					d.y.Write(flaw("007", "new-name", early, "early"), false)
				}
				d.rounds(24 * 5)
				d.expect("days later", late, "001@pc")
				time.Sleep(200 * 24 * time.Hour)
				d.rounds(3)
				ok(t, d.db.PruneChanges(t.Context(), time.Now().AddDate(0, 0, -90).Format(time.DateOnly)))
				d.rounds(3)
				d.expect("months later", late, "001@pc")
				twinAgent(d.y, "008", "pc", "early 1", "late 1")
				d.y.Write(flaw("008", "pc", early, "early"), false)
				d.rounds(48)
				d.expect("enrolled again", late, "001@pc")
				d.y.SetProgram("008", "late", "9")
				d.rounds(48)
				equal(t, "open", d.on(late), []string(nil))
				equal(t, "fixed", d.fixes(), []string{late + " 001@pc"})
			})
		})
	}
}

// The other server reports the same CVE, but in another package. The one that only the agent had that left is not repaired
// with it.
func TestAnotherPackageOfTheAgentThatLeft(t *testing.T) {
	onDuo(t, func(t *testing.T, d *duo) {
		fill(d.x, "pc-")
		fill(d.y, "other-machine-")
		twinAgent(d.x, "001", "pc", "keep 1", "early 1", "late 9")
		twinAgent(d.y, "007", "pc", "keep 1", "early 1", "late 1")
		d.x.Write(flaw("001", "pc", "CVE-2026-3", "keep"), false)
		d.x.Write(flaw("001", "pc", early, "early"), false)
		d.y.Write(flaw("007", "pc", early, "late"), false)
		d.rounds(8)
		d.y.SetAgent(wazuhtest.Agent{ID: "007"})
		d.y.Wipe("007")
		d.rounds(48)
		d.expect("without the agent", early, "001@pc")
		loseRecord(d.x, "001", early, "early")
		d.x.SetProgram("001", "early", "9")
		d.rounds(48)
		d.expect("the package of the first is repaired", early, "001@pc")
	})
}

// The first server loses a finding while the second one still reports it. Its proof is needed too, although it is the second
// that lost it last.
func TestBothServersHaveToProveTheRepair(t *testing.T) {
	onDuo(t, func(t *testing.T, d *duo) {
		shared(d)
		loseRecord(d.x, "001", early, "early")
		d.rounds(48)
		loseRecord(d.y, "007", early, "early")
		d.y.SetProgram("007", "early", "9")
		d.rounds(48)
		d.expect("one list shows it", early, "001@pc")
		d.x.SetProgram("001", "early", "9")
		d.rounds(48)
		equal(t, "open", d.on(early), []string(nil))
		equal(t, "fixed", d.fixes(), []string{early + " 001@pc"})
	})
}

// A program that is back opens its finding again, whatever is with the other server.
func TestBackWhileTheFirstServerIsAway(t *testing.T) {
	triage.RemovalProves = true // as earlier versions did, and their fixes are still there
	defer func() { triage.RemovalProves = false }()
	for _, name := range []string{"only-here", "pc"} {
		t.Run(name, func(t *testing.T) {
			onDuo(t, func(t *testing.T, d *duo) {
				fill(d.x, "pc-")
				fill(d.y, "other-machine-")
				host := secondKey + ".007@" + name
				if name == "pc" {
					twinAgent(d.x, "001", "pc", "keep 1")
					host = "001@pc"
				}
				twinAgent(d.y, "007", name, "keep 1", "late 1")
				d.y.Write(flaw("007", name, early, "keep"), false)
				d.y.Write(flaw("007", name, late, "late"), false)
				d.rounds(8)
				loseRecord(d.y, "007", late, "late")
				d.y.SetProgram("007", "late", "")
				d.rounds(72)
				equal(t, "fixed", d.fixes(), []string{late + " " + host})
				d.x.Before = func(string) int { return 500 }
				d.y.SetProgram("007", "late", "1")
				for range 48 {
					if d.readX() == nil {
						t.Fatal("a server that is away was read")
					}
					ok(t, d.readY())
					time.Sleep(d.clock)
				}
				d.expect("back", late, host)
			})
		})
	}
}

// A decision covers what whoever made it could see. When a second server brings the same finding to the host later, it needs
// a decision of its own: that can be another machine with the same name and address.
func TestADecisionIsNotForWhatAnotherServerBrings(t *testing.T) {
	onDuo(t, func(t *testing.T, d *duo) {
		fill(d.x, "pc-")
		fill(d.y, "other-machine-")
		twinAgent(d.x, "001", "pc", "early 1", "mine 1")
		d.x.Write(flaw("001", "pc", early, "early"), false)
		d.x.Write(flaw("001", "pc", "CVE-2026-3", "mine"), false)
		d.rounds(3)
		n := 0
		accept := func(scope, value, cve string) {
			t.Helper()
			n++
			state, reason, owner, day := triage.State("Risk accepted"), "it is isolated", "me", time.Now().AddDate(0, 0, 60).Format(time.DateOnly)
			p, err := d.now.Load().Propose(&app.Request{CVE: cve, Scope: scope, Value: value, Severity: "all", Terms: app.Terms{State: &state, Reason: &reason, Owner: &owner, Expires: &day}}, &app.User{Name: "A", Actor: "a", Edit: true, Admin: true})
			ok(t, err)
			p.Event.At, p.Event.ID = time.Now().UTC().Format(time.RFC3339), fmt.Sprintf("00000000-0000-4000-8000-%012d", n)
			ok(t, d.db.Append(t.Context(), []triage.Event{p.Event}, len(d.db.Events()), ""))
			d.rounds(1)
		}
		state := func(host, cve string) string {
			t.Helper()
			page, err := d.now.Load().HostPage(host)
			ok(t, err)
			for _, c := range page.CVEs {
				if c.ID == cve {
					return string(c.State)
				}
			}
			return "not there"
		}
		accept("host", "001@pc", early)
		accept("all", "*", "CVE-2026-3")
		equal(t, "decided", state("001@pc", early), "Risk accepted")
		twinAgent(d.y, "007", "pc", "early 1", "late 1")
		d.y.Write(flaw("007", "pc", early, "early"), false)
		d.rounds(3)
		equal(t, "one host", d.on(early), []string{"001@pc"})
		equal(t, "with the second server", state("001@pc", early), "Needs review")
		equal(t, "what only the first one reports", state("001@pc", "CVE-2026-3"), "Risk accepted")
		loseRecord(d.y, "007", early, "early")
		d.rounds(3)
		equal(t, "while it waits for the second one", state("001@pc", early), "Needs review")
		accept("host", "001@pc", early)
		equal(t, "decided for both", state("001@pc", early), "Risk accepted")
		// The machine goes on under the other ID, with what was decided about it.
		d.x.SetAgent(wazuhtest.Agent{ID: "001"})
		d.x.Wipe("001")
		d.rounds(80)
		equal(t, "the host now", d.on(early), []string{secondKey + ".007@pc"})
		equal(t, "without the first agent", state(secondKey+".007@pc", early), "Risk accepted")
	})
}
