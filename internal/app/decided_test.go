package app

import (
	"fmt"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// diary is a small fleet from day to day, with the figures and the history that the days leave behind. It begins on 1 March 2027
// with two medium findings on each of four hosts.
type diary struct {
	*manySite
	db *store.Store
}

func newDiary(t *testing.T) *diary {
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return &diary{newManySite(t), db}
}

func (d *diary) must(err error) {
	d.t.Helper()
	if err != nil {
		d.t.Fatal(err)
	}
}

func (d *diary) today() string { return d.now.Format(time.DateOnly) }

// sleep ends some days with the figures that they have.
func (d *diary) sleep(days int) {
	d.t.Helper()
	for range days {
		d.must(d.look().RecordDay(d.t.Context(), d.db, d.today()))
		d.now = d.now.AddDate(0, 0, 1)
	}
}

// accept takes the risk of a CVE on all hosts there are, and with later also on those that come.
func (d *diary) accept(id, cve string, later bool) {
	e := triage.Event{ID: id, CVE: cve, Scope: "all", Value: "*", Severity: "Critical", MaxSeverity: "Critical", State: accepted, Expires: "2027-12-01", Owner: "a", Actor: "ann", At: store.Stamp(d.now), Future: later}
	for _, h := range d.hosts {
		e.Hosts = append(e.Hosts, h.ID)
	}
	d.events = append(d.events, e)
}

// acceptMany takes the risk of everything that there is with one decision.
func (d *diary) acceptMany() {
	d.t.Helper()
	d.kev.Read, d.epss.Read = d.now, d.now
	m := openssl()
	m.Expires = "2027-04-20"
	d.sign(m)
}

func (d *diary) revoke(id string) {
	d.events = append(d.events, triage.Event{ID: id + "-end", Revokes: id, CVE: d.events[0].CVE, State: "Revoked", Actor: "ann", At: store.Stamp(d.now)})
}

func (d *diary) take(cve string, host int) triage.Change {
	d.t.Helper()
	i := slices.IndexFunc(d.found, func(f flaw) bool { return f.cve == cve && f.host == d.hosts[host].ID })
	if i < 0 {
		d.t.Fatalf("%s is not on host %d", cve, host)
	}
	f := d.found[i]
	d.found = slices.Delete(d.found, i, i+1)
	return triage.Change{CVE: cve, Host: f.host, Name: d.hosts[host].Name, Group: d.hosts[host].Group, Severity: f.level, Pkg: f.pkg, Days: int(d.now.Sub(f.seen).Hours() / 24)}
}

// fix updates the package of a finding, with a record of what was seen or without one.
func (d *diary) fix(cve string, host int, seen bool) {
	d.t.Helper()
	c := d.take(cve, host)
	if seen {
		c.Proof = &triage.Proof{By: triage.Wazuh, Again: true}
	}
	d.must(d.db.AddChanges(d.t.Context(), store.Fixed, d.today(), []triage.Change{c}))
}

func (d *diary) back(cve string, host int) {
	d.t.Helper()
	d.add(cve, host, "openssl", 2, false)
	d.found[len(d.found)-1].seen = d.now
	d.must(d.db.AddChanges(d.t.Context(), store.Reopened, d.today(), []triage.Change{{CVE: cve, Host: d.hosts[host].ID, Name: d.hosts[host].Name, Group: d.hosts[host].Group, Severity: 2}}))
}

func (d *diary) report(from, to string) *Management {
	d.t.Helper()
	w := d.look()
	p, err := w.PeriodOf(url.Values{"period": {"dates"}, "from": {from}, "to": {to}})
	d.must(err)
	m, err := w.Management(d.t.Context(), d.db, p, "", "", 730)
	d.must(err)
	return m
}

// The reasons beside the number of open findings name what happened: an acceptance that nobody ended has not ended, whatever
// became of its finding.
func TestTheReasonsNameWhatHappened(t *testing.T) {
	for _, c := range []struct {
		name                  string
		before, during, after func(d *diary)
		why                   string
	}{
		{name: "nothing"},
		{name: "a fix", during: func(d *diary) { d.fix("CVE-1", 0, true) }, why: "−1 fixed"},
		{name: "a fix without a record of what was seen", during: func(d *diary) { d.fix("CVE-1", 0, false) }, why: "0 fixed, −1 gone without a record of what was seen"},
		{name: "a fix that did not last", during: func(d *diary) { d.fix("CVE-1", 0, true); d.sleep(2); d.back("CVE-1", 0) }, why: "0 fixed, −1 gone and found again later, +1 came back"},
		{name: "a fix that did not last, and one that did", during: func(d *diary) {
			d.fix("CVE-1", 0, true)
			d.sleep(2)
			d.back("CVE-1", 0)
			d.sleep(2)
			d.fix("CVE-1", 0, true)
		}, why: "−1 fixed, −1 gone and found again later, +1 came back"},
		{name: "a fix that did not last longer than the time", during: func(d *diary) { d.fix("CVE-1", 0, true) }, after: func(d *diary) { d.back("CVE-1", 0) }, why: "−1 fixed"},
		{name: "an accepted finding is fixed", before: func(d *diary) { d.accept("e", "CVE-1", false) }, during: func(d *diary) { d.fix("CVE-1", 0, true) }, why: "−1 fixed, +1 already closed by a decision"},
		{name: "a host with an accepted finding leaves", before: func(d *diary) { d.accept("e", "CVE-1", false) }, during: func(d *diary) { d.hosts = d.hosts[1:] },
			why: "0 fixed, −2 on hosts that left, +1 already closed by a decision"},
		{name: "an accepted finding is not reported any more", before: func(d *diary) { d.accept("e", "CVE-1", false) }, during: func(d *diary) {
			c := d.take("CVE-1", 0)
			c.Why = triage.WhyQuiet
			d.must(d.db.AddLeft(d.t.Context(), d.today(), []triage.Change{c}))
		}, why: "0 fixed, −1 no longer reported, +1 already closed by a decision"},
		{name: "somebody accepts", during: func(d *diary) { d.accept("e", "CVE-1", false) }, why: "0 fixed, −2 accepted"},
		{name: "an acceptance is ended", before: func(d *diary) { d.accept("e", "CVE-1", false) }, during: func(d *diary) { d.revoke("e") }, why: "0 fixed, +2 not accepted any more"},
		{name: "one ends and one begins", before: func(d *diary) { d.accept("e", "CVE-1", false) }, during: func(d *diary) { d.revoke("e"); d.accept("f", "CVE-2", false); d.accept("g", "CVE-3", false) },
			why: "0 fixed, −2 accepted"},
		{name: "an acceptance runs out", before: func(d *diary) { d.accept("e", "CVE-1", false); d.events[0].Expires = "2027-03-12" }, why: "0 fixed, +2 not accepted any more"},
		{name: "it is known to be exploited since", before: func(d *diary) { d.accept("e", "CVE-1", false) }, during: func(d *diary) { d.exploited["CVE-1"] = Exploit{Added: d.today()} },
			why: "0 fixed, +2 not accepted any more"},
		{name: "another decision in its place", before: func(d *diary) { d.accept("e", "CVE-1", false) }, during: func(d *diary) {
			d.revoke("e")
			d.accept("f", "CVE-1", false)
			d.events[len(d.events)-1].State = "Not affected"
		}, why: "0 fixed, +2 not accepted any more, −2 closed by other decisions"},
		{name: "a new finding under a rule for later hosts", before: func(d *diary) { d.accept("e", "CVE-1", true) }, during: func(d *diary) {
			d.add("CVE-1", 2, "openssl", 2, false)
			d.found[len(d.found)-1].seen = d.now
		}, why: "0 fixed, +1 new, −1 already closed by a decision"},
		{name: "accepted, and fixed after the time", during: func(d *diary) { d.accept("e", "CVE-1", false) }, after: func(d *diary) { d.fix("CVE-1", 0, true) }, why: "0 fixed, −2 accepted"},
		{name: "accepted, and back after the time", during: func(d *diary) { d.accept("e", "CVE-1", false) }, after: func(d *diary) {
			d.fix("CVE-1", 0, true)
			d.sleep(1)
			d.back("CVE-1", 0)
		}, why: "0 fixed, −2 accepted"},
		{name: "accepted after the time", after: func(d *diary) { d.accept("e", "CVE-1", false) }},
		{name: "many with one decision", during: (*diary).acceptMany, why: "0 fixed, −8 accepted"},
		{name: "many with one decision, and one of them is fixed", before: (*diary).acceptMany, during: func(d *diary) { d.fix("CVE-1", 0, true) },
			why: "−1 fixed, +1 already closed by a decision"},
		{name: "many with one decision, and one of them is fixed after the time", during: (*diary).acceptMany, after: func(d *diary) { d.fix("CVE-1", 0, true) }, why: "0 fixed, −8 accepted"},
		{name: "one of many comes back", before: (*diary).acceptMany, during: func(d *diary) { d.fix("CVE-1", 0, true); d.sleep(2); d.back("CVE-1", 0) },
			why: "0 fixed, −1 gone and found again later, +1 came back, +1 already closed by a decision"},
		{name: "the decision for many is ended", before: (*diary).acceptMany, during: func(d *diary) {
			w := d.look()
			e, err := w.EndMany(d.sets[0].ID, "", false, &User{Name: "Ann", Actor: "ann", Edit: true})
			d.must(err)
			d.sets = append(d.sets, *e)
		}, why: "0 fixed, +8 not accepted any more"},
	} {
		// The same is said on the last day of the time and later.
		for _, wait := range []int{0, 5} {
			if wait == 0 && c.after != nil {
				continue
			}
			t.Run(fmt.Sprintf("%s, %d days later", c.name, wait), func(t *testing.T) {
				d := newDiary(t)
				do := func(step func(*diary)) {
					if step != nil {
						step(d)
					}
				}
				do(c.before)
				d.sleep(9) // the time begins on 10 March
				do(c.during)
				d.sleep(12)
				last := d.today()
				if wait > 0 {
					d.sleep(1)
					do(c.after)
					d.sleep(wait)
				}
				m := d.report("2027-03-10", last)
				if m.Why != c.why {
					t.Errorf("%q, expected %q: %+v", m.Why, c.why, m.Parts)
				}
				p := m.Parts
				if sum := p.New + p.Reopened + p.Fixed + p.CameBack + p.Unproven + p.Gone + p.Unreported + p.Accepted + p.Decided + p.Joined + p.Left + p.Closed + p.Other; sum != *m.Open.Now-*m.Open.Then {
					t.Errorf("the parts are %d, and the change is %d", sum, *m.Open.Now-*m.Open.Then)
				}
				if p.Fixed != -m.Fixes.Fixed || m.Fixed.Findings != m.Fixes.Fixed || m.Balance.All.Fixed != m.Fixes.Fixed || m.Repairs.Levels[0].Fixes != m.Fixes.Fixed {
					t.Errorf("fixes: %d in the reasons, %d by package, %d in the table, %d in the time to fix, and %d", -p.Fixed, m.Fixed.Findings, m.Balance.All.Fixed, m.Repairs.Levels[0].Fixes, m.Fixes.Fixed)
				}
			})
		}
	}
}
