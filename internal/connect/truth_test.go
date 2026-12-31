package connect

import (
	"context"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/assets"
	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

type twoTasks struct {
	units []Unit
	list  map[string]report.Report
}

func (x *twoTasks) Check(context.Context) (string, error) { return "", nil }
func (x *twoTasks) List(context.Context, string) (*Listing, error) {
	return &Listing{Units: append([]Unit{}, x.units...)}, nil
}
func (x *twoTasks) Get(_ context.Context, u *Unit) ([]report.Report, error) {
	r := x.list[u.Key]
	r.Findings = append([]report.Finding{}, r.Findings...)
	r.Method = "task " + u.Key
	return []report.Report{r}, nil
}

// A task that runs twice a year and one that runs every week look for other things on the same host. Both are listed.
func TestTruthRareTask(t *testing.T) {
	x := &twoTasks{list: map[string]report.Report{}}
	r := newRounds(greenboneKind, x)
	scan := func(task, version, cve string) {
		x.list[task] = report.Report{Scanner: "greenbone", Asset: report.Asset{Kind: "host", Address: "10.0.0.5", Name: "web"}, Scanned: r.now, Findings: []report.Finding{{CVE: cve, Package: "p", Severity: "High"}}}
		for i := range x.units {
			if x.units[i].Key == task {
				x.units[i].Version = version
				return
			}
		}
		x.units = append(x.units, Unit{Key: task, Version: version})
	}
	scan("full", "1", "CVE-2026-1")
	scan("weekly", "1", "CVE-2026-2")
	if _, err := r.round(t); err != nil {
		t.Fatal(err)
	}
	r.now = r.now.Add(91 * 24 * time.Hour)
	scan("weekly", "2", "CVE-2026-2")
	if _, err := r.round(t); err != nil {
		t.Fatal(err)
	}
	if len(r.fixed) > 0 && !r.quiet {
		t.Errorf("WRONG: the task is still there and nobody looked again, but it counts as fixed: %v", r.fixed)
	}
}

// The password of one task ends, while another one, which looks for other things, still signs in to the same host.
func TestTruthOneTaskSignsIn(t *testing.T) {
	x := &twoTasks{list: map[string]report.Report{}, units: []Unit{{Key: "full", Version: "1"}, {Key: "small", Version: "1"}}}
	r := newRounds(greenboneKind, x)
	of := func(noSignIn string, cves ...string) report.Report {
		out := report.Report{Scanner: "greenbone", Asset: report.Asset{Kind: "host", Address: "10.0.0.5", Name: "web"}, Scanned: r.now, NoSignIn: noSignIn, Look: report.Look{Host: "answered", Finished: "yes", Feed: "1"}}
		for _, cve := range cves {
			out.Findings = append(out.Findings, report.Finding{CVE: cve, Package: "p", Severity: "High"})
		}
		return out
	}
	x.list["full"], x.list["small"] = of("", "CVE-2026-1"), of("", "CVE-2026-2")
	if _, err := r.round(t); err != nil {
		t.Fatal(err)
	}
	first := *r.last["host:A/10.0.0.5"]
	r.now = r.now.Add(24 * time.Hour)
	x.list["full"], x.units[0].Version = of("Greenbone could not sign in to this host with SSH"), "2"
	if _, err := r.round(t); err != nil {
		t.Fatal(err)
	}
	second := *r.last["host:A/10.0.0.5"]
	if fixed := takeBoth(t, first, second); len(fixed) > 0 {
		t.Errorf("WRONG: the scan that had it could not sign in, but the merged report says it did: %v", fixed)
	}
	// Both sign in again and do not find it. That is a fix, although the reports are made from two scans.
	for i := range x.units {
		r.now = r.now.Add(24 * time.Hour)
		x.list[x.units[i].Key], x.units[i].Version = of("", map[string][]string{"small": {"CVE-2026-2"}}[x.units[i].Key]...), "3"
	}
	if _, err := r.round(t); err != nil {
		t.Fatal(err)
	}
	if fixed := takeBoth(t, first, *r.last["host:A/10.0.0.5"]); len(fixed) != 1 || fixed[0].CVE != "CVE-2026-1" {
		t.Errorf("both have looked again: %v", fixed)
	}
}

// takeBoth gives two reports to the assets, as the app does, and returns what counts as fixed.
func takeBoth(t *testing.T, list ...report.Report) (fixed []triage.Change) {
	t.Helper()
	set, now := assets.Empty(), time.Now().Add(24*365*time.Hour)
	for _, r := range list {
		r.Findings = append([]report.Finding{}, r.Findings...)
		c := set.Change()
		now = now.Add(time.Hour)
		_, err := c.Take(&r, &assets.Handed{Now: now, From: []string{"A"}, GroupOf: func(_, _, own string) string { return own }, Judge: func(*triage.Change, *triage.Host, int) {},
			Waiting: func(string) ([]triage.Pending, error) { return nil, nil }, Texts: func(string) ([]byte, error) { return nil, nil }})
		ok(t, err)
		rows, err := c.Rows(now)
		ok(t, err)
		set, fixed = c.Saved(rows), c.Fixed
	}
	return fixed
}

// Another server or account can have something else under the same names, so what is missing then is no fix.
func TestAnotherServerReadsSomethingElse(t *testing.T) {
	of := func(address, user string) string {
		return (&Config{Kind: trivyKind, Address: address, Username: user}).reads()
	}
	one := of("https://one.example", "a")
	if one != of("https://ONE.example/", "a") {
		t.Error("the same address, written in another way")
	}
	if one == of("https://two.example", "a") || one == of("https://one.example", "b") {
		t.Error("another server or account counts as the same")
	}
}
