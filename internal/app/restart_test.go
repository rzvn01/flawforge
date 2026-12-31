package app

import (
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Three hosts with the same two flaws of the kernel. On "old" and on "other" Wazuh reports them no more, and the kernel
// before still runs: a restart is needed. On "new" Wazuh reports them still. "none" does not say which kernel runs.
func restartSite(t *testing.T, events ...triage.Event) *World {
	t.Helper()
	const red, old = "Red Hat Enterprise Linux 9.8 (Plow)", "5.14.0-687.65.1.el9_8"
	uname := triage.UnameOf("Linux |a |" + old + ".x86_64 |#1 SMP |x86_64")
	b := triage.NewBuilder()
	for _, h := range []triage.Host{{ID: "001@old", Name: "old", Group: "ga"}, {ID: "002@other", Name: "other", Group: "gb"}, {ID: "003@new", Name: "new", Group: "ga"}, {ID: "004@none", Name: "none", Group: "ga"}} {
		h.OS, h.Agent = red, &triage.Agent{Status: "active", Kernel: uname}
		if h.Name == "none" {
			h.Agent.Kernel = nil
		}
		for _, cve := range []string{"CVE-1", "CVE-2"} {
			b.Add(&h, &triage.Record{CVE: cve, Package: "kernel-core", Version: old, Severity: "High", Seen: noon.AddDate(0, 0, -3)})
		}
		b.Add(&h, &triage.Record{CVE: "CVE-3", Package: "openssl", Version: "1", Severity: "High", Seen: noon.AddDate(0, 0, -3)})
	}
	inv := b.Finish(noon)
	losses := map[int]*triage.Loss{}
	for _, host := range []string{"001@old", "002@other"} {
		for _, cve := range []string{"CVE-1", "CVE-2"} {
			at := inv.Finding(inv.CVE(cve), inv.Host(host))
			losses[at] = &triage.Loss{Since: noon.AddDate(0, 0, -1), Waiting: &triage.Pending{Change: triage.Change{CVE: cve, Host: host, Day: "2027-02-28"}, Program: "kernel", Version: old + ".x86_64", Sure: true, Runs: true, Kept: noon}}
		}
	}
	// Another program that is still there is no kernel that runs.
	losses[inv.Finding(inv.CVE("CVE-3"), inv.Host("001@old"))] = &triage.Loss{Since: noon, Waiting: &triage.Pending{Change: triage.Change{CVE: "CVE-3", Host: "001@old", Day: "2027-02-28"}, Program: "openssl", Version: "1", Sure: true, Kept: noon}}
	inv.SetLost(losses)
	s := config.Standard()
	s.Owners, s.HostOwners = map[string]string{"a": "A", "b": "B"}, []triage.TeamRule{{Match: "ga", Team: "a"}, {Match: "gb", Team: "b"}}
	return NewWorld(inv, events, &s, nil, nil, 7, 7, func() time.Time { return noon })
}

func restartOf(t *testing.T, w *World, q string) map[string]int {
	t.Helper()
	query, err := url.ParseQuery(q)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, h := range w.hosts(query, &User{}, "") {
		out[h.Name] = h.Restart
	}
	return out
}

func TestRestartNeeded(t *testing.T) {
	w := restartSite(t)
	if got := restartOf(t, w, ""); len(got) != 4 || got["old"] != 2 || got["other"] != 2 || got["new"] != 0 || got["none"] != 0 {
		t.Errorf("all hosts: %v", got)
	}
	if got := restartOf(t, w, "restart=yes"); len(got) != 2 || got["old"] != 2 || got["other"] != 2 {
		t.Errorf("the filter: %v", got)
	}
	for name, want := range map[string]struct {
		running string
		restart []string
	}{"001@old": {"5.14.0-687.65.1.el9_8.x86_64", []string{"CVE-1", "CVE-2"}}, "003@new": {"5.14.0-687.65.1.el9_8.x86_64", []string{}}, "004@none": {"", []string{}}} {
		page, err := w.HostPage(name)
		if err != nil {
			t.Fatal(err)
		}
		if k := page.Kernel; k == nil || k.Running != want.running || !slices.Equal(k.Restart, want.restart) {
			t.Errorf("%s: %+v, want %+v", name, k, want)
		}
	}
	// The view changes nothing: every finding is open as before, and none counts as fixed.
	for _, s := range w.Sum.Hosts {
		if s.Open != 3 || s.Total != 3 {
			t.Errorf("WRONG: %s has %d open of %d", w.Inv.Hosts[s.N].Name, s.Open, s.Total)
		}
	}
}

// A finding that somebody closed is not counted: the list is about what is open.
func TestRestartNeededOnlyForOpenFindings(t *testing.T) {
	closed := triage.Event{ID: "e", CVE: "CVE-1", Scope: "host", Value: "001@old", Hosts: []string{"001@old"}, State: "Risk accepted", MaxSeverity: "High", Expires: "2028-01-01", Actor: "x", At: "2027-02-28T00:00:00.000Z"}
	w := restartSite(t, closed)
	if got := restartOf(t, w, "restart=yes"); got["old"] != 1 || got["other"] != 2 {
		t.Errorf("%v", got)
	}
	if page, err := w.HostPage("001@old"); err != nil || page.Kernel == nil || !slices.Equal(page.Kernel.Restart, []string{"CVE-2"}) {
		t.Errorf("%v %+v", err, page.Kernel)
	}
}

// Somebody who sees only the hosts of a team learns nothing about the others: no row, no number.
func TestRestartNeededOfOneTeam(t *testing.T) {
	w := restartSite(t)
	cut, from := w.Inv.Part(w.HostsOf([]string{"a"}))
	p, err := w.Part([]string{"a"}, cut, from)
	if err != nil {
		t.Fatal(err)
	}
	if got := restartOf(t, p, "restart=yes"); len(got) != 1 || got["old"] != 2 {
		t.Errorf("the hosts of team a: %v", got)
	}
	if got := restartOf(t, p, ""); len(got) != 3 || got["other"] != 0 {
		t.Errorf("all hosts of team a: %v", got)
	}
	if _, err := p.HostPage("002@other"); err == nil {
		t.Error("WRONG: the page of a host of another team is there")
	}
	if page, err := p.HostPage("001@old"); err != nil || page.Kernel == nil || len(page.Kernel.Restart) != 2 {
		t.Errorf("%v %+v", err, page)
	}
}

// A package without a kernel: the page says nothing about one.
func TestNoKernelNoWord(t *testing.T) {
	w := worldOf(site(3, 1), config.Standard(), nil)
	if page, err := w.HostPage("001@pc"); err != nil || page.Kernel != nil || page.Restart != 0 {
		t.Errorf("%v %+v", err, page.Kernel)
	}
}
