package app

import (
	"fmt"
	"maps"
	"net/url"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

func TestSystemNames(t *testing.T) {
	for os, want := range map[string]string{
		"Microsoft Windows 7 Professional 6.1.7601":                 "Windows 7|Professional|Service Pack 1 (build 7601)",
		"Microsoft Windows 7 Ultimate 6.1.7600":                     "Windows 7|Ultimate|Build 7600",
		"Microsoft Windows 8.1 Pro 6.3.9600":                        "Windows 8.1|Pro|Build 9600",
		"Microsoft Windows XP 5.1.2600":                             "Windows XP||Build 2600",
		"Microsoft Windows XP Professional 5.1.2600":                "Windows XP|Professional|Build 2600",
		"Microsoft Windows Embedded Standard 6.1.7601":              "Windows Embedded Standard 7||Service Pack 1 (build 7601)",
		"Windows Embedded Standard 7 6.1.7601":                      "Windows Embedded Standard 7||Service Pack 1 (build 7601)",
		"Microsoft Windows Server 2012 R2 Standard 6.3.9600.19155":  "Windows Server 2012 R2|Standard|Build 9600",
		"Microsoft Windows Server 2019 Standard 10.0.17763.9487":    "Windows Server 2019|Standard|1809 (build 17763)",
		"Microsoft Windows 10 Pro 10.0.19045.2965":                  "Windows 10|Pro|22H2 (build 19045)",
		"Microsoft Windows 10 Pro for Workstations 10.0.19045.1":    "Windows 10|Pro for Workstations|22H2 (build 19045)",
		"Microsoft Windows 10 Enterprise LTSC 2019 10.0.17763.4377": "Windows 10|Enterprise LTSC 2019|1809 (build 17763)",
		"Microsoft Windows 10 Enterprise 2016 LTSB 10.0.14393.3595": "Windows 10|Enterprise 2016 LTSB|1607 (build 14393)",
		"Microsoft Windows 11 Pro 10.0.99999.1":                     "Windows 11|Pro|Build 99999",
		"Windows 11":                                                "Windows 11||",
		"Red Hat Enterprise Linux 8.1 (Ootpa)":                      "Red Hat Enterprise Linux||8.1",
		"Red Hat Enterprise Linux 8.10 (Ootpa)":                     "Red Hat Enterprise Linux||8.10",
		"Ubuntu 24.04.5 LTS (Noble Numbat)":                         "Ubuntu||24.04.5 LTS",
		"Debian GNU/Linux 12":                                       "Debian GNU/Linux||12",
		"Alpine 3.17.0":                                             "Alpine||3.17.0",
		"Cisco IOS XE 17.9":                                         "Cisco IOS XE||17.9",
		"Something":                                                 "Something||",
		"":                                                          "Unknown||",
	} {
		id := systemOf(os)
		if got := id.name + "|" + id.edition + "|" + id.version; got != want {
			t.Errorf("%q: %q, expected %q", os, got, want)
		}
	}
}

// ofSystems counts the open findings about the systems themselves, without a plan.
func (w *World) ofSystems(q url.Values) (n int) {
	s, _ := scopeOf(q)
	in, _ := w.hostsIn(s)
	u := w.knownUpdates()
	u.walk(w, in, nil, func(x *openFinding) {
		if u.ofSystem(x) {
			n++
		}
	})
	return
}

// A fleet can have more systems with an update of their own than a plan has steps otherwise. Each has its findings and its
// update, whatever number was asked for. The days of maintenance have every update when all are asked for.
func TestSystemsBehindTheLastStep(t *testing.T) {
	const systems = mostUpdates + 5
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	b := triage.NewBuilder()
	for i := range systems {
		h := &triage.Host{ID: fmt.Sprintf("%03d@pc-%d", i, i), Name: fmt.Sprintf("pc-%d", i), Group: "Line", OS: fmt.Sprintf("Microsoft Windows 10 Pro 10.0.%d.1", 20001+i)}
		b.AddHost(h)
		b.Add(h, &triage.Record{CVE: fmt.Sprintf("CVE-2027-%d", 1001+i), Severity: "Critical", Package: h.OS, Condition: fmt.Sprintf("Package less than 10.0.%d.500", 20001+i), Seen: now.AddDate(0, 0, -5)})
	}
	s := &config.Settings{HostContext: []triage.FactRule{{Match: "Line", Window: "Sunday"}}}
	s.SLA.Days = map[triage.Level]int{"Critical": 15, "High": 30, "Medium": 90, "Low": 180, "Unknown": 180}
	w := NewWorld(b.Finish(now), nil, s, nil, nil, 7, 7, func() time.Time { return now })
	for _, more := range []string{"", "&take=1", "&take=50", "&take=10%25", "&take=all", "&take=1&risk=critical"} {
		q, _ := url.ParseQuery("of=systems" + more)
		plan, err := w.Plan(q)
		if err != nil {
			t.Errorf("%q: %v", more, err)
			continue
		}
		found := 0
		for _, r := range plan.Systems {
			if found += r.Findings; r.Findings != 1 || r.Critical != 1 || r.ToUpdate != 1 || len(r.Steps) != 1 || len(r.Versions) != 1 {
				t.Errorf("%q: %+v", more, r)
				break
			}
		}
		if all := w.ofSystems(q); len(plan.Systems) != systems || found != all || all != systems || len(plan.Steps) != plan.Updates {
			t.Errorf("%q: %d systems with %d of %d findings, %d of %d updates", more, len(plan.Systems), found, all, len(plan.Steps), plan.Updates)
		}
	}
	plan, err := w.Plan(url.Values{"take": {"all"}})
	if err != nil {
		t.Fatal(err)
	}
	if d := plan.Windows; len(d) != 1 || d[0].Hosts != systems || d[0].Critical != systems || len(d[0].Steps) != systems {
		t.Errorf("the day of maintenance does not have every update: %+v", d)
	}
}

// Every host is in exactly one row, and the figures of the rows are those of the updates and of what no update removes.
func TestEverySystemIsListed(t *testing.T) {
	updates := 0
	for seed := range uint64(225) {
		f := newFleet(seed)
		if seed%2 == 1 {
			f.addReports()
		}
		for range 20 {
			f.act()
		}
		w := f.world()
		if seed >= 150 { // systems with updates
			f, chance := newPatchFleet(seed)
			if seed%2 == 1 {
				f.addReports()
			}
			w = NewWorld(f.inv, nil, &f.settings, f.exploited, chance, 7, 7, func() time.Time { return f.now })
		}
		for _, q := range []url.Values{{"of": {"systems"}}, {"of": {"systems"}, "group": {"web"}}} {
			plan, err := w.Plan(q)
			if err != nil {
				t.Fatal(err)
			}
			hosts, open, unfixed, want := 0, 0, 0, 0
			seen := map[string]bool{}
			for _, r := range plan.Systems {
				key := systemID{r.Name, r.Edition, r.Version}.String()
				if seen[key] || r.Hosts == 0 || r.ToUpdate > r.Hosts || r.Unchecked > r.Hosts || (r.ToUpdate > 0) != (len(r.Steps) > 0) || r.Unfixed > r.Findings {
					t.Fatalf("seed %d: %+v", seed, r)
				}
				seen[key] = true
				// The filter on this system gives its hosts and its findings, and nothing else.
				q := maps.Clone(q)
				q.Set("system", key)
				one, err := w.Plan(q)
				if err != nil {
					t.Fatal(err)
				}
				removed := 0
				for _, s := range one.Steps {
					removed += s.Findings
				}
				if one.Hosts != r.Hosts || removed != r.Findings-r.Unfixed || len(one.Systems) != 1 || one.Systems[0].Name != r.Name {
					t.Fatalf("seed %d: %s has %+v, its filter %d hosts and %d findings", seed, key, r, one.Hosts, removed)
				}
				if list := w.hosts(url.Values{"system": {key}, "group": q["group"], "asset": {one.Kind}}, &User{}, ""); len(list) != r.Hosts {
					t.Fatalf("seed %d: %s has %d hosts, the list %d", seed, key, r.Hosts, len(list))
				}
				hosts, open, unfixed = hosts+r.Hosts, open+r.Findings, unfixed+r.Unfixed
			}
			for _, s := range plan.Steps {
				want += s.Findings
			}
			if hosts != plan.Hosts || open-unfixed != want {
				t.Fatalf("seed %d: %d of %d hosts, %d findings of %d", seed, hosts, plan.Hosts, open-unfixed, want)
			}
			if all := w.ofSystems(q); open != all {
				t.Fatalf("seed %d: the rows have %d findings, the systems %d", seed, open, all)
			}
			updates += len(plan.Steps)
		}
		if plan, _ := w.Plan(url.Values{"take": {"5"}}); plan.Systems != nil {
			t.Fatal("the systems are listed without being asked for")
		}
	}
	if updates < 100 {
		t.Error("nearly nothing was looked at:", updates)
	}
}
