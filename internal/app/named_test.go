package app

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Every number of the packages and of the plan is what its link lists, whatever the same flaw is called in images.
func TestLinksListWhatNumbersCount(t *testing.T) {
	split := 0
	for seed := range uint64(60) {
		f, chance := newPatchFleet(seed)
		f.addReports()
		w := NewWorld(f.inv, nil, &f.settings, f.exploited, chance, 7, 7, func() time.Time { return f.now })
		split += len(w.apart())
		list := func(q url.Values) (cves, findings int) {
			t.Helper()
			l, err := w.List(q, &User{}, false)
			if err != nil {
				t.Fatal(err)
			}
			scope := 0
			for _, levels := range value(l.Scope) {
				for _, n := range levels {
					scope += n
				}
			}
			if q.Get("state") == "" && scope != *l.Findings {
				t.Errorf("seed %d, %v: %d findings, the numbers beside the list add up to %d", seed, q, *l.Findings, scope)
			}
			return l.Total, *l.Findings
		}
		same := func(what string, got, want [2]int) {
			t.Helper()
			if got != want {
				t.Errorf("seed %d, %s: %v CVEs and findings, the link lists %v", seed, what, got, want)
			}
		}
		for _, kind := range []string{"", "host", "image"} {
			for _, p := range w.packageList(url.Values{"asset": {kind}}, "") {
				q := url.Values{"pkg": {p.Pkg}, "asset": {kind}}
				cves, findings := list(q)
				same(kind+" "+p.Pkg, [2]int{p.CVEs, p.Findings}, [2]int{cves, findings})
				q.Set("fix", "yes")
				cves, findings = list(q)
				same(kind+" "+p.Pkg+" with a fix", [2]int{p.Fixed, p.Fixes.Pending}, [2]int{cves, findings})
			}
			if kind == "" {
				continue
			}
			for _, scope := range []url.Values{{}, {"take": {"50"}}, {"take": {"50"}, "first": {"critical"}}, {"critical": {"yes"}}, {"window": {"Friday"}}, {"group": {"web"}}, {"team": {"a"}}} {
				scope.Set("asset", kind)
				plan := w.mustPlan(scope.Encode())
				ask := func(name, value string) url.Values {
					q := url.Values{"state": {"Open"}, name: {value}}
					for k, v := range scope {
						q[k] = v
					}
					return q
				}
				for _, s := range plan.Steps {
					cves, findings := list(ask("update", s.Key))
					same(scope.Encode()+" step "+s.Name, [2]int{s.CVEs, s.Findings}, [2]int{cves, findings})
				}
				for _, p := range plan.NoFix.Packages {
					_, findings := list(ask("unfixed", p.Key))
					same(scope.Encode()+" without a fix "+p.Name, [2]int{0, p.Findings}, [2]int{0, findings})
				}
			}
		}
	}
	if split < 100 {
		t.Errorf("only %d CVEs in images", split)
	}
}

// An image shows the package that its own scanner names.
func TestPackageOfAnImage(t *testing.T) {
	now := time.Date(2028, 2, 27, 12, 0, 0, 0, time.UTC)
	b := triage.NewBuilder()
	if err := b.Add(&triage.Host{ID: "1@web", Name: "web", OS: "Windows 11"}, &triage.Record{CVE: "CVE-2028-1", Severity: "High", Package: "WebView2", Condition: "Package less than 9", Seen: now}); err != nil {
		t.Fatal(err)
	}
	image := func(name string) triage.Place {
		return triage.Place{Host: triage.Host{ID: "image:" + name, Name: name, Kind: "image", OS: "Debian 12", By: 2}, Sheets: []triage.Sheet{{Bit: 2, Family: "Debian 12", Hits: []triage.Hit{{Flaw: 0, Code: 3 * 128, Seen: 100}}}}}
	}
	inv := triage.Join(b.Finish(now), &triage.Reports{Scanners: []string{triage.Wazuh, "Trivy"}, Updated: now, Flaws: []triage.Flaw{{CVE: "CVE-2028-1", Pkg: "libssl3", Installed: "1", Fixed: "2.5"}}, Places: []triage.Place{image("shop:1"), image("shop:2")}})
	settings := config.Standard()
	w := NewWorld(inv, nil, &settings, nil, nil, 7, 7, func() time.Time { return now })
	page, err := w.HostPage("image:shop:1")
	if err != nil || page.CVEs[0].Pkg != "libssl3" {
		t.Error(page, err)
	}
	if page, err = w.HostPage("1@web"); err != nil || page.CVEs[0].Pkg != "WebView2" {
		t.Error(page, err)
	}
	for kind, want := range map[string]string{"": "WebView2 true", "image": "libssl3 false", "host": "WebView2 false"} {
		l, err := w.List(url.Values{"asset": {kind}}, &User{}, false)
		if err != nil {
			t.Fatal(err)
		}
		if v := l.Items[0].(Vulnerability); fmt.Sprint(v.Pkg, " ", v.Multiple) != want {
			t.Errorf("%q: %s %v, expected %s", kind, v.Pkg, v.Multiple, want)
		}
	}
	// Files say how many of the hosts are images, behind what they had before.
	for list, want := range map[string]string{"": "3 2", "packages": "2 2"} {
		sheet, err := w.Table(url.Values{"kind": {list}, "q": {map[string]string{"packages": "libssl3"}[list]}}, &User{})
		if err != nil {
			t.Fatal(err)
		}
		head, row := sheet[0], sheet[1]
		if list == "" { // three more have come after that one
			if last := row[len(row)-3:]; !slices.Equal(last, []string{"0", "", ""}) || head[len(head)-3] != "Hosts without an update" || head[len(head)-1] != "Assigned to" {
				t.Errorf("%q %q", head, last)
			}
			head, row = head[:len(head)-3], row[:len(row)-3]
		}
		if got := row[slices.Index(head, "Hosts")] + " " + row[len(row)-1]; head[len(head)-1] != "Images" || got != want {
			t.Errorf("%q: %s, expected %s", list, got, want)
		}
	}
	found := w.packageList(url.Values{"asset": {"image"}}, "")
	if len(found) != 1 || found[0].Pkg != "libssl3" || found[0].Hosts != 2 || found[0].FixVersions["Debian 12"] != "2.5" || len(found[0].FixVersions) != 1 {
		t.Errorf("%+v", found)
	}
	if all := w.packs(); len(all) != 2 || !slices.ContainsFunc(all, func(p *Package) bool { return p.Pkg == "WebView2" && p.Findings == 1 }) {
		t.Error(len(all))
	}
}

// A decision changes neither what the findings are called nor which versions repair them, and what is taken over from the
// world before it is the same as made anew.
func TestAWorldAfterADecision(t *testing.T) {
	for seed := range uint64(20) {
		f, chance := newPatchFleet(seed)
		f.addReports()
		events := []triage.Event{{ID: "1", CVE: f.inv.CVEs[0].ID, Scope: "all", Value: "*", State: "Risk accepted", At: store.Stamp(f.now), Expires: "2999-01-01"}}
		world := func(events []triage.Event) *World {
			return NewWorld(f.inv, events, &f.settings, f.exploited, chance, 7, 7, func() time.Time { return f.now })
		}
		old := world(nil)
		old.Warm()
		parts := []part{{}, {kind: "host"}, {kind: "image"}, {newest: true}, {scanner: triage.ByWazuh}, {scanner: 2, kind: "image"}}
		for _, at := range parts {
			old.packed(at)
		}
		next, anew := world(events), world(events)
		next.After(old)
		for _, at := range parts {
			if _, ok := next.repairs.Load(at); !ok {
				t.Fatal("nothing is taken over", at)
			}
			if got, want := asText(t, next.packed(at)), asText(t, anew.packed(at)); got != want {
				t.Fatalf("seed %d, %+v: %s\nexpected %s", seed, at, got, want)
			}
		}
	}
}

func asText(t *testing.T, v any) string {
	t.Helper()
	text, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}
