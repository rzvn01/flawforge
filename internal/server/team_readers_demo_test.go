package server

import (
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Decisions of the demo have IDs like the names of its hosts.
var demoIDs = regexp.MustCompile(`"(id|replaces|revokes|approves|batch)":"demo-\d+","`)

// The demo is rich: images, reports, support, windows, lost findings, decisions. Nothing that only others have may appear.
func TestDemoTeamReaderFindsNothingOfOthers(t *testing.T) {
	c, problems := config.Load(environment(map[string]string{"MODE": "demo", "DEMO_DB": ":memory:", "DEMO_TEAM_READER": "1"}))
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	s, err := New(t.Context(), c)
	ok(t, err)
	t.Cleanup(s.Close)
	s.origin = publicOrigin
	me := &person{t: t}
	whole := s.fresh()
	in := whole.HostsOf([]string{"g-platform"})
	part, _ := whole.Inv.Part(in)
	own := map[string]bool{}
	for n := range part.Hosts {
		h := &part.Hosts[n]
		own[h.Group], own[h.OS], own[triage.OSFamily(h.OS)] = true, true, true
	}
	var foreign []string
	for n := range whole.Inv.Hosts {
		h := &whole.Inv.Hosts[n]
		if in[n] {
			continue
		}
		foreign = append(foreign, `"`+h.ID+`"`, `"`+h.Name+`"`, h.Name+",")
		if !own[h.Group] && h.Group != "" {
			foreign = append(foreign, `"`+h.Group+`"`)
		}
		if !own[h.OS] && !own[triage.OSFamily(h.OS)] && h.OS != "" {
			foreign = append(foreign, `"`+h.OS+`"`)
		}
	}
	for i := range whole.Inv.CVEs {
		if id := whole.Inv.CVEs[i].ID; part.CVE(id) < 0 {
			foreign = append(foreign, `"`+id+`"`, id+",")
		}
	}
	foreign = append(foreign, "OT engineering", "Security operations", "g-ot", "g-secops")
	sort.Strings(foreign)
	t.Logf("%d own hosts of %d, %d CVEs of %d, %d marks", len(part.Hosts), len(whole.Inv.Hosts), len(part.CVEs), len(whole.Inv.CVEs), len(foreign))
	asked, answered, found := 0, 0, 0
	look := func(at string) {
		asked++
		w := me.send(s, http.MethodGet, at, "", nil)
		if w.Code >= 500 {
			t.Errorf("%s: %d %.200s", at, w.Code, w.Body)
		}
		if w.Code != 200 {
			return
		}
		answered++
		text := demoIDs.ReplaceAllString(w.Body.String(), "-")
		for _, x := range foreign {
			if k := strings.Index(text, x); k >= 0 {
				if found++; found < 25 {
					t.Errorf("%s names %s: %s", at, x, text[max(0, k-200):min(len(text), k+80)])
				}
				break
			}
		}
	}
	for path, methods := range api {
		e := methods[http.MethodGet]
		if e == nil || e.page || e.nothing || !e.team.open() || strings.Contains(path, "{") {
			continue
		}
		look(path)
		for _, p := range e.params {
			for _, v := range p.words {
				look(path + "?" + p.name + "=" + v)
			}
			if p.yes {
				look(path + "?" + p.name + "=true")
			}
		}
		if e.params != nil && !e.export {
			look(path + "?limit=500")
		}
	}
	for n := range part.Hosts {
		id := url.PathEscape(part.Hosts[n].ID)
		look(v1 + "/hosts/" + id)
		if n < 25 {
			look(v1 + "/hosts/" + id + "/installed")
		}
	}
	for i := range part.CVEs {
		look(v1 + "/vulnerabilities/" + part.CVEs[i].ID)
		if i%10 == 0 {
			look(v1 + "/exports/vulnerability-hosts.csv?cve=" + part.CVEs[i].ID)
		}
	}
	for _, id := range []string{"g-platform", "none", "g-ot"} {
		look(v1 + "/teams/" + id)
	}
	// IDs of the others answer like made-up ones.
	for n := range whole.Inv.Hosts {
		if in[n] {
			continue
		}
		a := me.send(s, "GET", v1+"/hosts/"+url.PathEscape(whole.Inv.Hosts[n].ID), "", nil)
		kind := strings.SplitN(whole.Inv.Hosts[n].ID, ":", 2)[0]
		b := me.send(s, "GET", v1+"/hosts/"+url.PathEscape(map[bool]string{true: kind + ":made-up", false: "made-up"}[kind == "image" || kind == "app"]), "", nil)
		if a.Code != 404 || a.Body.String() != b.Body.String() {
			t.Errorf("%s: %d %s / %s", whole.Inv.Hosts[n].ID, a.Code, a.Body, b.Body)
		}
	}
	for _, e := range whole.Events.All() {
		w := me.send(s, "GET", v1+"/decisions/"+e.ID, "", nil)
		some := part.CVE(e.CVE) >= 0 && (e.Future || len(e.Hosts) == 0)
		for _, id := range e.Hosts {
			some = some || part.CVE(e.CVE) >= 0 && part.Host(id) >= 0
		}
		if !some && w.Code != 404 {
			t.Errorf("decision %s: %d", e.ID, w.Code)
		}
	}
	t.Logf("%d asked, %d answered, %d with something of others", asked, answered, found)
}
