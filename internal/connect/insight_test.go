package connect

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func (i *insight) client() *Web { return i.web }

// insightWeb plays a Security Console as its description of the API says.
type insightWeb struct {
	*httptest.Server
	t      *testing.T
	assets []object
	flaws  map[string][]object // by asset
	known  map[string]object
	scans  map[string]string
	sites  map[string][]string // the IDs of their assets, by name
	bad    *trouble
	asked  []string
	most   int    // rows on a page, whatever is asked for
	during func() // runs once, while the findings of a host are read
}

func newInsightWeb(t *testing.T) *insightWeb {
	n := &insightWeb{t: t, flaws: map[string][]object{}, known: map[string]object{}, scans: map[string]string{}, sites: map[string][]string{}, most: 2}
	n.Server = httptest.NewTLSServer(n)
	t.Cleanup(n.Close)
	return n
}

func (n *insightWeb) open(secret string, more object) *insight {
	return opened(n.t, insightKind, n.Server, "reader", secret, more).(*insight)
}

func (n *insightWeb) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.asked = append(n.asked, r.Method+" "+r.URL.RequestURI())
	if n.bad.meets(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	fail := func(status int) {
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"status":%d,"message":"INNER TEXT","links":[]}`, status)
	}
	if user, secret, _ := r.BasicAuth(); user != "reader" || secret != "secret-of-the-test" {
		fail(401)
		return
	}
	path, isAPI := strings.CutPrefix(r.URL.Path, "/api/3/")
	if !isAPI || r.Method != "GET" {
		fail(404)
		return
	}
	pages := func(list []object) {
		q := r.URL.Query()
		size, err := strconv.Atoi(q.Get("size"))
		page, err2 := strconv.Atoi(q.Get("page"))
		if err != nil || err2 != nil || size < 1 || size > 500 || page < 0 {
			fail(400)
			return
		}
		size = min(size, n.most)
		total := (len(list) + size - 1) / size
		from := min(page*size, len(list))
		json.NewEncoder(w).Encode(object{"resources": append([]object{}, list[from:min(from+size, len(list))]...), "page": object{"number": page, "size": size, "totalResources": len(list), "totalPages": total}, "links": []any{}})
	}
	asset := func(id string) object {
		i := slices.IndexFunc(n.assets, func(a object) bool { return fmt.Sprint(a["id"]) == id })
		if i < 0 {
			return nil
		}
		return n.assets[i]
	}
	part := strings.Split(path, "/")
	switch {
	case path == "assets":
		pages(n.assets)
	case path == "sites":
		var list []object
		for i, name := range []string{"Office", "Plant"} {
			list = append(list, object{"id": i + 1, "name": name})
		}
		pages(list)
	case len(part) == 3 && part[0] == "sites" && part[2] == "assets":
		var list []object
		for _, id := range n.sites[map[string]string{"1": "Office", "2": "Plant"}[part[1]]] {
			list = append(list, asset(id))
		}
		pages(list)
	case len(part) == 2 && part[0] == "assets" && asset(part[1]) != nil:
		json.NewEncoder(w).Encode(asset(part[1]))
	case len(part) == 3 && part[0] == "assets" && part[2] == "vulnerabilities" && asset(part[1]) != nil:
		pages(n.flaws[part[1]])
		if n.during != nil {
			n.during()
			n.during = nil
		}
	case len(part) == 2 && part[0] == "scans" && n.scans[part[1]] != "":
		json.NewEncoder(w).Encode(object{"id": 1, "status": n.scans[part[1]], "scanName": "x"})
	case len(part) == 2 && part[0] == "vulnerabilities" && n.known[part[1]] != nil:
		json.NewEncoder(w).Encode(n.known[part[1]])
	default:
		fail(404)
	}
}

func (n *insightWeb) asset(id int, name, scan, status string, at time.Time) object {
	a := object{"id": id, "ip": fmt.Sprint("10.0.0.", id), "hostName": name, "hostNames": []object{{"name": strings.ToUpper(name), "source": "netbios"}, {"name": name + ".example.org", "source": "dns"}}, "os": "Ubuntu Linux 24.04", "mac": fmt.Sprintf("00:50:56:00:00:%02X", id), "assessedForVulnerabilities": true,
		"ids": []object{{"id": fmt.Sprint("uuid-", id), "source": "dmidecode"}}, "software": []object{{"vendor": "Debian", "product": "openssl", "version": "3.0.1"}},
		"history": []object{{"type": "ASSET-IMPORT", "version": 1, "date": at.Add(time.Hour).Format(time.RFC3339Nano)}, {"type": "SCAN", "version": 2, "scanId": json.Number(scan), "date": at.Format(time.RFC3339Nano)}}}
	n.assets, n.scans[scan] = append(n.assets, a), status
	return a
}

func (n *insightWeb) flaw(asset, id, status, result string, cves ...string) {
	n.known[id] = object{"id": id, "title": "About " + id, "cves": cves, "severity": "Severe", "published": "2026-10-10", "description": object{"html": "<p>x</p>", "text": "What it is."}, "cvss": object{"v2": object{"score": 5.0}, "v3": object{"score": 9.8}}}
	n.flaws[asset] = append(n.flaws[asset], object{"id": id, "status": status, "instances": 1, "since": "2026-11-01T10:00:00Z", "results": []object{{"status": result, "port": 443, "protocol": "tcp", "proof": "<p>INNER</p>"}}})
}

func TestInsight(t *testing.T) {
	n, now := newInsightWeb(t), time.Now().UTC().Truncate(time.Second)
	n.asset(1, "web", "11", "finished", now.Add(-time.Hour))
	n.asset(2, "db", "12", "stopped", now.Add(-time.Hour))
	n.asset(3, "never", "13", "finished", now)["assessedForVulnerabilities"] = false
	n.asset(4, "old", "14", "finished", now.Add(-200*24*time.Hour))
	n.asset(5, "laptop", "15", "finished", now)["history"] = []object{{"type": "AGENT-IMPORT", "version": 3, "date": now.Format(time.RFC3339)}}
	n.sites = map[string][]string{"Office": {"1", "5"}, "Plant": {"2", "1"}}
	n.flaw("1", "one", "vulnerable", "vulnerable-version", "CVE-2026-0001", "CVE-2026-0002")
	n.flaw("1", "two", "vulnerable", "vulnerable-potential", "CVE-2026-0003")
	n.flaw("1", "accepted", "invulnerable", "vulnerable-with-exception-applied", "CVE-2026-0004")
	n.flaw("1", "none", "vulnerable", "vulnerable")
	n.flaw("1", "nothing", "no-results", "unknown", "CVE-2026-0005")
	x := n.open("secret-of-the-test", nil)
	list, err := x.List(t.Context(), "")
	ok(t, err)
	var names []string
	for _, u := range list.Units {
		names = append(names, u.Name)
	}
	if fmt.Sprint(names) != "[web db laptop]" || !strings.Contains(list.Note, "1 host was not scanned for vulnerabilities yet. 1 host was not scanned in the days") {
		t.Error(names, list.Note)
	}
	got, err := x.Get(t.Context(), &list.Units[0])
	ok(t, err)
	r := got[0]
	if r.Scanner != "insightvm" || r.Asset.ID != "1" || r.Asset.Address != "10.0.0.1" || !r.Scanned.Equal(now.Add(-time.Hour)) || len(r.Findings) != 3 || r.Skipped != 1 || fmt.Sprint(r.Ignored) != "[CVE-2026-0004 check accepted]" || r.Partial != "" {
		t.Errorf("%+v", r)
	}
	if f := r.Findings[0]; f.Check != "one" || f.Severity != "Critical" || *f.Score != 9.8 || f.Where != "443/tcp" || f.Description != "What it is." || strings.HasPrefix(r.Findings[1].Description, "Uncertain") || !strings.HasPrefix(r.Findings[2].Description, "Uncertain") {
		t.Errorf("%+v", r.Findings)
	}
	if l := r.Look; l.Host != "answered" || fmt.Sprint(l.Ports) != "[443/tcp]" || l.Finished != "yes" || l.RightsKnown || fmt.Sprint(l.Machine) != "[agent:uuid-1 mac:00:50:56:00:00:01 name:web os:linux]" || r.Packages.Worth != "" || !r.Packages.Has("Debian openssl", "3.0.1") || r.Method != "" {
		t.Errorf("%+v %+v", l, r.Packages)
	}
	got, err = x.Get(t.Context(), &list.Units[1])
	ok(t, err)
	if r := got[0]; r.Partial == "" || r.Look.Finished != "no" || r.Look.Host != "" {
		t.Errorf("%+v", r)
	}
	got, err = x.Get(t.Context(), &list.Units[2])
	ok(t, err)
	if r := got[0]; r.Asset.Address != "" || r.Asset.Name != "laptop" || r.Look.Finished != "" {
		t.Errorf("%+v", r)
	}
	// It is scanned again while its findings are read.
	n.during = func() { n.assets[0]["history"].([]object)[1]["version"] = 9 }
	if _, err = x.Get(t.Context(), &list.Units[0]); err != ErrLater {
		t.Error(err)
	}
	questions := len(n.asked)
	if _, err = x.Get(t.Context(), &list.Units[0]); err != nil || slices.ContainsFunc(n.asked[questions:], func(a string) bool { return strings.Contains(a, "/api/3/vulnerabilities/") }) {
		t.Error("what a flaw is was asked for again:", err)
	}
	if _, err = x.Get(t.Context(), &Unit{Key: "99"}); err != ErrGone {
		t.Error(err)
	}
	if list, err = n.open("secret-of-the-test", object{"sites": []string{"plant", "off*"}, "days": 300}).List(t.Context(), ""); err != nil || len(list.Units) != 3 {
		t.Error(list, err)
	}
	if list, err = n.open("secret-of-the-test", object{"sites": []string{"plant"}}).List(t.Context(), ""); err != nil || len(list.Units) != 2 {
		t.Error(list, err)
	}
	for _, a := range n.asked {
		if !strings.HasPrefix(a, "GET ") || strings.Contains(a, "secret") {
			t.Error(a)
		}
	}
	text, err := x.Check(t.Context())
	if err != nil || text != "Works. The user sees 5 hosts." {
		t.Error(text, err)
	}
	_, err = n.open("wrong", nil).Check(t.Context())
	says(t, err, "second factor")
}

func TestInsightRounds(t *testing.T) {
	n, now := newInsightWeb(t), time.Now().UTC().Truncate(time.Second)
	fill := func() {
		n.assets, n.flaws = nil, map[string][]object{}
		n.asset(1, "web", "11", "finished", now.Add(-time.Hour))
		n.asset(2, "db", "12", "finished", now.Add(-time.Hour))
		n.asset(3, "third", "12", "finished", now.Add(-time.Hour))
		n.flaw("1", "one", "vulnerable", "vulnerable", "CVE-2026-0001")
		n.flaw("1", "two", "vulnerable", "vulnerable", "CVE-2026-0002")
		n.flaw("1", "three", "vulnerable", "vulnerable", "CVE-2026-0003")
	}
	fill()
	r := newRounds(insightKind, n.open("secret-of-the-test", nil))
	version := 10
	step := func(what, want string) {
		t.Helper()
		version++
		for _, a := range n.assets { // each time there is something new
			a["history"].([]object)[0]["version"] = version
		}
		_, err := r.round(t)
		if want == "" {
			ok(t, err)
		} else {
			says(t, err, want)
		}
		if got := r.cves("host:A/10.0.0.1"); got != "CVE-2026-0001 CVE-2026-0002 CVE-2026-0003" || len(r.fixed)+len(r.gone) > 0 {
			t.Errorf("%s: %s, fixed %v, gone %v", what, got, r.fixed, r.gone)
		}
		r.now = r.now.Add(4 * time.Hour)
	}
	step("the first", "")
	step("again", "")
	n.bad = &trouble{status: 503, times: 2, path: "/vulnerabilities"}
	step("busy", "")
	n.bad = &trouble{status: 500, times: 1, path: "/api/3/assets"}
	step("broken", "problem of its own")
	n.bad = &trouble{status: 401, times: 1, path: "/api/3/assets"}
	step("refused", "refused")
	n.assets = nil
	step("no host", "suddenly empty")
	fill()
	step("all is well", "")
}
