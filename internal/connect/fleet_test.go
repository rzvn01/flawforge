package connect

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fleetWeb plays Fleet as https://fleetdm.com/docs/rest-api/rest-api describes it.
type fleetWeb struct {
	*httptest.Server
	t     *testing.T
	hosts []object
	role  string
	size  int // the most on a page, whatever is asked
	stuck bool
	bad   *trouble
	asked []string
}

func newFleetWeb(t *testing.T) *fleetWeb {
	now := time.Now().UTC().Format(time.RFC3339)
	old := time.Now().Add(-90 * 24 * time.Hour).UTC().Format(time.RFC3339)
	host := func(id int, name, team, seen string, software ...object) object {
		return object{"id": id, "hostname": name, "os_version": "Ubuntu 24.04", "fleet_name": team, "detail_updated_at": seen, "software_updated_at": seen, "software": software}
	}
	program := object{"id": 1, "name": "openssl", "version": "3.0.1", "source": "deb_packages", "installed_paths": []string{"/usr/bin/openssl"},
		"vulnerabilities": []object{{"cve": "CVE-2026-0001", "details_link": "https://nvd.example.org", "cvss_score": 9.8, "resolved_in_version": "3.0.2"}, {"cve": "CVE-2026-0002"}}}
	f := &fleetWeb{t: t, role: "observer", size: 2, hosts: []object{
		host(1, "web-1", "Servers", now, program, object{"name": "curl", "version": "8.0", "vulnerabilities": nil}),
		host(2, "web-2", "Servers", now),
		host(3, "laptop-3", "Laptops", now, program),
		host(4, "gone-4", "Servers", old, program),
		host(5, "never-5", "Servers", "0001-01-01T00:00:00Z"),
	}}
	f.Server = httptest.NewTLSServer(f)
	t.Cleanup(f.Close)
	return f
}

func (f *fleetWeb) open(more object) *fleet {
	return opened(f.t, fleetKind, f.Server, "", "token-of-the-test", more).(*fleet)
}

func (x *fleet) client() *Web { return x.web }

func (f *fleetWeb) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.asked = append(f.asked, r.Method+" "+r.URL.RequestURI())
	if f.bad.meets(w, r) {
		return
	}
	if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer token-of-the-test" {
		w.WriteHeader(401)
		return
	}
	without := func(h object) object {
		out := object{}
		for k, v := range h {
			if k != "software" {
				out[k] = v
			}
		}
		return out
	}
	switch id, one := strings.CutPrefix(r.URL.Path, fleetHosts+"/"); {
	case r.URL.Path == "/api/v1/fleet/me":
		json.NewEncoder(w).Encode(object{"user": object{"global_role": f.role, "api_only": true}})
	case r.URL.Path == fleetHosts:
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if f.stuck {
			page = 0
		}
		out := []object{}
		for _, h := range f.hosts[min(page*f.size, len(f.hosts)):min((page+1)*f.size, len(f.hosts))] {
			out = append(out, without(h))
		}
		json.NewEncoder(w).Encode(object{"hosts": out})
	case one:
		i := slices.IndexFunc(f.hosts, func(h object) bool { return strconv.Itoa(h["id"].(int)) == id })
		if i < 0 {
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(object{"host": f.hosts[i]})
	default:
		w.WriteHeader(404)
	}
}

func TestFleet(t *testing.T) {
	f := newFleetWeb(t)
	x, ctx := f.open(nil), context.Background()
	list, err := x.List(ctx, "")
	ok(t, err)
	var names []string
	for _, u := range list.Units {
		names = append(names, u.Name)
	}
	if strings.Join(names, " ") != "web-1 web-2 laptop-3" || !strings.Contains(list.Note, "2 hosts did not send") {
		t.Fatal(names, list.Note)
	}
	got, err := x.Get(ctx, &list.Units[0])
	ok(t, err)
	r := got[0]
	if r.Scanner != "fleet" || r.Asset.Name != "web-1" || len(r.Findings) != 2 {
		t.Fatalf("%s %+v %d", r.Scanner, r.Asset, len(r.Findings))
	}
	for _, x := range r.Findings {
		if x.Package != "openssl" || x.Installed != "3.0.1" || x.Fixed != "" { // a version with a fix would be taken for a proof
			t.Fatalf("%+v", x)
		}
	}
	// One without programs tells nothing, and one that is gone is gone.
	if _, err := x.Get(ctx, &list.Units[1]); !errors.Is(err, ErrLater) {
		t.Fatal(err)
	}
	if _, err := x.Get(ctx, &Unit{Key: "99"}); !errors.Is(err, ErrGone) {
		t.Fatal(err)
	}
	for _, q := range f.asked {
		if !strings.HasPrefix(q, "GET /api/v1/fleet/") {
			t.Fatal(q)
		}
	}
	only, err := f.open(object{"teams": []string{"Lap*"}}).List(ctx, "")
	ok(t, err)
	if len(only.Units) != 1 || only.Units[0].Name != "laptop-3" {
		t.Fatal(only.Units)
	}
}

func TestFleetTrouble(t *testing.T) {
	f := newFleetWeb(t)
	x, ctx := f.open(nil), context.Background()
	// Asked too often: it waits and asks again.
	f.bad = &trouble{status: 429, times: 2}
	waited := time.Duration(0)
	x.web.pause = func(_ context.Context, d time.Duration) error { waited += d; return nil }
	_, err := x.List(ctx, "")
	ok(t, err)
	if waited != 6*time.Second {
		t.Fatal(waited)
	}
	// A list that is not complete is none, and no text of the answer is shown.
	for _, bad := range []*trouble{{status: 500, times: 9}, {status: 429, times: 9}, {cut: true, times: 9}} {
		f.bad = bad
		if list, err := x.List(ctx, ""); err == nil || list != nil || strings.Contains(err.Error(), "INNER") {
			t.Fatal(list, err)
		}
	}
	f.bad, f.stuck = nil, true
	if _, err := x.List(ctx, ""); err == nil {
		t.Fatal("the same page for ever")
	}
	f.stuck = false
	if said, err := x.Check(ctx); err != nil || strings.Contains(said, "change things") {
		t.Fatal(said, err)
	}
	f.role = "admin"
	if said, err := x.Check(ctx); err != nil || !strings.Contains(said, "can change things") {
		t.Fatal(said, err)
	}
	wrong := opened(t, fleetKind, f.Server, "", "another", nil)
	if _, err := wrong.Check(ctx); err == nil || !strings.Contains(err.Error(), "(401)") || strings.Contains(err.Error(), "another") {
		t.Fatal(err)
	}
}
