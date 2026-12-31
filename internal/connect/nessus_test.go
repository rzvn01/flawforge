package connect

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// scannerWeb plays Nessus, or Tenable Vulnerability Management as its developer pages describe it. Exports take a while,
// and a file can be fetched only when it is ready.
type scannerWeb struct {
	*httptest.Server
	cloud, essentials bool
	product           string
	scans             []*webScan
	bad               *trouble
	asked             []string
	files             map[string]*webFile
	broken            bool // the export ends with an error
}

type webScan struct {
	id, folder int
	name       string
	schedule   string
	status     string
	runs       []webRun // the oldest first
	closed     bool     // may be seen, but not exported
	noHistory  bool
}

type webRun struct {
	id     int
	status string
	at     time.Time
	hosts  map[string]string // CVEs by address
}

type webFile struct {
	run  webRun
	left int // questions until it is ready
}

func newScannerWeb(t *testing.T, cloud bool) *scannerWeb {
	n := &scannerWeb{cloud: cloud, product: "Nessus Professional", files: map[string]*webFile{}}
	n.Server = httptest.NewTLSServer(n)
	t.Cleanup(n.Close)
	return n
}

func (s *webScan) run(status string, at time.Time, hosts map[string]string) {
	s.runs = append(s.runs, webRun{id: s.id*100 + len(s.runs), status: status, at: at, hosts: hosts})
	s.status = status
}

func (n *scannerWeb) fail(w http.ResponseWriter, status int) {
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"statusCode":%d,"error":"INNER TEXT"}`, status)
}

func (n *scannerWeb) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.asked = append(n.asked, r.Method+" "+r.URL.RequestURI())
	if n.bad.meets(w, r) {
		return
	}
	if r.URL.Path == "/server/properties" && !n.cloud { // without keys, as the page for the sign-in does
		fmt.Fprintf(w, `{"nessus_type":%q,"server_version":"10.12.0","license":{"type":"x"}}`, n.product)
		return
	}
	if r.Header.Get("X-ApiKeys") != "accessKey=access;secretKey=secret-of-the-test" {
		n.fail(w, 401)
		return
	}
	if r.URL.Path == "/scans" {
		list := []map[string]any{}
		for _, s := range n.scans {
			one := map[string]any{"id": s.id, "name": s.name, "status": s.status, "folder_id": s.folder, "user_permissions": 16, "last_modification_date": 0, "creation_date": 0}
			if n.cloud {
				one["schedule_uuid"] = s.schedule
			}
			if len(s.runs) > 0 {
				last := s.runs[len(s.runs)-1]
				one["creation_date"], one["last_modification_date"] = last.at.Unix(), last.at.Unix()+600
			}
			list = append(list, one)
		}
		json.NewEncoder(w).Encode(map[string]any{"folders": []any{map[string]any{"id": 1, "name": "My Scans", "type": "main"}, map[string]any{"id": 2, "name": "Trash", "type": "trash"}, map[string]any{"id": 3, "name": "Servers", "type": "custom"}}, "scans": list, "timestamp": time.Now().Unix()})
		return
	}
	part := strings.Split(strings.TrimPrefix(r.URL.Path, "/scans/"), "/")
	i := slices.IndexFunc(n.scans, func(s *webScan) bool {
		return strconv.Itoa(s.id) == part[0] || n.cloud && s.schedule == part[0]
	})
	if i < 0 {
		n.fail(w, 404)
		return
	}
	s := n.scans[i]
	switch {
	case !n.cloud && len(part) == 1 && r.Method == "GET":
		var history any
		list := []map[string]any{}
		for _, x := range s.runs {
			list = append(list, map[string]any{"history_id": x.id, "status": x.status, "creation_date": x.at.Unix(), "last_modification_date": x.at.Unix() + 600})
		}
		if len(list) > 0 {
			history = list
		}
		json.NewEncoder(w).Encode(map[string]any{"info": map[string]any{"name": s.name}, "hosts": []any{}, "history": history})
	case n.cloud && len(part) == 2 && part[1] == "history" && r.Method == "GET":
		if r.URL.Query().Get("exclude_rollover") != "true" || r.URL.Query().Get("sort") != "start_date:desc" {
			n.fail(w, 400)
			return
		}
		list := []map[string]any{}
		if !s.noHistory {
			for _, x := range slices.Backward(s.runs) {
				list = append(list, map[string]any{"id": x.id, "scan_uuid": "x", "status": x.status, "time_start": x.at.Unix(), "time_end": x.at.Unix() + 600})
			}
		}
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		from := min(offset, len(list))
		json.NewEncoder(w).Encode(map[string]any{"pagination": map[string]int{"total": len(list)}, "history": list[from:min(from+50, len(list))]}) // fewer than asked for
	case len(part) == 2 && part[1] == "export" && r.Method == "POST":
		body, _ := io.ReadAll(r.Body)
		if s.closed || n.essentials {
			n.fail(w, 403)
			return
		}
		if string(body) != `{"format":"nessus"}` || r.Header.Get("Content-Type") != "application/json" {
			n.fail(w, 400)
			return
		}
		run := s.runs[len(s.runs)-1]
		if id := r.URL.Query().Get("history_id"); id != "" {
			at := slices.IndexFunc(s.runs, func(x webRun) bool { return strconv.Itoa(x.id) == id })
			if at < 0 {
				n.fail(w, 404)
				return
			}
			run = s.runs[at]
		}
		file := strconv.Itoa(1000 + len(n.files))
		if n.cloud {
			file = "SSEUF-" + file + "-C:e112bd1-nessus"
			fmt.Fprintf(w, `{"file":%q,"temp_token":"INNER"}`, file)
		} else {
			fmt.Fprintf(w, `{"token":"INNER","file":%s}`, file)
		}
		n.files[file] = &webFile{run, 2}
	case len(part) == 4 && part[1] == "export" && n.files[part[2]] != nil && r.Method == "GET":
		f := n.files[part[2]]
		switch {
		case part[3] == "status" && n.broken:
			io.WriteString(w, `{"status":"error"}`)
		case part[3] == "status" && f.left > 0:
			f.left--
			io.WriteString(w, `{"status":"loading"}`)
		case part[3] == "status":
			io.WriteString(w, `{"status":"ready"}`)
		case part[3] == "download" && f.left == 0:
			w.Header().Set("Content-Type", "application/octet-stream")
			io.WriteString(w, `<?xml version="1.0" ?><NessusClientData_v2><Report name="x">`)
			for address, cves := range f.run.hosts {
				fmt.Fprintf(w, `<ReportHost name="%s"><HostProperties><tag name="host-ip">%s</tag><tag name="Credentialed_Scan">true</tag><tag name="HOST_END_TIMESTAMP">%d</tag></HostProperties>`, address, address, f.run.at.Unix()+500)
				for i, cve := range strings.Fields(cves) {
					fmt.Fprintf(w, `<ReportItem port="0" protocol="tcp" severity="3" pluginID="%d" pluginName="x"><cve>%s</cve><description>x</description></ReportItem>`, i+1, cve)
				}
				io.WriteString(w, `<ReportItem port="0" protocol="tcp" severity="0" pluginID="19506" pluginName="Nessus Scan Information"><plugin_output>Credentialed checks : yes</plugin_output></ReportItem></ReportHost>`)
			}
			io.WriteString(w, `</Report></NessusClientData_v2>`)
		default:
			n.fail(w, 409)
		}
	default:
		n.fail(w, 404)
	}
}

func (n *scannerWeb) open(t *testing.T, secret string, more map[string]any) *nessus {
	kind := nessusKind
	if n.cloud {
		kind = tenableKind
	}
	return opened(t, kind, n.Server, "access", secret, more).(*nessus)
}

func TestNessusLists(t *testing.T) {
	day := 24 * time.Hour
	now := time.Now().Truncate(time.Second)
	for _, cloud := range []bool{false, true} {
		n := newScannerWeb(t, cloud)
		add := func(id, folder int, name string) *webScan {
			s := &webScan{id: id, folder: folder, name: name, schedule: fmt.Sprintf("template-%d", id), status: "empty"}
			n.scans = append(n.scans, s)
			return s
		}
		plain := add(1, 1, "Weekly")
		plain.run("completed", now.Add(-9*day), map[string]string{"10.0.0.1": "CVE-2026-0001"})
		plain.run("completed", now.Add(-2*day), map[string]string{"10.0.0.1": "CVE-2026-0002"})
		again := add(2, 3, "Servers east")
		again.run("completed", now.Add(-3*day), map[string]string{"10.0.0.2": "CVE-2026-0003"})
		for i := range 60 { // more than one page of the cloud
			again.run([]string{"canceled", "aborted"}[i%2], now.Add(-2*day+time.Duration(i)*time.Minute), map[string]string{"10.0.0.2": ""})
		}
		again.run("running", now, nil)
		add(3, 1, "Never")
		add(4, 1, "Stopped").run("canceled", now, nil)
		add(5, 2, "In the trash").run("completed", now, map[string]string{"10.0.0.9": "CVE-2026-0009"})
		add(6, 1, "Long ago").run("completed", now.Add(-200*day), nil)
		sent := add(7, 1, "Imported")
		sent.run("imported", now.Add(-day), map[string]string{"10.0.0.7": "CVE-2026-0007"})
		sent.noHistory = true

		see := func(more map[string]any) (*nessus, []string, *Listing) {
			x := n.open(t, "secret-of-the-test", more)
			list, err := x.List(t.Context(), "")
			ok(t, err)
			var names []string
			for _, u := range list.Units {
				names = append(names, u.Name)
			}
			return x, names, list
		}
		x, names, list := see(nil)
		if fmt.Sprint(names) != "[Weekly Servers east Imported]" || !strings.Contains(list.Note, "2 scans have no finished run") || !strings.Contains(list.Note, "1 scan did not finish") {
			t.Error(cloud, names, list.Note)
		}
		for i, want := range []string{"10.0.0.1 CVE-2026-0002", "10.0.0.2 CVE-2026-0003", "10.0.0.7 CVE-2026-0007"} {
			got, err := x.Get(t.Context(), &list.Units[i])
			ok(t, err)
			if r := got[0]; r.Scanner != "nessus" || r.Asset.Address+" "+r.Findings[0].CVE != want || r.NoSignIn != "" {
				t.Errorf("%v: %+v instead of %s", cloud, r, want)
			}
		}
		if _, names, _ = see(map[string]any{"folders": []string{"servers"}}); fmt.Sprint(names) != "[Servers east]" {
			t.Error(names)
		}
		if _, names, _ = see(map[string]any{"scans": []string{"week*", "long*"}, "days": 300}); fmt.Sprint(names) != "[Weekly Long ago]" {
			t.Error(names)
		}
		text, err := x.Check(t.Context())
		if want := map[bool]string{false: "Works. Nessus 10.12.0, sees 6 scans, and may export them.", true: "Works. Tenable Vulnerability Management, sees 6 scans, and may export them."}[cloud]; err != nil || text != want {
			t.Error(text, err)
		}
		for _, a := range n.asked {
			if strings.HasPrefix(a, "POST") && !strings.Contains(a, "/export") || strings.Contains(a, "secret") {
				t.Error(a)
			}
		}
	}
}

func TestNessusRounds(t *testing.T) {
	for _, cloud := range []bool{false, true} {
		n := newScannerWeb(t, cloud)
		at := time.Now().Add(-20 * 24 * time.Hour).Truncate(time.Second)
		s := &webScan{id: 1, folder: 1, name: "Weekly", schedule: "template-1"}
		other := &webScan{id: 2, folder: 1, name: "Other", schedule: "template-2"}
		s.run("completed", at, map[string]string{"10.0.0.1": "CVE-2026-0001 CVE-2026-0002"})
		other.run("completed", at, map[string]string{"10.0.0.2": "CVE-2026-0003"})
		n.scans = []*webScan{s, other}
		x := n.open(t, "secret-of-the-test", nil)
		r := newRounds(nessusKind, x)
		const one, two = "host:A/10.0.0.1", "host:A/10.0.0.2"
		step := func(what, want string) Result {
			t.Helper()
			result, err := r.round(t)
			if want == "" {
				ok(t, err)
			} else {
				says(t, err, want)
			}
			if len(r.fixed)+len(r.gone) > 0 || r.cves(one) != "CVE-2026-0001 CVE-2026-0002" || r.cves(two) != "CVE-2026-0003" || !r.assets[one].Stopped.IsZero() {
				t.Errorf("%v %s: fixed %v, gone %v, %s, %s", cloud, what, r.fixed, r.gone, r.cves(one), r.cves(two))
			}
			r.now = r.now.Add(6 * time.Hour)
			return result
		}
		exports := func() (m int) {
			for _, a := range n.asked {
				if strings.HasPrefix(a, "POST") {
					m++
				}
			}
			return m
		}
		step("the first", "")
		step("nothing new", "")
		s.run("running", at.Add(time.Hour), nil)
		step("it runs", "")
		s.runs[1].status, s.status = "canceled", "canceled"
		step("it was stopped", "")
		if exports() != 2 {
			t.Error(exports(), "exports")
		}
		new := func() { s.run("completed", s.runs[len(s.runs)-1].at.Add(time.Hour), s.runs[0].hosts) }
		new()
		n.bad = &trouble{status: 429, times: 3, path: "/export"}
		step("busy", "")
		new()
		n.bad = &trouble{status: 429, times: 4, path: "/export"}
		step("very busy", "too many requests")
		n.bad = &trouble{times: 1, cut: true, path: "/download"}
		if result := step("cut", ""); len(result.Bad) != 1 || !strings.Contains(result.Bad[0], "broke off") {
			t.Error(result.Bad)
		}
		n.bad = &trouble{status: 500, times: 1, path: "/export"}
		step("one is broken", "")
		n.bad = &trouble{status: 404, times: 1, path: "/export"}
		step("the run was deleted a moment ago", "")
		s.closed = true
		step("one may not be exported", "")
		if result := step("one may not be exported again", ""); !strings.Contains(result.Note, "1 scan could not be exported") {
			t.Error(result.Note)
		}
		other.closed = true
		other.run("completed", at.Add(9*time.Hour), other.runs[0].hosts)
		step("none may be exported", "403")
		s.closed, other.closed = false, false
		r.line.Connector = n.open(t, "wrong", nil)
		step("wrong keys", "was refused (401)")
		r.line.Connector = x
		n.broken = true
		step("the server cannot write the file", "")
		n.broken = false
		new()
		step("all is well", "")
		n.scans = nil
		step("no scan at all", "suddenly empty")
		n.scans = []*webScan{s, other}

		s.run("completed", at.Add(200*time.Hour), map[string]string{"10.0.0.1": "CVE-2026-0002"})
		if _, err := r.round(t); err != nil || fmt.Sprint(r.fixed) != "["+one+" CVE-2026-0001]" {
			t.Error(err, r.fixed)
		}
	}
}

func TestNessusCheck(t *testing.T) {
	n := newScannerWeb(t, false)
	check := func(secret string) (string, error) { return n.open(t, secret, nil).Check(t.Context()) }
	text, err := check("secret-of-the-test")
	if err != nil || !strings.Contains(text, "no scan fits") {
		t.Error(text, err)
	}
	s := &webScan{id: 1, folder: 1, name: "a", status: "empty"}
	n.scans = append(n.scans, s)
	if text, err = check("secret-of-the-test"); err != nil || !strings.Contains(text, "could not be tried") {
		t.Error(text, err)
	}
	s.run("completed", time.Now(), nil)
	n.essentials = true
	_, err = check("secret-of-the-test")
	says(t, err, "Nessus Essentials cannot export")
	n.product = "Nessus Essentials"
	_, err = check("secret-of-the-test")
	says(t, err, "This is Nessus Essentials")
	_, err = n.open(t, "secret-of-the-test", nil).List(t.Context(), "")
	says(t, err, "This is Nessus Essentials")
	n.product, n.essentials = "Nessus Professional", false
	_, err = check("wrong")
	says(t, err, "was refused (401)")
	n.bad = &trouble{status: 412, times: 1, path: "/export"}
	_, err = check("secret-of-the-test")
	says(t, err, "license")
	n.bad = &trouble{status: 200, times: 2}
	_, err = check("secret-of-the-test")
	says(t, err, "not one of Nessus")

	cloud := newScannerWeb(t, true)
	cloud.scans = []*webScan{{id: 1, name: "a", schedule: "x", status: "completed", closed: true}}
	_, err = cloud.open(t, "secret-of-the-test", nil).Check(t.Context())
	says(t, err, "Scan Operator")
}

func (n *nessus) client() *Web   { return n.web }
func (d *defender) client() *Web { return d.web }
