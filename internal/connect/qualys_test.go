package connect

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func (q *qualys) client() *Web { return q.web }

// qualysWeb plays the XML interface of Qualys as its pages describe it, with its limits.
type qualysWeb struct {
	*httptest.Server
	t         *testing.T
	hosts     []*webHost
	kb        map[int]webCheck
	noKB      bool
	most      int // hosts in one answer
	bad       *trouble
	limit     []string // headers of the next answers that refuse
	asked     []string
	truncated bool // it says that there is more, but not where
}

type webHost struct {
	id               int
	ip, dns, netbios string
	tracking         string
	scanned, auth    time.Time
	list             []webDetection
}

type webDetection struct {
	qid                  int
	kind, status         string
	port                 int
	found, fixed, tested time.Time
	ignored, off         bool
}

type webCheck struct {
	cves   []string
	remote bool
	more   string
}

func newQualysWeb(t *testing.T) *qualysWeb {
	n := &qualysWeb{t: t, most: 2, kb: map[int]webCheck{38170: {}}}
	n.Server = httptest.NewTLSServer(n)
	t.Cleanup(n.Close)
	return n
}

func (n *qualysWeb) open(secret string, more object) *qualys {
	return opened(n.t, qualysKind, n.Server, "reader", secret, more).(*qualys)
}

func stampOf(name string, t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return "<" + name + ">" + t.UTC().Format(time.RFC3339) + "</" + name + ">"
}

func (n *qualysWeb) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ok(n.t, r.ParseForm())
	n.asked = append(n.asked, r.Method+" "+r.URL.RequestURI()+" "+r.PostForm.Encode())
	if n.bad.meets(w, r) {
		return
	}
	w.Header().Set("Content-Type", "text/xml;charset=UTF-8")
	simple := func(status, code int) {
		w.WriteHeader(status)
		fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8" ?><!DOCTYPE SIMPLE_RETURN SYSTEM "https://x/simple_return.dtd"><SIMPLE_RETURN><RESPONSE><DATETIME>2026-12-24T00:00:00Z</DATETIME><CODE>%d</CODE><TEXT>INNER TEXT</TEXT></RESPONSE></SIMPLE_RETURN>`, code)
	}
	if user, secret, _ := r.BasicAuth(); user != "reader" || secret != "secret-of-the-test" {
		simple(401, 2000)
		return
	}
	if r.Header.Get("X-Requested-With") == "" || r.Form.Get("action") != "list" {
		simple(400, 1905)
		return
	}
	if len(n.limit) > 0 {
		if n.limit[0] != "" {
			w.Header().Set("X-RateLimit-ToWait-Sec", n.limit[0])
			w.Header().Set("X-RateLimit-Remaining", "0")
		}
		n.limit = n.limit[1:]
		simple(409, 1965)
		return
	}
	known := func(names ...string) bool {
		for name := range r.Form {
			if !slices.Contains(names, name) {
				simple(400, 1901)
				return false
			}
		}
		return true
	}
	switch r.URL.Path {
	case "/api/6.0/fo/asset/host/vm/detection/":
		if known("action", "output_format", "show_results", "show_igs", "status", "include_ignored", "include_disabled", "truncation_limit", "max_days_since_last_vm_scan", "ag_titles", "id_min") {
			n.detections(w, r.Form)
		}
	case "/api/4.0/fo/knowledge_base/vuln/":
		if n.noKB {
			simple(403, 2012)
			return
		}
		if len(r.Form.Get("ids")) > 8000 {
			simple(400, 1903)
			return
		}
		if known("action", "details", "ids") {
			n.knowledge(w, strings.Split(r.Form.Get("ids"), ","))
		}
	default:
		w.WriteHeader(404)
	}
}

func (n *qualysWeb) detections(w http.ResponseWriter, q url.Values) {
	from, _ := strconv.Atoi(q.Get("id_min"))
	days, _ := strconv.Atoi(q.Get("max_days_since_last_vm_scan"))
	limit, _ := strconv.Atoi(q.Get("truncation_limit"))
	limit = min(limit, n.most)
	states := strings.Split(q.Get("status"), ",")
	if q.Get("status") == "" {
		states = []string{"New", "Active", "Re-Opened"}
	}
	fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8" ?><!DOCTYPE HOST_LIST_VM_DETECTION_OUTPUT SYSTEM "https://x/api/6.0/fo/asset/host/vm/detection/dtd/output.dtd"><HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><DATETIME>2026-12-24T00:00:00Z</DATETIME><HOST_LIST>`)
	shown, next := 0, 0
	for _, h := range n.hosts {
		if h.id < from || time.Since(h.scanned) > time.Duration(days)*24*time.Hour {
			continue
		}
		if shown == limit {
			next = h.id
			break
		}
		shown++
		fmt.Fprintf(w, `<HOST><ID>%d</ID><IP>%s</IP><TRACKING_METHOD>%s</TRACKING_METHOD><OS><![CDATA[Windows 11]]></OS><DNS><![CDATA[%s]]></DNS><DNS_DATA><HOSTNAME>x</HOSTNAME></DNS_DATA><NETBIOS><![CDATA[%s]]></NETBIOS><QG_HOSTID>agent-%d</QG_HOSTID>%s%s<DETECTION_LIST>`,
			h.id, h.ip, h.tracking, h.dns, h.netbios, h.id, stampOf("LAST_VM_SCANNED_DATE", h.scanned), stampOf("LAST_VM_AUTH_SCANNED_DATE", h.auth))
		for _, d := range h.list {
			if d.kind == "Info" && q.Get("show_igs") != "1" || d.ignored && q.Get("include_ignored") != "1" || d.off && q.Get("include_disabled") != "1" || d.kind != "Info" && !slices.Contains(states, d.status) {
				continue
			}
			port := ""
			if d.port > 0 {
				port = fmt.Sprintf("<PORT>%d</PORT><PROTOCOL>tcp</PROTOCOL>", d.port)
			}
			status := "<STATUS>" + d.status + "</STATUS>"
			if d.kind == "Info" {
				status = ""
			}
			fmt.Fprintf(w, `<DETECTION><UNIQUE_VULN_ID>1</UNIQUE_VULN_ID><QID>%d</QID><TYPE>%s</TYPE><SEVERITY>4</SEVERITY>%s<SSL>0</SSL>%s%s%s%s<IS_IGNORED>%d</IS_IGNORED><IS_DISABLED>%d</IS_DISABLED></DETECTION>`,
				d.qid, d.kind, port, status, stampOf("LAST_FOUND_DATETIME", d.found), stampOf("LAST_TEST_DATETIME", d.tested), stampOf("LAST_FIXED_DATETIME", d.fixed), map[bool]int{true: 1}[d.ignored], map[bool]int{true: 1}[d.off])
		}
		fmt.Fprint(w, `</DETECTION_LIST></HOST>`)
	}
	fmt.Fprint(w, `</HOST_LIST>`)
	if next > 0 {
		q.Set("id_min", strconv.Itoa(next))
		address := "https://another.example.org/api/6.0/fo/asset/host/vm/detection/?" + q.Encode() // only the number may be used
		if n.truncated {
			address = ""
		}
		fmt.Fprintf(w, `<WARNING><CODE>1980</CODE><TEXT>%d record limit exceeded. Use URL to get next batch of results.</TEXT><URL><![CDATA[%s]]></URL></WARNING>`, limit, address)
	}
	fmt.Fprint(w, `</RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>`)
}

func (n *qualysWeb) knowledge(w http.ResponseWriter, ids []string) {
	fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8" ?><!DOCTYPE KNOWLEDGE_BASE_VULN_LIST_OUTPUT SYSTEM "https://x/k.dtd"><KNOWLEDGE_BASE_VULN_LIST_OUTPUT><RESPONSE><DATETIME>2026-12-24T00:00:00Z</DATETIME><VULN_LIST>`)
	for _, id := range ids {
		qid, _ := strconv.Atoi(id)
		c, there := n.kb[qid]
		if !there {
			continue
		}
		cves := ""
		for _, cve := range c.cves {
			cves += "<CVE><ID><![CDATA[" + cve + "]]></ID><URL>http://x</URL></CVE>"
		}
		if cves != "" {
			cves = "<CVE_LIST>" + cves + "</CVE_LIST>"
		}
		fmt.Fprintf(w, `<VULN><QID>%d</QID><VULN_TYPE>Vulnerability</VULN_TYPE><SEVERITY_LEVEL>4</SEVERITY_LEVEL><TITLE><![CDATA[Check %d]]></TITLE><PUBLISHED_DATETIME>2026-03-20T15:08:30Z</PUBLISHED_DATETIME><SOFTWARE_LIST><SOFTWARE><PRODUCT><![CDATA[edge]]></PRODUCT><VENDOR><![CDATA[microsoft]]></VENDOR></SOFTWARE>%s</SOFTWARE_LIST>%s<CONSEQUENCE><![CDATA[Somebody can &lt;do&gt; it.<BR>And more.<P>End]]></CONSEQUENCE><CVSS><BASE source="service">5.4</BASE></CVSS><CVSS_V3><BASE>9.8</BASE><ATTACK><VECTOR>1</VECTOR></ATTACK></CVSS_V3><DISCOVERY><REMOTE>%d</REMOTE></DISCOVERY></VULN>`, qid, qid, c.more, cves, map[bool]int{true: 1}[c.remote])
	}
	fmt.Fprint(w, `</VULN_LIST></RESPONSE></KNOWLEDGE_BASE_VULN_LIST_OUTPUT>`)
}

func TestQualys(t *testing.T) {
	n, now := newQualysWeb(t), time.Now().UTC().Truncate(time.Second)
	last, before := now.Add(-time.Hour), now.Add(-8*24*time.Hour)
	n.kb[1], n.kb[2], n.kb[3], n.kb[4] = webCheck{cves: []string{"CVE-2026-0001", "CVE-2026-0002"}}, webCheck{cves: []string{"CVE-2026-0003"}, remote: true, more: "<SOFTWARE><PRODUCT>x</PRODUCT><VENDOR>y</VENDOR></SOFTWARE>"}, webCheck{cves: []string{"CVE-2026-0004"}}, webCheck{}
	n.hosts = []*webHost{
		{id: 10, ip: "10.0.0.10", dns: "web.example.org", netbios: "WEB", tracking: "IP", scanned: last, auth: last, list: []webDetection{
			{qid: 1, kind: "Confirmed", status: "Active", found: last, tested: last},
			{qid: 2, kind: "Potential", status: "New", port: 443, found: last, tested: last},
			{qid: 3, kind: "Confirmed", status: "Active", found: last, tested: last, ignored: true},
			{qid: 4, kind: "Confirmed", status: "Active", found: last, tested: last},
			{qid: 5, kind: "Confirmed", status: "Active", found: last, tested: last},
			{qid: 45038, kind: "Info", found: last, tested: last}}},
		{id: 11, ip: "192.168.1.10", dns: "laptop", tracking: "AGENT", scanned: last, auth: before, list: []webDetection{{qid: 1, kind: "Confirmed", status: "Re-Opened", found: before, tested: before}}},
		{id: 12, ip: "10.0.0.12", tracking: "IP", scanned: last, list: []webDetection{{qid: 45038, kind: "Info", found: last, tested: last}}},
		{id: 13, ip: "10.0.0.13", tracking: "IP", scanned: now.Add(-200 * 24 * time.Hour)},
	}
	x := n.open("secret-of-the-test", nil)
	list, err := x.List(t.Context(), "")
	ok(t, err)
	var names []string
	for _, u := range list.Units {
		names = append(names, u.Name)
	}
	if fmt.Sprint(names) != "[web.example.org laptop 10.0.0.12]" {
		t.Error(names)
	}
	got, err := x.Get(t.Context(), &list.Units[0])
	ok(t, err)
	r := got[0]
	if r.Scanner != "qualys" || r.Asset.ID != "10" || r.Asset.Address != "10.0.0.10" || !r.Scanned.Equal(last) || len(r.Findings) != 3 || r.Skipped != 2 || fmt.Sprint(r.Ignored) != "[CVE-2026-0004 check 3]" || r.NoSignIn != "" || len(r.Retested) != 0 || r.Method != "" {
		t.Errorf("%+v", r)
	}
	if f := r.Findings[0]; f.Check != "1" || f.Package != "microsoft edge" || f.Title != "Check 1" || *f.Score != 9.8 || f.Severity != "Critical" || f.Description != "Somebody can <do> it.\nAnd more.\nEnd" || f.Where != "" {
		t.Errorf("%+v", f)
	}
	if f := r.Findings[2]; f.Package != "" || f.Where != "443/tcp" || !strings.HasPrefix(f.Description, "Uncertain") {
		t.Errorf("%+v", f)
	}
	if l := r.Look; l.Host != "answered" || l.Finished != "" || fmt.Sprint(l.Rights, l.RightsKnown, l.Ports, l.Machine) != "[local checks] true [443/tcp] [agent:agent-10 name:web os:windows]" {
		t.Errorf("%+v", l)
	}
	got, err = x.Get(t.Context(), &list.Units[1])
	ok(t, err)
	if r := got[0]; r.Asset.Address != "" || r.NoSignIn == "" || len(r.Findings) != 2 || r.Look.Host != "" {
		t.Errorf("%+v", r)
	}
	asked := len(n.asked)
	got, err = x.Get(t.Context(), &list.Units[2])
	if err != nil || len(got[0].Findings) != 0 || got[0].Look.Host != "answered" || len(n.asked) != asked {
		t.Error(got, err)
	}
	if _, err = x.Get(t.Context(), &Unit{Key: "99"}); err != ErrGone {
		t.Error(err)
	}
	first := list.Units[0].Version
	slices.Reverse(n.hosts[0].list)
	if list, _ = x.List(t.Context(), ""); list.Units[0].Version != first {
		t.Error("another order is no news")
	}
	n.hosts[0].list[0].found = last.Add(-time.Minute)
	n.hosts[0].list[0].tested = last.Add(-time.Minute)
	if list, _ = x.List(t.Context(), ""); list.Units[0].Version == first {
		t.Error("something new has the same version")
	}
	_, err = n.open("secret-of-the-test", object{"groups": []string{"Office", "Plant 2"}}).List(t.Context(), "")
	if last := n.asked[len(n.asked)-1]; err != nil || !strings.Contains(last, "ag_titles=Office%2CPlant+2") {
		t.Error(last, err)
	}
	for _, a := range n.asked {
		if strings.Contains(a, "secret") || !strings.HasPrefix(a, "POST ") {
			t.Error(a)
		}
	}
	n.truncated = true
	_, err = x.List(t.Context(), "")
	says(t, err, "only a part of the list")
}

// "Fixed" counts only when the same scan has surely looked. Each case takes one of the signs away.
func TestQualysRetested(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	last, before, older := now.Add(-time.Hour), now.Add(-8*24*time.Hour), now.Add(-20*24*time.Hour)
	good := func() *webHost {
		return &webHost{id: 10, ip: "10.0.0.10", tracking: "IP", scanned: last, auth: last, list: []webDetection{
			{qid: 1, kind: "Confirmed", status: "Fixed", found: before, fixed: last, tested: last},            // needs a sign-in
			{qid: 2, kind: "Confirmed", status: "Fixed", port: 443, found: before, fixed: last, tested: last}, // on a port
			{qid: 45038, kind: "Info", found: last, tested: last},
			{qid: 86000, kind: "Info", port: 443, found: last, tested: last}}}
	}
	for _, c := range []struct {
		what   string
		change func(h *webHost)
		want   string
	}{
		{"both", func(*webHost) {}, "CVE-2026-0001/1 CVE-2026-0002/2"},
		{"the scan could not sign in", func(h *webHost) { h.auth = before }, "CVE-2026-0002/2"},
		{"the port is not among the scanned ones, or closed", func(h *webHost) { h.list = h.list[:3] }, "CVE-2026-0001/1"},
		{"the port answered in an earlier scan only", func(h *webHost) { h.list[3].found = before }, "CVE-2026-0001/1"},
		{"the host did not answer", func(h *webHost) { h.list[2].found, h.list[3].found = older, older }, ""},
		{"only what is fixed too was found then", func(h *webHost) {
			h.list[2], h.list[3] = webDetection{qid: 3, kind: "Confirmed", status: "Fixed", port: 443, found: last, fixed: last, tested: last}, webDetection{qid: 3, kind: "Confirmed", status: "Fixed", found: last, fixed: last, tested: last}
		}, ""},
		{"found after the test", func(h *webHost) { h.list[0].found, h.list[1].found = now, now }, ""},
		{"never tested", func(h *webHost) { h.list[0].tested, h.list[1].tested = time.Time{}, time.Time{} }, ""},
		{"no date of the fix", func(h *webHost) { h.list[0].fixed, h.list[1].fixed = time.Time{}, time.Time{} }, ""},
		{"tested before it was called fixed", func(h *webHost) { h.list[0].tested, h.list[1].tested = before, before }, ""},
		{"ignored", func(h *webHost) { h.list[0].ignored = true }, "CVE-2026-0002/2"},
		{"switched off", func(h *webHost) { h.list[1].off = true }, "CVE-2026-0001/1"},
		{"still active", func(h *webHost) { h.list[0].status = "Active" }, "CVE-2026-0002/2"},
		{"a word that nobody knows", func(h *webHost) { h.list[0].status = "Closed" }, "CVE-2026-0002/2"},
		{"on another port it is still there", func(h *webHost) {
			h.list = append(h.list, webDetection{qid: 2, kind: "Confirmed", status: "Active", port: 8443, found: last, tested: last})
		}, "CVE-2026-0001/1"},
		{"a check from the network without a port", func(h *webHost) { h.list[1].port = 0 }, "CVE-2026-0001/1"},
	} {
		n := newQualysWeb(t)
		n.kb[1], n.kb[2] = webCheck{cves: []string{"CVE-2026-0001"}}, webCheck{cves: []string{"CVE-2026-0002"}, remote: true}
		h := good()
		c.change(h)
		n.hosts = []*webHost{h}
		x := n.open("secret-of-the-test", nil)
		list, err := x.List(t.Context(), "")
		ok(t, err)
		got, err := x.Get(t.Context(), &list.Units[0])
		ok(t, err)
		var all []string
		for _, r := range got[0].Retested {
			if !r.At.Equal(last) {
				t.Error(c.what, r.At)
			}
			all = append(all, r.CVE+"/"+r.Check)
		}
		if s := strings.Join(all, " "); s != c.want {
			t.Errorf("%s: %q instead of %q", c.what, s, c.want)
		}
	}
}

func TestQualysRounds(t *testing.T) {
	n, now := newQualysWeb(t), time.Now().UTC().Truncate(time.Second)
	n.kb[1] = webCheck{cves: []string{"CVE-2026-0001"}}
	fill := func() {
		n.hosts = nil
		for id := range 5 {
			n.hosts = append(n.hosts, &webHost{id: 10 + id, ip: fmt.Sprint("10.0.0.", 10+id), tracking: "IP", scanned: now, auth: now, list: []webDetection{{qid: 1, kind: "Confirmed", status: "Active", found: now, tested: now}}})
		}
	}
	fill()
	x := n.open("secret-of-the-test", nil)
	var waited time.Duration
	x.web.pause = func(_ context.Context, d time.Duration) error { waited += d; return nil }
	r := newRounds(qualysKind, x)
	step := func(what, want string) {
		t.Helper()
		_, err := r.round(t)
		if want == "" {
			ok(t, err)
		} else {
			says(t, err, want)
		}
		for id := range 5 {
			if got := r.cves(fmt.Sprint("host:A/10.0.0.", 10+id)); got != "CVE-2026-0001" || len(r.fixed)+len(r.gone) > 0 {
				t.Errorf("%s: %s, fixed %v, gone %v", what, got, r.fixed, r.gone)
			}
		}
		r.now = r.now.Add(6 * time.Hour)
	}
	step("the first", "")
	step("nothing new", "")
	n.limit = []string{"90"}
	step("the limit for an hour is reached", "")
	if waited != 90*time.Second {
		t.Error("waited", waited)
	}
	n.limit = []string{"", ""}
	step("too many at once", "")
	if waited != 150*time.Second {
		t.Error("waited", waited)
	}
	n.limit = []string{"3000"}
	step("too long to wait", "too many requests")
	n.bad = &trouble{status: 500, times: 1, path: "/detection/"}
	step("broken", "problem of its own")
	n.bad = &trouble{times: 1, cut: true, path: "/detection/"}
	step("cut", "broke off")
	n.hosts = nil
	step("no host", "suddenly empty")
	fill()
	step("all is well", "")
}

func TestQualysCheck(t *testing.T) {
	n := newQualysWeb(t)
	n.hosts = []*webHost{{id: 1, ip: "10.0.0.1", tracking: "IP", scanned: time.Now()}}
	text, err := n.open("secret-of-the-test", nil).Check(t.Context())
	if err != nil || !strings.HasPrefix(text, "Works.") {
		t.Error(text, err)
	}
	_, err = n.open("wrong", nil).Check(t.Context())
	says(t, err, "refused (401)")
	n.noKB = true
	_, err = n.open("secret-of-the-test", nil).Check(t.Context())
	says(t, err, "download of the KnowledgeBase")
	n.noKB, n.hosts = false, nil
	if text, err = n.open("secret-of-the-test", nil).Check(t.Context()); err != nil || !strings.Contains(text, "sees no host") {
		t.Error(text, err)
	}
	for _, body := range []string{`<!DOCTYPE X [<!ENTITY a "b">]><HOST_LIST_VM_DETECTION_OUTPUT/>`, `<html/>`, `{}`, ``, `<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST><HOST><ID>1</ID>`} {
		other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body) }))
		x := opened(t, qualysKind, other, "reader", "x", nil).(*qualys)
		_, err := x.List(t.Context(), "")
		says(t, err, "not one of Qualys")
		other.Close()
	}
	if _, wrong := build(qualysKind, Values{"name": []byte(`"Q"`), "address": []byte(`"https://x.example.org"`), "groups": []byte(`["a,b"]`)}, nil); len(wrong) != 1 {
		t.Error(wrong)
	}
}
