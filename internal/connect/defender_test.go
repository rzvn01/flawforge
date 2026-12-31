package connect

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// defenderWeb plays the sign-in of Microsoft and the API of Defender as their pages describe them, with their limits.
type defenderWeb struct {
	*httptest.Server
	t        *testing.T
	rights   []string
	disabled bool
	code     int // of a sign-in that is refused
	size     int // rows on a page
	machines []object
	programs []object
	flaws    []object
	bad      *trouble
	asked    []string
	clock    time.Duration              // what the connector has waited
	calls    map[string][]time.Duration // by path
	stored   map[string][]object        // what a next page goes on with, even if there is a new export
	cert     *x509.Certificate
}

type object = map[string]any

func newDefenderWeb(t *testing.T) *defenderWeb {
	d := &defenderWeb{t: t, rights: []string{"Machine.Read.All", "Vulnerability.Read.All", "Software.Read.All"}, size: 2, calls: map[string][]time.Duration{}, stored: map[string][]object{}}
	d.Server = httptest.NewTLSServer(d)
	before := defenderClouds
	defenderClouds = append(slices.Clone(before), &defenderCloud{[]string{strings.TrimPrefix(d.URL, "https://")}, d.URL, "https://api.example.org/.default"})
	t.Cleanup(func() { d.Close(); defenderClouds = before })
	return d
}

func (d *defenderWeb) open(secret string, more object) *defender {
	all := object{"tenant": "contoso.example"}
	for k, v := range more {
		all[k] = v
	}
	x := opened(d.t, defenderKind, d.Server, "client-1", secret, all).(*defender)
	x.web.pause = func(_ context.Context, wait time.Duration) error { d.clock += wait; return nil }
	return x
}

func (d *defenderWeb) fail(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"error":{"code":%q,"message":"INNER TEXT","target":"x"}}`, code)
}

func (d *defenderWeb) signIn(w http.ResponseWriter, r *http.Request) {
	ok(d.t, r.ParseForm())
	refuse := func(status, code int) {
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"error":"invalid_client","error_description":"AADSTS%d: INNER TEXT","error_codes":[%d]}`, code, code)
	}
	switch f := r.PostForm; {
	case r.Method != "POST" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.URL.RawQuery != "":
		refuse(400, 900144)
	case r.URL.Path != "/contoso.example/oauth2/v2.0/token":
		refuse(400, 90002)
	case d.code != 0:
		refuse(401, d.code)
	case f.Get("grant_type") != "client_credentials" || f.Get("scope") != "https://api.example.org/.default":
		refuse(400, 70011)
	case f.Get("client_id") != "client-1":
		refuse(400, 700016)
	case d.cert != nil && !d.proven(f):
		refuse(401, 700027)
	case d.cert == nil && f.Get("client_secret") != "secret-of-the-test":
		refuse(401, 7000215)
	default:
		fmt.Fprint(w, `{"token_type":"Bearer","expires_in":3599,"ext_expires_in":3599,"access_token":"token-INNER"}`)
	}
}

func (d *defenderWeb) proven(f url.Values) bool {
	parts := strings.Split(f.Get("client_assertion"), ".")
	if len(parts) != 3 || f.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" || f.Has("client_secret") {
		return false
	}
	var head struct {
		Alg   string
		Print string `json:"x5t#S256"`
	}
	var says struct {
		Aud, Iss, Sub, Jti string
		Nbf, Exp           int64
	}
	for i, to := range []any{&head, &says} {
		data, _ := base64.RawURLEncoding.DecodeString(parts[i])
		ok(d.t, json.Unmarshal(data, to))
	}
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum, print, now := sha256.Sum256([]byte(parts[0]+"."+parts[1])), sha256.Sum256(d.cert.Raw), time.Now().Unix()
	return head.Alg == "PS256" && head.Print == base64.RawURLEncoding.EncodeToString(print[:]) && says.Aud == d.URL+"/contoso.example/oauth2/v2.0/token" && says.Iss == "client-1" && says.Sub == "client-1" && says.Jti != "" &&
		says.Nbf <= now && says.Exp > now && says.Exp < now+600 && rsa.VerifyPSS(d.cert.PublicKey.(*rsa.PublicKey), crypto.SHA256, sum[:], signature, nil) == nil
}

func (d *defenderWeb) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.asked = append(d.asked, r.Method+" "+r.URL.RequestURI())
	if d.bad.meets(w, r) {
		return
	}
	if strings.HasSuffix(r.URL.Path, "/token") {
		d.signIn(w, r)
		return
	}
	list, right, perMinute := d.machines, "Machine.Read.All", 100
	switch r.URL.Path {
	case defenderMachines:
	case defenderPrograms:
		list, right, perMinute = d.programs, "Software.Read.All", 30
	case defenderFlaws:
		list, right, perMinute = d.flaws, "Vulnerability.Read.All", 30
	default:
		d.fail(w, 404, "NotFound")
		return
	}
	last := slices.DeleteFunc(d.calls[r.URL.Path], func(at time.Duration) bool { return at <= d.clock-time.Minute })
	d.calls[r.URL.Path] = append(last, d.clock)
	q := r.URL.Query()
	number := func(name string, usual, most int) int {
		n, err := strconv.Atoi(q.Get(name))
		if !q.Has(name) {
			return usual
		}
		if err != nil || n > most || n < 0 {
			return -1
		}
		return n
	}
	top, page, skip := number("$top", 10_000, 10_000), number("pageSize", 50_000, 200_000), number("$skip", 0, 1<<30)
	switch {
	case r.Method != "GET" || r.Header.Get("Authorization") != "Bearer token-INNER":
		d.fail(w, 401, "Unauthorized")
		return
	case d.disabled:
		d.fail(w, 403, "DisabledFeature")
		return
	case !slices.Contains(d.rights, right):
		d.fail(w, 403, "Forbidden")
		return
	case len(d.calls[r.URL.Path]) > perMinute:
		w.Header().Set("Retry-After", "20")
		d.fail(w, 429, "TooManyRequests")
		return
	case top < 0 || page < 0 || skip < 0 || q.Has("$skip") && r.URL.Path != defenderMachines:
		d.fail(w, 400, "ODataError")
		return
	}
	out := object{"@odata.context": "https://api.example.org/$metadata"}
	if r.URL.Path == defenderMachines {
		if len(list) == 0 {
			d.fail(w, 404, "ResourceNotFound")
			return
		}
		list = list[min(skip, len(list)):]
		out["value"] = list[:min(top, len(list))]
	} else if q.Has("$top") {
		out["value"] = list[:min(top, len(list))]
	} else {
		from := 0
		if mark := q.Get("$skiptoken"); mark != "" {
			key, at, _ := strings.Cut(mark, "/")
			list = d.stored[key]
			from, _ = strconv.Atoi(at)
		}
		to := min(from+min(page, d.size), len(list))
		out["value"] = append([]object{}, list[from:to]...)
		if to < len(list) {
			key := fmt.Sprint(r.URL.Path, len(d.stored))
			key = strings.ReplaceAll(key, "/", "-")
			d.stored[key] = list
			out["@odata.nextLink"] = d.URL + r.URL.Path + "?pagesize=" + strconv.Itoa(page) + "&$skiptoken=" + url.QueryEscape(key+"/"+strconv.Itoa(to))
		}
	}
	json.NewEncoder(w).Encode(out)
}

func (d *defenderWeb) machine(id, name string, ago time.Duration) object {
	m := object{"id": id, "computerDnsName": name, "firstSeen": time.Now().Add(-90 * 24 * time.Hour).UTC().Format(time.RFC3339Nano), "lastSeen": time.Now().Add(-ago).UTC().Format(time.RFC3339Nano), "osPlatform": "Windows11", "version": "24H2",
		"lastIpAddress": "10.0.0." + strconv.Itoa(len(d.machines)+1), "rbacGroupName": "Office", "onboardingStatus": "Onboarded", "healthStatus": "Active", "aadDeviceId": nil}
	d.machines = append(d.machines, m)
	return m
}

// program adds one, with the CVEs of it. Without any, it is in the list of flaws all the same.
func (d *defenderWeb) program(id, vendor, name, version, cves string, registry ...string) {
	if registry == nil {
		registry = []string{`HKEY_LOCAL_MACHINE\SOFTWARE\` + name}
	}
	seen := time.Time{}
	for _, m := range d.machines {
		if m["id"] == id {
			seen = defenderTime(m["lastSeen"].(string))
		}
	}
	row := func(more object) object {
		o := object{"deviceId": id, "deviceName": "x", "osPlatform": "Windows11", "rbacGroupName": "Office", "softwareVendor": vendor, "softwareName": name, "softwareVersion": version, "diskPaths": []string{}, "registryPaths": registry}
		for k, v := range more {
			o[k] = v
		}
		return o
	}
	d.programs = append(d.programs, row(object{"numberOfWeaknesses": len(strings.Fields(cves)), "endOfSupportDate": nil}))
	for _, cve := range cmpList(strings.Fields(cves), "") {
		o := row(object{"id": "x", "cveId": nil, "vulnerabilitySeverityLevel": nil, "lastSeenTimestamp": seen.Format("2006-01-02 15:04:05"), "firstSeenTimestamp": "2026-12-01 10:00:00.1234567", "recommendedSecurityUpdate": nil, "recommendedSecurityUpdateId": nil})
		if cve != "" {
			o["cveId"], o["vulnerabilitySeverityLevel"], o["cvssScore"], o["recommendedSecurityUpdate"], o["recommendedSecurityUpdateId"] = cve, "High", 7.8, "December 2026 Security Updates", "5071234"
		}
		d.flaws = append(d.flaws, o)
	}
}

func cmpList(list []string, usual string) []string {
	if len(list) == 0 {
		return []string{usual}
	}
	return list
}

func (d *defenderWeb) forget() { d.programs, d.flaws = nil, nil }

func TestDefenderReads(t *testing.T) {
	d := newDefenderWeb(t)
	d.machine("m1", "pc-1.example.org", 2*time.Hour)
	d.machine("m2", "pc-2.example.org", 5*24*time.Hour)["rbacGroupName"] = "Servers"
	d.machine("m3", "long-ago.example.org", 40*24*time.Hour)
	d.machine("m4", "printer", time.Hour)["onboardingStatus"] = "CanBeOnboarded"
	d.machine("m5", "new.example.org", time.Hour)
	d.machine("m6", "PC-1.example.org", 9*24*time.Hour) // the one before m1
	d.machines[0]["firstSeen"] = time.Now().Add(-8 * 24 * time.Hour).UTC().Format(time.RFC3339Nano)
	d.program("m1", "microsoft", "windows_11", "10.0.26100.2605", "CVE-2026-0001 CVE-2026-0002")
	d.program("m1", "google", "chrome", "140.0.1", "CVE-2026-0003", `HKEY_USERS\S-1-5-21\SOFTWARE\Chrome`)
	d.program("m1", "7-zip", "7-zip", "26.0", "")
	d.program("m2", "microsoft", "sql_server_2019", "15.0.2000.5", "CVE-2026-0004")
	d.program("m3", "x", "x", "1", "CVE-2026-0005")
	d.program("m6", "x", "x", "1", "CVE-2026-0006")
	x := d.open("secret-of-the-test", nil)
	list, err := x.List(t.Context(), "")
	ok(t, err)
	var names []string
	for _, u := range list.Units {
		names = append(names, fmt.Sprint(u.Name, " ", u.Later))
	}
	if fmt.Sprint(names) != "[pc-1.example.org false pc-2.example.org false new.example.org true]" {
		t.Error(names)
	}
	for _, want := range []string{"no list of programs of 1 machine", "1 machine did not report", "1 machine was set up again"} {
		if !strings.Contains(list.Note, want) {
			t.Error(list.Note)
		}
	}
	got, err := x.Get(t.Context(), &list.Units[0])
	ok(t, err)
	r := got[0]
	if a := r.Asset; r.Scanner != "defender" || a.ID != "m1" || a.Name != "pc-1.example.org" || a.Address != "" || a.OS != "Windows 11 24H2" || a.Kind != "host" || time.Since(r.Scanned) > 3*time.Hour || r.Partial != "" {
		t.Errorf("%+v", r)
	}
	if len(r.Findings) != 3 || r.Findings[0].Package != "microsoft windows 11" || r.Findings[0].Installed != "10.0.26100.2605" || r.Findings[0].Fixed != "" || r.Findings[0].Severity != "High" || *r.Findings[0].Score != 7.8 || !strings.Contains(r.Findings[0].Description, "December 2026 Security Updates KB5071234") {
		t.Errorf("%+v", r.Findings)
	}
	if p := r.Packages; p.Worth != report.Unknown || !p.Has("7-zip", "26.0") || !p.Has("google chrome", "140.0.1") || !slices.Contains(p.Kinds, report.InFiles) || !slices.Contains(p.Kinds, report.InMachine) {
		t.Errorf("%+v", p)
	}
	if l := r.Look; l.Host != "answered" || l.Finished != "yes" || fmt.Sprint(l.Machine) != "[agent:m1 name:pc-1.example.org os:windows]" {
		t.Errorf("%+v", l)
	}
	// Entries of a silent machine expire after some days, so its list proves nothing.
	got, err = x.Get(t.Context(), &list.Units[1])
	ok(t, err)
	if r := got[0]; !strings.Contains(r.Partial, "has not reported") || r.Packages.Worth != report.Unknown || r.Look.Host != "" || r.Look.Finished != "" || len(r.Findings) != 1 {
		t.Errorf("%+v", r)
	}
	if _, err := x.Get(t.Context(), &list.Units[2]); err != ErrLater {
		t.Error(err)
	}
	if _, err := x.Get(t.Context(), &Unit{Key: "m9"}); err != ErrGone {
		t.Error(err)
	}
	before := len(d.asked)
	x.Done()
	if got, err = x.Get(t.Context(), &list.Units[0]); err != nil || len(got[0].Findings) != 3 || len(d.asked) == before {
		t.Error("without a list before:", err)
	}
	if list, err = d.open("secret-of-the-test", object{"groups": []string{"serv*"}}).List(t.Context(), ""); err != nil || len(list.Units) != 1 {
		t.Error(list, err)
	}
	if list, err = d.open("secret-of-the-test", object{"days": 60}).List(t.Context(), ""); err != nil || len(list.Units) != 4 {
		t.Error(list, err)
	}
	for _, a := range d.asked {
		if strings.Contains(a, "secret") || strings.Contains(a, "INNER") {
			t.Error("in an address:", a)
		}
	}
}

func TestDefenderVersions(t *testing.T) {
	d := newDefenderWeb(t)
	d.machine("m1", "pc-1.example.org", time.Hour)
	d.program("m1", "a", "a", "1", "CVE-2026-0001 CVE-2026-0002")
	d.program("m1", "b", "b", "1", "")
	x := d.open("secret-of-the-test", nil)
	version := func() string {
		list, err := x.List(t.Context(), "")
		ok(t, err)
		return list.Units[0].Version
	}
	first := version()
	slices.Reverse(d.flaws)
	slices.Reverse(d.programs)
	if version() != first {
		t.Error("another order is no news")
	}
	d.programs[0]["softwareVersion"] = "2"
	second := version()
	d.flaws = d.flaws[:2]
	if second == first || version() == second {
		t.Error("something new has the same version")
	}
}

// Many pages stay below the limits, and none is asked for twice.
func TestDefenderManyPages(t *testing.T) {
	d := newDefenderWeb(t)
	d.machine("m1", "pc-1.example.org", time.Hour)
	for i := range 140 {
		d.program("m1", "a", fmt.Sprint("p", i), "1", fmt.Sprintf("CVE-2026-%04d", i+1))
	}
	x := d.open("secret-of-the-test", nil)
	list, err := x.List(t.Context(), "")
	ok(t, err)
	got, err := x.Get(t.Context(), &list.Units[0])
	ok(t, err)
	if len(got[0].Findings) != 140 || len(d.asked) != 1+1+70+70 {
		t.Error(len(got[0].Findings), len(d.asked))
	}
	// A link to another server does not get the token.
	x.Done()
	d.stored = map[string][]object{}
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("another server was asked") }))
	defer other.Close()
	x.web.client.Transport = swap{x.web.client.Transport, d.URL + defenderPrograms, other.URL + defenderPrograms}
	_, err = x.List(t.Context(), "")
	says(t, err, "leads elsewhere")
}

// swap changes a text in answers.
type swap struct {
	http.RoundTripper
	from, to string
}

func (s swap) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	answer, err := s.RoundTripper.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	defer answer.Body.Close()
	var b strings.Builder
	if _, err := fmt.Fprint(&b, readAll(answer)); err != nil {
		return nil, err
	}
	w.WriteHeader(answer.StatusCode)
	w.WriteString(strings.ReplaceAll(b.String(), s.from, s.to))
	return w.Result(), nil
}

func readAll(r *http.Response) string {
	var v json.RawMessage
	json.NewDecoder(r.Body).Decode(&v)
	return string(v)
}

func TestDefenderRounds(t *testing.T) {
	d := newDefenderWeb(t)
	const one, two = "host:A/m1", "host:A/m2"
	fill := func() {
		d.machines = nil
		d.forget()
		d.machine("m1", "pc-1.example.org", time.Hour)
		d.machine("m2", "pc-2.example.org", time.Hour)
		d.program("m1", "a", "a", "1", "CVE-2026-0001 CVE-2026-0002")
		d.program("m2", "b", "b", "1", "CVE-2026-0003")
	}
	fill()
	x := d.open("secret-of-the-test", nil)
	r := newRounds(defenderKind, x)
	step := func(what, want string) {
		t.Helper()
		_, err := r.round(t)
		if want == "" {
			ok(t, err)
		} else {
			says(t, err, want)
		}
		if len(r.assets) != 2 || len(r.fixed)+len(r.gone) > 0 {
			t.Errorf("%s: %v fixed %v gone %v", what, r.assets, r.fixed, r.gone)
		}
		for asset, want := range map[string]string{one: "CVE-2026-0001 CVE-2026-0002", two: "CVE-2026-0003"} {
			if got := r.cves(asset); got != want {
				t.Errorf("%s: %s has %s", what, asset, got)
			}
		}
		r.now = r.now.Add(6 * time.Hour)
	}
	step("the first", "")
	step("nothing new", "")
	d.bad = &trouble{status: 429, times: 3, path: "SoftwareInventory"}
	step("busy", "")
	d.bad = &trouble{status: 429, times: 4, path: "SoftwareVulnerabilities"}
	step("very busy", "too many requests")
	d.bad = &trouble{times: 1, cut: true, path: "SoftwareVulnerabilities"}
	step("cut", "not one of Microsoft Defender")
	d.bad = &trouble{status: 500, times: 1, path: "SoftwareInventory"}
	step("broken", "problem of its own")
	d.rights = d.rights[:2]
	step("a right is gone", "Software.Read.All")
	d.rights = append(d.rights, "Software.Read.All")
	d.code = 7000222
	x = d.open("secret-of-the-test", nil)
	r.line.Connector = x
	step("the secret has expired", "has expired")
	d.code = 0
	d.forget()
	step("the lists are empty", "")
	fill()
	d.programs, d.flaws = d.programs[1:], d.flaws[2:]
	step("one machine has no programs", "")
	d.machines = nil
	step("no machine", "knows no machine")
	fill()
	d.machines = d.machines[:1]
	step("one is not listed", "")
	fill()
	step("all is well", "")
}

func TestDefenderCheck(t *testing.T) {
	d := newDefenderWeb(t)
	d.machine("m1", "pc-1.example.org", time.Hour)
	d.program("m1", "a", "a", "1", "CVE-2026-0001")
	text, err := d.open("secret-of-the-test", nil).Check(t.Context())
	if err != nil || !strings.HasPrefix(text, "Works.") {
		t.Error(text, err)
	}
	check := func(want string) {
		t.Helper()
		_, err := d.open("secret-of-the-test", nil).Check(t.Context())
		says(t, err, want)
	}
	all := d.rights
	d.rights = []string{"Machine.Read.All"}
	check("lacks the application permissions Vulnerability.Read.All, Software.Read.All")
	d.rights = all[1:]
	check("lacks the application permission Machine.Read.All")
	d.rights, d.disabled = all, true
	check("is not switched on")
	d.disabled = false
	for code, want := range map[int]string{7000215: "secret is wrong", 7000222: "has expired", 700016: "no app with this client ID", 90002: "no tenant", 1: "did not let the app sign in"} {
		d.code = code
		check(want)
	}
	d.code = 0
	_, err = d.open("another", nil).Check(t.Context())
	says(t, err, "secret is wrong")
}

func TestDefenderCertificate(t *testing.T) {
	d := newDefenderWeb(t)
	d.machine("m1", "pc-1.example.org", time.Hour)
	d.cert = d.Certificate() // any will do
	key, err := x509.MarshalPKCS8PrivateKey(d.TLS.Certificates[0].PrivateKey)
	ok(t, err)
	both := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d.cert.Raw})) + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	if text, err := d.open(both, nil).Check(t.Context()); err != nil {
		t.Error(text, err)
	}
	_, err = d.open("-----BEGIN PRIVATE KEY-----\nsecret-of-the-test", nil).Check(t.Context())
	says(t, err, "certificate cannot be used")
}

func TestDefenderSettings(t *testing.T) {
	wrongOf := func(more object) string {
		v := Values{}
		for k, x := range (object{"name": "D", "kind": "defender", "address": "api.security.microsoft.com", "username": "c", "tenant": "00000000-0000-0000-0000-000000000000"}) {
			v[k], _ = json.Marshal(x)
		}
		for k, x := range more {
			v[k], _ = json.Marshal(x)
		}
		_, wrong := build(defenderKind, v, map[string]bool{"address": true})
		return fmt.Sprint(wrong)
	}
	for _, good := range []object{nil, {"address": "https://eu.api.security.microsoft.com/"}, {"address": "https://api-gov.securitycenter.microsoft.us"}, {"tenant": "contoso.onmicrosoft.com"}} {
		if wrong := wrongOf(good); wrong != "[]" {
			t.Error(good, wrong)
		}
	}
	for _, bad := range []object{{"address": "https://api.security.microsoft.com.example.org"}, {"address": "https://api.security.microsoft.com:8443"}, {"address": "https://api.security.microsoft.com/x"}, {"tenant": ""}, {"tenant": "a/b"}, {"tenant": "../x"}, {"fingerprint": strings.Repeat("ab", 32)}} {
		if wrong := wrongOf(bad); wrong == "[]" {
			t.Error("accepted:", bad)
		}
	}
	for _, c := range defenderClouds {
		if u, err := url.Parse(c.signIn); err != nil || !strings.HasPrefix(u.Host, "login.microsoftonline.") {
			t.Error(c.signIn)
		}
	}
	for system, want := range map[string][2]string{"Windows 11 24H2": {"Windows11", "24H2"}, "Windows Server 2019 1809": {"WindowsServer2019", "1809"}, "Ubuntu 22.4": {"Ubuntu", "22.4"}} {
		if got := systemName(want[0], want[1]); got != system {
			t.Error(got)
		}
	}
}
