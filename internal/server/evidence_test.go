package server

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	tables "encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// unpacked is a package of evidence as an auditor has it.
type unpacked struct {
	*testing.T
	files map[string][]byte
	rows  map[string][]map[string]string // by file, each row by the name of its column
}

func unpack(t *testing.T, data []byte) *unpacked {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	ok(t, err)
	u := &unpacked{t, map[string][]byte{}, map[string][]map[string]string{}}
	for _, f := range z.File {
		r, err := f.Open()
		ok(t, err)
		text, err := io.ReadAll(r)
		ok(t, err)
		_, name, _ := strings.Cut(f.Name, "/")
		if u.files[name] = text; !strings.HasSuffix(name, ".csv") {
			continue
		}
		all, err := tables.NewReader(bytes.NewReader(bytes.TrimPrefix(text, []byte("\ufeff")))).ReadAll()
		ok(t, err)
		u.rows[name] = []map[string]string{}
		for _, row := range all[1:] {
			by := map[string]string{}
			for i, head := range all[0] {
				by[head] = row[i]
			}
			u.rows[name] = append(u.rows[name], by)
		}
	}
	return u
}

func (u *unpacked) count(file string, is func(map[string]string) bool) (n int) {
	for _, r := range u.rows[file] {
		if is(r) {
			n++
		}
	}
	return
}

func evidenceOf(t *testing.T, s *Server, me *person, query string) *unpacked {
	t.Helper()
	w := me.send(s, http.MethodGet, "/api/v1/exports/evidence.zip"+query, "", nil)
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/zip" {
		t.Fatal(w.Code, w.Body)
	}
	return unpack(t, w.Body.Bytes())
}

func demoServer(t *testing.T) *Server {
	c, problems := config.Load(environment(map[string]string{"MODE": "demo", "DEMO_DB": ":memory:"}))
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	s, err := New(t.Context(), c)
	ok(t, err)
	t.Cleanup(s.Close)
	s.origin = publicOrigin
	return s
}

// The package has the numbers of the page, and its files have as many rows as these numbers say.
func TestEvidenceHasTheNumbersOfThePage(t *testing.T) {
	s, me := demoServer(t), &person{t: t}
	number := func(n int) string { return fmt.Sprint(n) }
	for _, query := range []string{"", "?period=month", "?period=quarter"} {
		q, _ := url.ParseQuery(strings.TrimPrefix(query, "?"))
		c := &call{state: s.fresh(), r: me.request(http.MethodGet, "/api/v1/comparison"+query, "", nil), q: q, user: &auth.User{Admin: true}}
		m, err := s.managementOf(c)
		ok(t, err)
		u := evidenceOf(t, s, me, query)
		in := func(what string) func(map[string]string) bool {
			return func(r map[string]string) bool {
				return r["In the period"] == "yes" && strings.HasPrefix(r["What"], what)
			}
		}
		equal(t, query+" fixed", u.count("findings-closed.csv", in("Fixed")), m.Fixes.Fixed)
		equal(t, query+" came back", u.count("findings-closed.csv", in("Came back")), m.Fixes.Reopened)
		equal(t, query+" in time", u.count("findings-closed.csv", func(r map[string]string) bool { return in("Fixed")(r) && r["Within the deadline"] == "yes" }), m.Fixes.OnTime)
		for level, b := range m.Balance.Levels {
			equal(t, query+" fixed by severity", u.count("findings-closed.csv", func(r map[string]string) bool {
				return in("Fixed")(r) && r["Severity"] == string(triage.Levels[level])
			}), b.Fixed)
		}
		if m.Period.Last == today() {
			equal(t, query+" there now", len(u.rows["findings-now.csv"]), *m.Balance.All.Now)
			equal(t, query+" open now", u.count("findings-now.csv", func(r map[string]string) bool {
				return r["State"] == "Awaiting review" || r["State"] == "Investigating" || r["State"] == "Remediation required"
			}), *m.Open.Now)
			equal(t, query+" past due now", u.count("findings-now.csv", func(r map[string]string) bool { return r["Past due"] == "yes" }), *m.Overdue.Now)
			equal(t, query+" accepted", u.count("findings-now.csv", func(r map[string]string) bool { return r["State"] == "Risk accepted" }), m.Accepted.Findings)
		}
		// Every finding that a decision closes has that decision in the package.
		decisions := map[string]map[string]string{}
		for _, r := range u.rows["decisions.csv"] {
			decisions[r["Decision ID"]] = r
		}
		covers := map[string]int{}
		for _, r := range u.rows["findings-now.csv"] {
			if id := r["Decision ID"]; id != "" {
				if covers[id]++; decisions[id] == nil && m.Period.Last == today() {
					t.Fatalf("%s: the decision of %s, %s, is missing", query, r["Finding"], r["State"])
				}
				if d := decisions[id]; d != nil && m.Period.Last == today() && (d["Closes findings"] == "no, they stay open") != (r["State"] == "Investigating" || r["State"] == "Remediation required") {
					t.Errorf("%s: %s is %s, and its decision says: closes findings: %s", query, r["Finding"], r["State"], d["Closes findings"])
				}
			}
		}
		for id, n := range covers {
			if d := decisions[id]; d != nil && m.Period.Last == today() && d["Hosts covered now"] != number(n) {
				t.Errorf("%s: %s covers %s, but %d findings name it", query, id, d["Hosts covered now"], n)
			}
		}
		u.checksums()
		page := string(u.files["index.html"])
		if strings.Contains(strings.ToLower(page), "complian") || !strings.Contains(page, m.Period.First) {
			t.Error("the page:", page[:300])
		}
	}
}

// checksums does what a person does with the page.
func (u *unpacked) checksums() {
	u.Helper()
	lines := strings.Split(strings.TrimSpace(string(u.files["SHA256SUMS.txt"])), "\n")
	equal(u.T, "files with a checksum", len(lines), len(u.files)-1)
	page := string(u.files["index.html"])
	for _, line := range lines {
		sum, name, _ := strings.Cut(line, "  ")
		got := sha256.Sum256(u.files[name])
		equal(u.T, name, hex.EncodeToString(got[:]), sum)
		if name != "index.html" && !regexp.MustCompile(regexp.QuoteMeta(name)+`</td><td>[^<]*</td><td class="n">`+fmt.Sprint(len(u.rows[name]))+`</td><td><code>`+sum).MatchString(page) {
			u.Errorf("the page has another number of rows or checksum for %s", name)
		}
	}
}

// An auditor takes five findings and follows each from its discovery to its end: fixed, back again, gone without a
// proof, accepted by one person and approved by another, and still open.
func TestFollowingFindingsThroughTheEvidence(t *testing.T) {
	s := withoutWazuh(t, map[string]string{"APPROVAL": "analyst"})
	me := &person{t: t}
	day := func(ago int) time.Time { return time.Now().UTC().AddDate(0, 0, -ago) }
	past := func(kind, cve string, ago, days, onTime int, proof *triage.Proof) {
		ok(t, s.db.AddChanges(t.Context(), kind, day(ago).Format(time.DateOnly), []triage.Change{{CVE: cve, Host: "host:web", Severity: 3, Name: "web", Group: "Shop", Days: days, OnTime: onTime, Proof: proof}}))
	}
	past(store.Fixed, "CVE-2026-0001", 5, 10, 1, &triage.Proof{By: "Nessus", At: day(5), Seen: []triage.Seen{{Name: "openssl", Before: "3.0.1", Now: "3.0.9"}}})
	past(store.Fixed, "CVE-2026-0002", 20, 40, 1, &triage.Proof{By: "Nessus", At: day(20), Seen: []triage.Seen{{Name: "zlib", Before: "1.2", Now: "1.3"}}})
	past(store.Reopened, "CVE-2026-0002", 8, 0, 0, nil)
	past(store.Fixed, "CVE-2026-0003", 90, 3, 1, nil) // before the period
	past(store.Fixed, "CVE-2026-0009", 4, 6, 1, nil)
	ok(t, s.db.AddLeft(t.Context(), day(3).Format(time.DateOnly), []triage.Change{{CVE: "CVE-2026-0004", Host: "host:web", Severity: 4, Name: "web", Why: triage.WhyQuiet, Days: 50}}))
	past(store.Fixed, "CVE-2026-0007", 6, 9, 1, &triage.Proof{By: "Wazuh", Seen: []triage.Seen{{Name: "libx", Before: "1"}}})
	gone := triage.Change{Day: day(6).Format(time.DateOnly), CVE: "CVE-2026-0007", Host: "host:web", Severity: 3, Name: "web", Pkg: "libx", Proof: &triage.Proof{Back: "libx", Closed: day(6).Format(time.DateOnly)}}
	n, err := s.db.Restore(t.Context(), day(2).Format(time.DateOnly), []store.Back{{Fix: gone, Open: triage.Pending{Change: gone}}})
	ok(t, err)
	equal(t, "open again", n, 1)
	ok(t, s.db.AddChanges(t.Context(), store.Reopened, day(1).Format(time.DateOnly), []triage.Change{{CVE: "CVE-2026-0008", Host: "host:web", Severity: 3, Name: "web", Pkg: "liby", By: "Trivy"}}))
	hand(t, s, "nessus", "host", "web", finding("CVE-2026-0002", "High", "3.0.1", "3.0.9"), finding("CVE-2026-0005", "High", "3.0.1", "3.0.9"), finding("CVE-2026-0006", "Low", "3.0.1", ""))
	id := me.v1(s, "POST /decisions/preview", object{"cve": "CVE-2026-0006", "scope": "all", "value": "*", "severity": "all", "state": "risk-accepted", "owner": "Ops", "expires": time.Now().AddDate(0, 1, 0).Format(time.DateOnly), "reason": "=no way in from outside"}, 200)
	me.v1(s, "POST /decisions", object{"cve": "CVE-2026-0006", "scope": "all", "value": "*", "severity": "all", "state": "risk-accepted", "owner": "Ops", "expires": time.Now().AddDate(0, 1, 0).Format(time.DateOnly), "reason": "=no way in from outside", "fingerprint": id["fingerprint"]}, 201)
	asked := s.db.Events()[0]
	ok(t, s.db.Append(t.Context(), []triage.Event{{ID: "yes", Approves: asked.ID, Actor: "bob", Name: "Bob", At: stamp(), State: "Approved", CVE: asked.CVE, Scope: asked.Scope, Value: asked.Value}}, 1, ""))
	ok(t, s.saveFigures(t.Context()))

	u := evidenceOf(t, s, me, "")
	if out := os.Getenv("EVIDENCE_OUT"); out != "" {
		for name, data := range u.files {
			ok(t, os.WriteFile(out+"/"+name, data, 0o600))
		}
	}
	of := func(file, cve string) (rows []map[string]string) {
		for _, r := range u.rows[file] {
			if r["Finding"] == cve+" host:web" {
				rows = append(rows, r)
			}
		}
		return
	}
	is := func(r map[string]string, column, want string) {
		t.Helper()
		if !strings.Contains(r[column], want) || want == "" && r[column] != "" {
			t.Errorf("%s: %q is %q, expected %q", r["Finding"], column, r[column], want)
		}
	}
	one := of("findings-closed.csv", "CVE-2026-0001")[0]
	is(one, "What", "Fixed")
	is(one, "First detected", day(15).Format(time.DateOnly))
	is(one, "Within the deadline", "yes")
	is(one, "Proof", "openssl 3.0.1 is now 3.0.9")
	two := of("findings-closed.csv", "CVE-2026-0002")
	equal(t, "fixed and back", len(two), 2)
	is(two[0], "What", "Not counted as fixed: found again later")
	is(two[0], "Within the deadline", "")
	is(two[0], "Proof", "zlib 1.2 is now 1.3")
	is(two[1], "What", "Came back")
	is(of("findings-now.csv", "CVE-2026-0002")[0], "State", "Awaiting review")
	equal(t, "before the period", len(of("findings-closed.csv", "CVE-2026-0003")), 0)
	nine := of("findings-closed.csv", "CVE-2026-0009")[0]
	is(nine, "What", "Not counted as fixed: no record of what was seen")
	is(nine, "Within the deadline", "")
	is(nine, "Proof", "")
	if page := string(u.files["index.html"]); !strings.Contains(page, "Not counted as fixed: 1 found again later, 1 without a record of what was seen.") {
		t.Error("the page does not say what is left out")
	}
	four := of("findings-closed.csv", "CVE-2026-0004")[0]
	is(four, "What", "No longer reported")
	is(four, "Why it is not fixed", "several complete scans")
	is(of("findings-now.csv", "CVE-2026-0005")[0], "Decision ID", "")
	seven := of("findings-closed.csv", "CVE-2026-0007")
	equal(t, "a fix that was taken back", len(seven), 1)
	is(seven[0], "What", "Open again")
	is(seven[0], "Package", "libx")
	is(seven[0], "Proof", "libx is back in the list of this host")
	eight := of("findings-closed.csv", "CVE-2026-0008")[0]
	is(eight, "Package", "liby")
	is(eight, "Proof", "Found again by Trivy")
	six := of("findings-now.csv", "CVE-2026-0006")[0]
	is(six, "State", "Risk accepted")
	d := u.rows["decisions.csv"][0]
	is(d, "Decision ID", six["Decision ID"])
	is(d, "Note", "'=no way in")
	is(d, "Saved by", "Demo analyst")
	is(d, "Approved by", "Bob")
	is(d, "Result", "In force")
	is(d, "Hosts covered now", "1")
	is(of("decision-hosts.csv", "CVE-2026-0006")[0], "Covered now", "yes")
	scan := u.rows["scans.csv"][0]
	is(scan, "Host", "web")
	is(scan, "Scanner", "Nessus")
	is(scan, "Result", "Scanned")
	is(scan, "Days scanned", "1")
	u.checksums()

	// Others than administrators learn what is left out.
	r := evidenceOf(t, asReader(s), me, "")
	if r.files["rules.csv"] != nil || r.files["access.csv"] != nil || !strings.Contains(string(r.files["index.html"]), "Left out") {
		t.Error("a reader has the rules or the accounts")
	}
	if u.files["rules.csv"] == nil || u.files["access.csv"] == nil {
		t.Error("an administrator has not")
	}
}

// Each change of the settings has both values, also when there are many saves before the period.
func TestRulesInTheEvidence(t *testing.T) {
	s, me := withoutWazuh(t, nil), &person{t: t}
	day := func(ago int) string { return time.Now().UTC().AddDate(0, 0, -ago).Format(time.DateOnly) }
	save := func(ago int, changed string, values string) {
		t.Helper()
		var all map[string]json.RawMessage
		ok(t, json.Unmarshal([]byte(values), &all))
		ok(t, s.db.SaveSettings(t.Context(), store.SettingsChange{Values: all, Changed: []string{changed}, Actor: "ada", Name: "Ada", At: day(ago) + "T10:00:00.000Z"}, s.db.Settings().N))
	}
	for i := range 7 {
		save(40-i, "supportMonths", fmt.Sprintf(`{"supportMonths":%d}`, 10+i))
	}
	save(10, "supportMonths", `{"supportMonths":3}`)
	save(9, "support", `{"supportMonths":3,"support":[{"match":"Line 4","until":"2030-01-01","paid":true}]}`)
	save(8, "appearance", `{"supportMonths":3,"support":[{"match":"Line 4","until":"2030-01-01","paid":true}],"appearance":{"look":"blue"}}`)
	u := evidenceOf(t, s, me, "?period=dates&from="+day(20)+"&to="+day(0))
	var got []string
	for _, r := range u.rows["rules.csv"] {
		if strings.Contains(r["Setting"], "upport") || r["Setting"] == "Appearance" {
			got = append(got, strings.Join([]string{r["What"], r["Setting"], r["Before"], r["After"]}, "|"))
		}
	}
	const months, extended = "Months before support ends", "Extended support"
	equal(t, "rules", strings.Join(got, "\n"), strings.Join([]string{"At the start of the period|" + months + "||16 months", "At the start of the period|" + extended + "||",
		"Changed|" + months + "|16 months|3 months", "Changed|" + extended + "||Line 4 = extended support until 2030-01-01", "Changed|Appearance|look flawforge, mode system, density compact, layout classic, language auto|look blue, mode system, density compact, layout classic, language auto",
		"Now|" + months + "||3 months", "Now|" + extended + "||Line 4 = extended support until 2030-01-01"}, "\n"))
}

// A day on which FlawForge did not run is not a day without a scan.
func TestDaysThatNobodyKnows(t *testing.T) {
	s, me := withoutWazuh(t, nil), &person{t: t}
	hand(t, s, "nessus", "host", "web", finding("CVE-2026-0001", "High", "1", "2"))
	day := func(ago int) string { return time.Now().UTC().AddDate(0, 0, -ago).Format(time.DateOnly) }
	ok(t, s.saveFigures(t.Context()))
	ok(t, s.db.RecordHosts(t.Context(), day(20), []store.HostDay{{ID: "host:web", Name: "web"}, {ID: "host:quiet", Name: "quiet"}, {ID: "host:unknown", Name: "unknown"}}))
	ok(t, s.db.RecordHosts(t.Context(), day(11), []store.HostDay{{ID: "host:quiet", Name: "quiet"}}))
	ok(t, s.db.RecordHosts(t.Context(), day(19), []store.HostDay{{ID: "host:unknown", Name: "unknown"}}))
	ok(t, s.db.RecordScans(t.Context(), []store.ScanDay{{Day: day(12)}, {Day: day(11)}, {Day: day(5)}, {Host: "host:web", Scanner: "Nessus", Day: day(12)}, {Host: "host:web", Scanner: "Nessus", Day: day(12)}}))
	u := evidenceOf(t, s, me, "?period=dates&from="+day(20)+"&to="+day(0))
	got := map[string]string{}
	for _, r := range u.rows["scans.csv"] {
		got[r["Host"]] = strings.Join([]string{r["Result"], r["Days scanned"], r["Days not scanned"], r["Days not known"], r["Longest time without a scan in days"]}, " ")
	}
	equal(t, "web", got["web"], "Scanned 2 2 17 11")
	equal(t, "quiet", got["quiet"], "Not known 0 2 8 ")
	equal(t, "unknown", got["unknown"], "Not known 0 0 2 ")
}

// A file that is sent while it is made: one that fails before its first byte is an ordinary error, one that fails later
// breaks off, and nothing keeps its place.
func TestStreamsThatFail(t *testing.T) {
	s, me := withoutWazuh(t, nil), &person{t: t}
	done := 0
	run := func(write func(io.Writer) error) (w *httptest.ResponseRecorder, broken any) {
		defer func() { broken = recover() }()
		w = httptest.NewRecorder()
		(&answer{ResponseWriter: w}).stream(me.request(http.MethodGet, "/x", "", nil), "x", stream{"a.zip", "application/zip", write, func() { done++ }})
		return w, nil
	}
	w, broken := run(func(io.Writer) error { return errorf(conflict, "Not now") })
	if w.Code != conflict || broken != nil {
		t.Error("before the first byte:", w.Code, broken)
	}
	if _, broken = run(func(out io.Writer) error { out.Write([]byte("half")); return io.ErrUnexpectedEOF }); broken != http.ErrAbortHandler {
		t.Error("half a file looks like a whole one:", broken)
	}
	if w, broken = run(func(out io.Writer) error { _, err := out.Write([]byte("all")); return err }); w.Body.String() != "all" || w.Header().Get("Content-Disposition") != `attachment; filename="a.zip"` || broken != nil {
		t.Error(w.Header(), broken)
	}
	equal(t, "places given back", done, 3)

	equal(t, "a wrong period", me.send(s, http.MethodGet, "/api/v1/exports/evidence.zip?period=dates&from=2026-02-01&to=2026-01-01", "", nil).Code, http.StatusBadRequest)
}

// With PostgreSQL it is a stream, from one moment of the database, over a real connection.
func TestEvidenceFromPostgres(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-2026-0001", "CVE-2026-0002"}, "db": {"CVE-2026-0001"}})
	s := start(t, liveSettings(t, x, map[string]string{"DATABASE_URL": schema(t), "FIX_CONFIRM_HOURS": "0", "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password"}))
	defer s.Close()
	eventually(t, "the first read", func() bool { return s.now.Load() != nil && !s.missing() })
	me := &person{t: t}
	me.signIn(s, "the first password")
	me.v1(s, "PUT /me/password", object{"current": "the first password", "next": "another password"}, 204)
	me.signIn(s, "another password")
	ok(t, s.db.AddChanges(t.Context(), store.Fixed, today(), []triage.Change{{CVE: "CVE-2026-0009", Host: "web@web", Severity: 3, Name: "web", Days: 4, OnTime: 1, Proof: &triage.Proof{By: triage.Wazuh, Seen: []triage.Seen{{Name: "openssl", Before: "1", Now: "2"}}}}}))
	eventually(t, "the days are noted", func() bool { since, err := s.db.ScansSince(t.Context()); return err == nil && since == today() })

	web := httptest.NewServer(s)
	defer web.Close()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, web.URL+"/api/v1/exports/evidence.zip", nil)
	ok(t, err)
	r.Host = strings.TrimPrefix(publicOrigin, "https://")
	r.Header.Set("Cookie", me.cookie)
	res, err := http.DefaultTransport.RoundTrip(r)
	ok(t, err)
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	ok(t, err)
	if res.StatusCode != 200 || res.ContentLength >= 0 {
		t.Fatal("no stream:", res.StatusCode, res.ContentLength, string(data[:min(200, len(data))]))
	}
	u := unpack(t, data)
	equal(t, "there now", len(u.rows["findings-now.csv"]), 3)
	equal(t, "fixed", u.rows["findings-closed.csv"][0]["Proof"], "openssl 1 is now 2 (Wazuh)")
	equal(t, "accounts", u.rows["access.csv"][0]["What"], "Account now")
	equal(t, "scanned", u.count("scans.csv", func(r map[string]string) bool { return r["Scanner"] == "Wazuh" && r["Days scanned"] == "1" }), 2)
	u.checksums()
	for name, text := range u.files { // the packed bytes can have any two characters by chance
		if strings.Contains(string(text), "another password") || strings.Contains(string(text), "$argon") || strings.Contains(string(text), "$2") {
			t.Error("a password is in the package:", name)
		}
	}
	equal(t, "nothing is left", len(s.packing), 0)

	// One at a time: another one waits, and hears why when it takes too long.
	defer func(was time.Duration) { largeWaits = was }(largeWaits)
	largeWaits = 50 * time.Millisecond
	s.packing <- struct{}{}
	equal(t, "two at a time", me.send(s, http.MethodGet, "/api/v1/exports/evidence.zip", "", nil).Code, http.StatusServiceUnavailable)
	<-s.packing
	equal(t, "a wrong period", me.send(s, http.MethodGet, "/api/v1/exports/evidence.zip?period=dates&from=2026-02-01&to=2026-01-01", "", nil).Code, http.StatusBadRequest)
	equal(t, "nothing is left after that", len(s.packing), 0)
}

// Days are added to those of the same month, and old ones are forgotten.
func TestScanDaysAreKept(t *testing.T) {
	s := withoutWazuh(t, nil)
	ok(t, s.db.RecordScans(t.Context(), []store.ScanDay{{Day: "2024-01-31"}, {Host: "a", Scanner: "Wazuh", Day: "2024-01-31"}, {Host: "a", Scanner: "Wazuh", Day: "2026-12-01"}, {Host: "a", Scanner: "Wazuh", Day: "2026-12-31"}, {Host: "a", Scanner: "Wazuh", Day: "none"}}))
	ok(t, s.db.RecordScans(t.Context(), []store.ScanDay{{Host: "a", Scanner: "Wazuh", Day: "2026-12-02"}}))
	since, err := s.db.ScansSince(t.Context())
	ok(t, err)
	equal(t, "since", since, "2024-01-31")
	ok(t, s.db.PrunePeriods(t.Context(), "2025-06-01"))
	rows, err := s.db.Scans(t.Context(), "2023-01-01", "2026-12-31")
	ok(t, err)
	equal(t, "kept", rows, []store.ScanMonth{{Host: "a", Scanner: "Wazuh", Month: "2026-12", Days: 1 | 2 | 1<<30}})
}
