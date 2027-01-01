package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/triage"
)

// tape writes down what is asked.
type tape struct {
	to   http.RoundTripper
	text []string
}

func (p *tape) RoundTrip(r *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	p.text = append(p.text, r.Method+" "+r.URL.RequestURI()+" "+string(body))
	return p.to.RoundTrip(r)
}

// taped has everything that a listener asks written down.
func (l *listener) taped() *tape {
	p := &tape{to: l.Client.Transport}
	l.Client = &http.Client{Transport: p}
	return p
}

// installed is a host with a program for each finding.
func (l *listener) installed(id string, cves int) {
	l.host(id, 0)
	for i := range cves {
		l.x.SetProgram(id, fmt.Sprintf("p-%c", 'a'+i), "1")
		l.x.Write(l.found(id, i), false)
	}
	for i := range 30 {
		l.x.SetProgram(id, fmt.Sprintf("base-%c%c", 'a'+i/20, 'a'+i%20), "1")
	}
}

func (l *listener) found(id string, cve int) wazuhtest.Record {
	r := l.record(id, cve)
	r.Package, r.Condition = fmt.Sprintf("p-%c", 'a'+cve), "Package less than 9"
	return r
}

func shown(inv *triage.Inventory) (out []string) {
	for i := range inv.CVEs {
		for p := inv.First[i]; p < inv.First[i+1]; p++ {
			out = append(out, inv.CVEs[i].ID+" "+inv.Hosts[inv.On[p]].ID)
		}
	}
	slices.Sort(out)
	return out
}

// A site with Wazuh 4 is never asked for anything of Wazuh 5.
func TestWazuh4IsAskedAsBefore(t *testing.T) {
	l := listen(t, 1, Pace{Full: 24 * time.Hour})
	p := l.taped()
	for n := range 5 {
		l.installed(fmt.Sprintf("%03d", n+1), 6)
	}
	inv := l.round(t, nil)
	for n := range 30 * 4 {
		if n%9 == 0 {
			r := l.found("002", n/9%6)
			l.x.Delete(r.Key(), false)
			l.x.SetProgram("002", fmt.Sprintf("p-%c", 'a'+n/9%6), "9")
		}
		inv = l.round(t, inv)
	}
	if _, err := l.Read(t.Context(), inv); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Detail(t.Context(), "CVE-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.PackagesOf(t.Context(), "001@h001"); err != nil {
		t.Fatal(err)
	}
	for _, text := range p.text {
		if strings.Contains(text, "wazuh.agent") || strings.Contains(text, "metrics") || strings.Contains(text, "_field_caps") || strings.Contains(text, "vulnerabilities/") {
			t.Error("asked", text)
		}
	}
	if text, release := Version(inv); release != 4 || text != "Wazuh 4" {
		t.Error(text)
	}
}

// Everything that is asked of Wazuh 5 has the fields and indexes of its templates, and says the same as Wazuh 4 would.
func TestTheSameFindingsFromBoth(t *testing.T) {
	const windows = "Microsoft Windows 11 Pro 10.0.22631.4602"
	fill := func(l *listener) {
		for n := range 3 {
			l.installed(fmt.Sprintf("%03d", n+1), 6)
		}
		l.x.SetAgent(wazuhtest.Agent{ID: "009", Name: "h009", OS: "Microsoft Windows 11 Pro", Status: "active", IP: "192.0.2.9"})
		for i, condition := range []string{"Package less than 10.0.22631.4751", "Package less than or equal to 10.0.22631.4700", "Package equal to 10.0.22631.4602", "Package default status", "Unknown"} {
			r := wazuhtest.Record{Agent: "009", Name: "h009", OS: windows, Package: windows, Version: "10.0.22631.4602", CVE: fmt.Sprint("CVE-9-", i), Severity: "High", Score: 7, Detected: testNow, Condition: condition, System: true}
			l.x.Write(r, false)
		}
	}
	four, five := listen(t, 1, Pace{}), listen(t, 1, Pace{})
	five.x.Become5()
	fill(four)
	fill(five)
	a, b := four.round(t, nil), five.round(t, nil)
	if x, y := shown(a), shown(b); !slices.Equal(x, y) || len(x) != 23 {
		t.Errorf("%v\n%v", x, y)
	}
	for i := range a.CVEs {
		x, y := &a.CVEs[i], b.CVE(a.CVEs[i].ID)
		if y < 0 {
			continue
		}
		if len(x.Conditions) != 1 || len(b.CVEs[y].Conditions) != 1 || *x.Conditions[0].Words != *b.CVEs[y].Conditions[0].Words {
			t.Errorf("%s: %+v and %+v", x.ID, x.Conditions[0].Words, b.CVEs[y].Conditions[0].Words)
		}
	}
	if h := b.Hosts[b.Host("009@h009")]; h.OS != windows || h.Agent == nil || h.Agent.Status != "active" || h.Agent.IP != "192.0.2.9" || h.Agent.LastSeen == "" || h.Agent.Kernel != nil {
		t.Errorf("%+v %+v", h, h.Agent)
	}
	if text, release := Version(b); release != 5 || text != "Wazuh 5, agents up to 5.0.0" {
		t.Error(text)
	}
	d, err := five.Detail(t.Context(), "CVE-9-0")
	if err != nil || len(d.Hosts["009@h009"]) != 1 || d.Hosts["009@h009"][0] != (Installed{windows, "10.0.22631.4602", "Package less than 10.0.22631.4751"}) || d.Description != "" {
		t.Errorf("%+v %v", d, err)
	}
	of, err := five.PackagesOf(t.Context(), "001@h001")
	if err != nil || len(of) != 6 || of["CVE-1"][0].Pkg != "p-b" {
		t.Errorf("%+v %v", of, err)
	}
	if list := five.x.Unmapped(); len(list) > 0 {
		t.Error("asked for fields that Wazuh 5 does not have:", list)
	}
}

// Another replica learns from the inventory which release it is.
func TestAReplicaThatDoesNotRead(t *testing.T) {
	l, other := listen(t, 1, Pace{}), listen(t, 1, Pace{})
	l.x.Become5()
	l.installed("001", 3)
	inv := l.round(t, nil)
	other.Client = l.Client
	if _, err := other.Detail(t.Context(), "CVE-1"); err == nil {
		t.Error("a record was read in the wrong form")
	}
	other.Knows(inv)
	if d, err := other.Detail(t.Context(), "CVE-1"); err != nil || len(d.Hosts) != 1 {
		t.Error(d, err)
	}
	// After a start, the first round begins in the right form.
	other.kinds = nil
	l.x.Before = func(kind string) int { other.kinds = append(other.kinds, kind); return 0 }
	if _, err := other.Round(t.Context(), inv, nil, false); err != nil || slices.Contains(other.kinds, "nobody") || slices.Contains(other.kinds, "programs of nobody") {
		t.Error(other.kinds, err)
	}
}

// The server is moved to Wazuh 5 and back while FlawForge runs. Its hosts stay the same, nothing leaves because the new index is
// empty or half full, and nothing is there twice.
func TestTheUpdateToWazuh5(t *testing.T) {
	l := listen(t, 1, Pace{Full: 24 * time.Hour, Confirm: 24 * time.Hour})
	for n := range 6 {
		l.installed(fmt.Sprintf("%03d", n+1), 6)
	}
	inv := l.round(t, nil)
	for range 8 {
		l.clock = l.clock.Add(6 * time.Hour)
		inv = l.round(t, inv)
	}
	before := shown(inv)
	same := func(when string) {
		t.Helper()
		if now := shown(inv); !slices.Equal(before, now) {
			t.Fatalf("%s: %d findings, %d before", when, len(now), len(before))
		}
	}
	turn := func(rounds int, when string, refused bool) {
		t.Helper()
		for range rounds {
			l.clock = l.clock.Add(5 * time.Hour)
			next, err := l.Round(t.Context(), inv, nil, false)
			if refused != (err != nil) {
				t.Fatalf("%s: %v", when, err)
			}
			if next != nil {
				inv = next
			}
			same(when)
		}
	}
	fill := func(to int) {
		for n := range to {
			l.installed(fmt.Sprintf("%03d", n+1), 6)
		}
	}
	l.x.Become5()
	turn(20, "an empty Wazuh 5", true)
	if l.form.release != 5 {
		t.Error("an empty index was not recognised")
	}
	fill(5)
	turn(30, "all but one have moved", false)
	fill(6)
	turn(10, "all have moved", false)
	if _, release := Version(inv); release != 5 {
		t.Error(release)
	}
	l.x.Rebuild()
	turn(10, "the index is behind the other name", false)
	l.x.Become4("states-9")
	turn(3, "back, and empty", true)
	fill(6)
	turn(10, "back", false)
	if _, release := Version(inv); release != 4 {
		t.Error(release)
	}
}

// The indexes of Wazuh 5 cannot be read for a while, and an old one of Wazuh 4 is still there. What that one lacks is not gone,
// also not while the notes of the old dashboard are still recent. Only notes from after the last read make it Wazuh 4 again.
func TestAnOldIndexBesideWazuh5(t *testing.T) {
	for _, c := range []struct {
		what   string
		noted  time.Duration // how long ago the dashboard of Wazuh 4 wrote last; negative: never
		pause  time.Duration // between two rounds
		rounds int
		back   bool
	}{
		{"no dashboard", -1, 8 * time.Hour, 40, false},
		{"notes from before the update", 40 * time.Minute, 15 * time.Minute, 1, false},
		{"notes that get older", 100 * time.Minute, 8 * time.Hour, 40, false},
		{"the dashboard writes again", 0, 8 * time.Hour, 3, true},
	} {
		l := listen(t, 1, Pace{Full: 24 * time.Hour, Confirm: 24 * time.Hour})
		l.x.Become5()
		l.installed("001", 6)
		inv := l.round(t, nil)
		l.x.Become4("states-old")
		l.installed("001", 2)
		l.x.NotedAgo = max(0, c.noted)
		if c.noted < 0 {
			l.x.SetAgent(wazuhtest.Agent{ID: "001"})
		}
		for range c.rounds {
			l.clock = l.clock.Add(c.pause)
			next, err := l.Round(t.Context(), inv, nil, false)
			if next != nil {
				inv = next
			}
			if (err == nil) != c.back || (l.form.release == 4) != c.back || !c.back && inv.Count() != 6 {
				t.Fatalf("%s: Wazuh %d, %d findings, %v", c.what, l.form.release, inv.Count(), err)
			}
		}
	}
}

// The user may not read the indexes of Wazuh 5: that is said, and not that the records are those of another release.
func TestAWazuh5ThatMayNotBeRead(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.x.Become5()
	l.installed("001", 3)
	l.x.Before = func(kind string) int {
		if kind == "fields" {
			return http.StatusForbidden
		}
		return 0
	}
	_, _, err := l.Try(t.Context())
	if !forbidden(err) || l.form.release != 5 {
		t.Error(l.form.release, err)
	}
}

// What Wazuh 5 says in other words than those of 5.0.0 could be a limit that nobody sees. Then nothing is read.
func TestAWazuh5ThatNobodyKnows(t *testing.T) {
	for what, change := range map[string]func(*wazuhtest.Server, *listener){
		"other words": func(x *wazuhtest.Server, l *listener) {
			r := l.found("001", 1)
			r.Condition = "Repaired since 9"
			x.Write(r, false)
		},
		"another field for the limit":   func(x *wazuhtest.Server, _ *listener) { x.Without = []string{"vulnerability.scanner.condition"} },
		"another field for the version": func(x *wazuhtest.Server, _ *listener) { x.Without = []string{"package.version"} },
	} {
		l := listen(t, 1, Pace{})
		l.x.Become5()
		l.installed("001", 5)
		inv := l.round(t, nil)
		change(l.x, l)
		for range 5 {
			l.clock = l.clock.Add(8 * time.Hour)
			next, err := l.Round(t.Context(), inv, nil, false)
			why, ok := errors.AsType[*Unsupported](err)
			if !ok || next != nil && next.Count() != 5 || !strings.HasPrefix(why.Error(), "This version of Wazuh is not supported yet.") {
				t.Fatalf("%s: %v", what, err)
			}
		}
		if next, err := l.Read(t.Context(), nil); next != nil || err == nil {
			t.Errorf("%s: read without rounds: %v", what, err)
		}
	}
}

// Records of both in one index, whichever came first.
func TestBothInOneIndex(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.x.Become5()
	l.installed("001", 5)
	inv := l.round(t, nil)
	r := l.found("001", 1)
	r.CVE, r.Place = "CVE-77", wazuhtest.Release4
	l.x.Write(r, false)
	next, err := l.Round(t.Context(), inv, nil, false)
	if why, ok := errors.AsType[*Unknown](err); next != nil || !ok || !why.Release4 || !why.Among || !strings.HasPrefix(why.Short(), "Records of Wazuh 4 and of Wazuh 5") {
		t.Error(err)
	}
}

// The words of each release for the same answer of the scanner.
func TestConditionsOf5(t *testing.T) {
	for five, four := range map[string]string{
		"Fixed in 1:2.0-3.el9":                            "Package less than 1:2.0-3.el9",
		"Affected up to 2.0; no fixed version yet":        "Package less than or equal to 2.0",
		"Affected version 2.0 only; no fixed version yet": "Package equal to 2.0",
		"All versions affected; no fixed version yet":     "Package default status",
		"Unknown": "Unknown",
		"":        "",
	} {
		if got, err := inWordsOf4(five); err != nil || got != four {
			t.Errorf("%q: %q, %v", five, got, err)
		}
	}
	for _, text := range []string{"Fixed in ", "fixed in 2", "Affected up to 2.0", "Affected up to 2.0; fixed in 3.0", "No fixed version", "Package less than 2", strings.Repeat("ä", 80)} {
		if got, err := inWordsOf4(text); err == nil {
			t.Errorf("%q was taken for %q", text, got)
		}
	}
}

// What a list of Wazuh 5 proves: an update, and nothing by what is missing.
func TestWhatAListOf5Proves(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.x.Become5()
	l.installed("001", 3)
	inv := l.round(t, nil)
	for range 20 {
		l.clock = l.clock.Add(6 * time.Hour)
		inv = l.round(t, inv)
	}
	l.x.SetProgram("001", "p-a", "9")
	l.x.SetProgram("001", "p-b", "")
	missing := []triage.Pending{}
	for i, name := range []string{"p-a", "p-b", "p-c"} {
		missing = append(missing, triage.Pending{CVE: fmt.Sprint("CVE-", i), Host: "001@h001", Programs: []triage.Program{{Name: name, Condition: "Package less than 9", Versions: "1"}}})
	}
	got := map[string]string{}
	triage.StillThere(func(yield func(*triage.Pending) bool) {
		for i := range missing {
			if !yield(&missing[i]) {
				return
			}
		}
	}, inv, Asker(t.Context(), l.Wazuh), func(p *triage.Pending, v triage.Verdict, left triage.Left) {
		got[p.CVE] = fmt.Sprint(v, left.Reason)
	})
	want := map[string]string{"CVE-0": fmt.Sprint(triage.Gone, ""), "CVE-1": fmt.Sprint(triage.InPart, triage.WhyWazuh5), "CVE-2": fmt.Sprint(triage.There, "")}
	for cve, text := range want {
		if !strings.HasPrefix(got[cve], text) {
			t.Errorf("%s: %s, expected %s", cve, got[cve], text)
		}
	}
}

func TestChecksOfWazuh5(t *testing.T) {
	for release, asked := range map[int]int{4: 0, 5: 1} {
		api := &wazuhtest.API{Release: release}
		client := &http.Client{Transport: handled{api}}
		clock := testNow
		w, err := NewWazuhAPI(WazuhAPIConfig{URL: "https://api.example", User: "u", Password: "p"}, Tools{Client: client, Now: func() time.Time { return clock }, Sleep: func(ctx context.Context, d time.Duration) error { clock = clock.Add(d); return ctx.Err() }})
		if err != nil {
			t.Fatal(err)
		}
		got, err := w.Assess(t.Context(), fleet(30), nil)
		if release == 5 && (got != nil || !errors.Is(err, ErrNoChecks) || len(api.Asked) > 5) || release == 4 && (err != nil || len(got.Agents) != 30) {
			t.Errorf("Wazuh %d: %v, asked %d times", release, err, len(api.Asked))
		}
		n := 0
		for _, path := range api.Asked {
			if path == "/" {
				n++
			}
		}
		if n != asked {
			t.Errorf("Wazuh %d was asked %d times which version it is", release, n)
		}
	}
}

type handled struct{ http.Handler }

func (h handled) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Result(), nil
}

// The button that tries a connection says what it sees of Wazuh 5, and "not supported yet" for one that nobody knows.
func TestTryingWazuh5(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.x.Become5()
	l.installed("001", 3)
	if agents, records, err := l.Try(t.Context()); err != nil || agents != 1 || records != 3 {
		t.Error(agents, records, err)
	}
	other := listen(t, 1, Pace{})
	other.x.Become5()
	other.installed("001", 3)
	other.x.Without = []string{"vulnerability.scanner.condition"}
	_, _, err := other.Try(t.Context())
	if _, ok := errors.AsType[*Unsupported](err); !ok {
		t.Error(err)
	}
}
