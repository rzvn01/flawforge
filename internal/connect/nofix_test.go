package connect

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// firstOf reads the first unit, as a round does.
func firstOf(t *testing.T, x Connector) report.Report {
	t.Helper()
	list, err := x.List(t.Context(), "")
	ok(t, err)
	got, err := x.Get(t.Context(), &list.Units[0])
	ok(t, err)
	return got[0]
}

// What people do in Defender, InsightVM and Qualys to make a finding disappear there, and what happens by itself. Nothing of
// it is a repair. A new way belongs here.
func TestWhatIsLeftOutThereIsNotFixed(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	never := func(what string, before, after report.Report) {
		t.Helper()
		if len(before.Findings) == 0 {
			t.Fatal(what, "had nothing")
		}
		for _, x := range takeBoth(t, before, after) {
			t.Errorf("%s: %s counts as fixed: %s", what, x.CVE, x.Proof)
		}
	}

	defender := func(change func(d *defenderWeb)) report.Report {
		d := newDefenderWeb(t)
		d.machine("m1", "pc-1.example.org", time.Hour)
		change(d)
		return firstOf(t, d.open("secret-of-the-test", nil))
	}
	had := defender(func(d *defenderWeb) {
		d.program("m1", "a", "tool", "1.0", "CVE-2026-0001")
		d.program("m1", "b", "b", "1.0", "")
	})
	for what, change := range map[string]func(d *defenderWeb){
		"an exception for the CVE":           func(d *defenderWeb) { d.program("m1", "a", "tool", "1.0", ""); d.program("m1", "b", "b", "1.0", "") },
		"the program is left out":            func(d *defenderWeb) { d.program("m1", "b", "b", "1.0", "") },
		"Microsoft gives it another name":    func(d *defenderWeb) { d.program("m1", "a", "tool_2026", "1.0", "") },
		"an exception, and a higher version": func(d *defenderWeb) { d.program("m1", "a", "tool", "2.0", "") },
	} {
		never("Defender, "+what, had, defender(change))
	}

	insight := func(at time.Time, change func(n *insightWeb)) report.Report {
		n := newInsightWeb(t)
		n.asset(1, "web", "11", "finished", at)
		n.flaw("1", "other", "vulnerable", "vulnerable", "CVE-2026-0009")
		change(n)
		return firstOf(t, n.open("secret-of-the-test", nil))
	}
	had = insight(now.Add(-24*time.Hour), func(n *insightWeb) { n.flaw("1", "one", "vulnerable", "vulnerable", "CVE-2026-0001") })
	for what, change := range map[string]func(n *insightWeb){
		"it is not listed":         func(*insightWeb) {},
		"the software is gone too": func(n *insightWeb) { n.assets[0]["software"] = []object{} },
		"an exception": func(n *insightWeb) {
			n.flaw("1", "one", "invulnerable", "vulnerable-with-exception-applied", "CVE-2026-0001")
		},
		"the check says nothing": func(n *insightWeb) { n.flaw("1", "one", "no-results", "unknown", "CVE-2026-0001") },
		"the vulnerability is not in the console any more": func(n *insightWeb) {
			n.flaw("1", "one", "vulnerable", "vulnerable", "CVE-2026-0001")
			delete(n.known, "one")
		},
	} {
		never("InsightVM, "+what, had, insight(now.Add(-time.Hour), change))
	}
	// Only an exception everywhere is one. Of the others nobody knows, so nothing is said about them.
	some := insight(now, func(n *insightWeb) {
		n.flaw("1", "one", "invulnerable", "vulnerable-with-exception-applied", "CVE-2026-0001")
		row := n.flaws["1"][1]
		row["results"] = append(row["results"].([]object), object{"status": "unknown", "port": 8443, "protocol": "tcp"})
		n.flaw("1", "two", "invulnerable", "not-vulnerable", "CVE-2026-0002")
		n.flaw("1", "three", "invulnerable", "", "CVE-2026-0003")
		n.flaws["1"][3]["results"] = []object{}
	})
	if len(some.Ignored) != 0 || len(some.Findings) != 1 {
		t.Errorf("%v %+v", some.Ignored, some.Findings)
	}

	day, last := now.Add(-24*time.Hour), now.Add(-time.Hour)
	qualys := func(at time.Time, list ...webDetection) report.Report {
		n := newQualysWeb(t)
		n.kb[1] = webCheck{cves: []string{"CVE-2026-0001"}, remote: true}
		info := []webDetection{{qid: 86000, kind: "Info", port: 443, found: at, tested: at}, {qid: 86000, kind: "Info", port: 8443, found: at, tested: at}}
		n.hosts = []*webHost{{id: 10, ip: "10.0.0.10", dns: "web", tracking: "IP", scanned: at, auth: at, list: append(list, info...)}}
		return firstOf(t, n.open("secret-of-the-test", nil))
	}
	open := func(port int, at time.Time) webDetection {
		return webDetection{qid: 1, kind: "Confirmed", status: "Active", port: port, found: at, tested: at}
	}
	fixed := func(port int) webDetection {
		return webDetection{qid: 1, kind: "Confirmed", status: "Fixed", port: port, found: day, fixed: last, tested: last}
	}
	but := func(d webDetection, change func(*webDetection)) webDetection { change(&d); return d }
	had = qualys(day, open(443, day), open(8443, day))
	for what, list := range map[string][]webDetection{
		"purged":                             nil,
		"ignored":                            {but(open(443, last), func(d *webDetection) { d.ignored = true }), but(open(8443, last), func(d *webDetection) { d.ignored = true })},
		"switched off":                       {but(open(443, last), func(d *webDetection) { d.off = true }), but(open(8443, last), func(d *webDetection) { d.off = true })},
		"ignored, and then called fixed":     {but(fixed(443), func(d *webDetection) { d.ignored = true }), but(fixed(8443), func(d *webDetection) { d.ignored = true })},
		"fixed on one port, purged on one":   {fixed(443)},
		"fixed on one port, ignored on one":  {fixed(443), but(open(8443, last), func(d *webDetection) { d.ignored = true })},
		"called fixed, and nobody tested it": {but(fixed(443), func(d *webDetection) { d.tested = day }), but(fixed(8443), func(d *webDetection) { d.tested = day })},
	} {
		never("Qualys, "+what, had, qualys(last, list...))
	}
	if x := qualys(last, but(open(443, last), func(d *webDetection) { d.ignored = true }), but(fixed(8443), func(d *webDetection) { d.tested = day })); len(x.Ignored) != 0 || len(x.Findings) != 0 {
		t.Errorf("ignored at one place: %v %+v", x.Ignored, x.Findings)
	}
	if got := takeBoth(t, had, qualys(last, fixed(443), fixed(8443))); len(got) != 1 {
		t.Errorf("Qualys has looked again everywhere: %v", got)
	}
}

// Every setting of these connections says what is read. When it changes, what is missing then is no fix.
func TestTheirSettingsThatReadLess(t *testing.T) {
	n, now := newQualysWeb(t), time.Now().UTC().Truncate(time.Second)
	n.kb[1] = webCheck{cves: []string{"CVE-2026-0001"}}
	n.hosts = []*webHost{{id: 1, ip: "10.0.0.1", tracking: "IP", scanned: now, auth: now, list: []webDetection{{qid: 1, kind: "Confirmed", status: "Active", found: now, tested: now}}}}
	r := newRounds(qualysKind, n.open("secret-of-the-test", nil))
	_, err := r.round(t)
	ok(t, err)
	r.line.Config = &Config{ID: "A", Kind: qualysKind, values: Values{"groups": json.RawMessage(`["Office"]`)}}
	later := now.Add(time.Minute)
	n.hosts[0].scanned, n.hosts[0].list = later, []webDetection{{qid: 45038, kind: "Info", found: later, tested: later}}
	_, err = r.round(t)
	ok(t, err)
	if len(r.fixed) > 0 && !r.quiet {
		t.Error("it counts as fixed:", r.fixed)
	}

	for _, k := range []*Kind{defenderKind, insightKind, qualysKind} {
		none := &Config{Kind: k, Address: "https://a.example.org", Username: "a"}
		for _, f := range k.Options {
			value := map[string]string{"text": `"b"`, "list": `["b"]`, "number": "7"}[f.Type]
			if value == "" {
				t.Fatal(k.ID, f.ID, "is of another type")
			}
			other := &Config{Kind: k, Address: "https://a.example.org", Username: "a", values: Values{f.ID: json.RawMessage(value)}}
			if none.reads() == other.reads() {
				t.Error(k.ID, f.ID, "reads the same")
			}
			if (none.looks() != other.looks()) != f.Hides {
				t.Error(k.ID, f.ID, "looks for the same things:", !f.Hides)
			}
		}
	}
}

// The addresses in the docs are all that are asked.
func TestAddressesInTheDocs(t *testing.T) {
	all := []string{defenderMachines, defenderPrograms, defenderFlaws, "/oauth2/v2.0/token", qualysDetections, qualysKnowledge}
	for _, path := range []string{"assets", "assets/<id>", "assets/<id>/vulnerabilities", "vulnerabilities/<id>", "scans/<id>", "sites", "sites/<id>/assets"} {
		all = append(all, "/api/3/"+path)
	}
	data, err := os.ReadFile("../../docs/settings.md")
	ok(t, err)
	text := string(data)
	if i := slices.IndexFunc(all, func(path string) bool { return !strings.Contains(text, path+"`") }); i >= 0 {
		t.Error("docs/settings.md does not name", all[i])
	}
	for _, right := range defenderRights {
		if !strings.Contains(text, fmt.Sprint("`", right, "`")) {
			t.Error("docs/settings.md does not name", right)
		}
	}
}
