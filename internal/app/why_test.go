package app

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A fleet of which nothing is fixed: whatever changes comes from a decision or from the settings. All was seen 40 days ago.
type still struct {
	db     *store.Store
	base   config.Settings
	now    time.Time
	events []triage.Event
	rated  []store.Rating
	gone   []string // CVEs that no scanner reports any more
}

func newStill(t *testing.T) *still {
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return &still{db: db, base: config.Standard(), now: time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)}
}

func (s *still) world(t *testing.T) *World {
	set, err := s.base.With(s.db.Settings().Last.Values)
	if err != nil {
		t.Fatal(err)
	}
	seen, _ := dayNumber("2027-01-20")
	findings := map[string][]triage.Finding{"CVE-2016-1": {{Host: 0, Level: 2, Score: 50, Day: seen}, {Host: 1, Level: 2, Score: 50, Day: seen}}, "CVE-2026-2": {{Host: 0, Level: 4, Score: 98, Day: seen}}, "CVE-2026-3": {{Host: 0, Level: 3, Score: 75, Day: seen}}}
	for _, cve := range s.gone {
		delete(findings, cve)
	}
	inv := triage.Make([]triage.Host{{ID: "1", Name: "web-1", Group: "Web"}, {ID: "2", Name: "db-1", Group: "Databases"}}, findings)
	w := NewWorldRated(s.rated, inv, s.events, nil, nil, &set, map[string]Exploit{"CVE-2026-3": {Added: "2026-02-20"}}, nil, 7, 7, func() time.Time { return s.now }, nil)
	w.Configured = []Configured{{Settings: s.base}}
	return w
}

// record writes down the days until yesterday. With old, like an earlier version did, which knew nothing of accepted risks.
func (s *still) record(t *testing.T, old bool) {
	w := s.world(t)
	for ago := 1; ago < 40; ago++ {
		day := s.now.AddDate(0, 0, -ago).Format(time.DateOnly)
		stands := w.standings()
		if old {
			for _, x := range stands {
				x.Accepted = nil
			}
		}
		if err := s.db.RecordStandings(t.Context(), day, stands); err != nil {
			t.Fatal(err)
		}
		if err := s.db.RecordTeams(t.Context(), day, w.TeamCounts()); err != nil {
			t.Fatal(err)
		}
		if err := s.db.RecordHosts(t.Context(), day, []store.HostDay{{ID: "1", Name: "web-1", Group: "Web"}, {ID: "2", Name: "db-1", Group: "Databases"}}); err != nil {
			t.Fatal(err)
		}
	}
}

func (s *still) report(t *testing.T) *Management {
	w := s.world(t)
	p, _ := w.PeriodOf(url.Values{})
	m, err := w.Management(t.Context(), s.db, p, "", "", 730)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (s *still) mail(t *testing.T) string {
	w := s.world(t)
	teams, err := w.TeamFigures(t.Context(), s.db)
	if err != nil {
		t.Fatal(err)
	}
	month, err := w.Remediation(t.Context(), s.db, ReportDays, "")
	if err != nil {
		t.Fatal(err)
	}
	trend, err := s.db.TeamTrend(t.Context(), allTeams, isoDay(w.today()-7))
	if err != nil {
		t.Fatal(err)
	}
	last, err := w.LastDays(t.Context(), s.db, 7, allTeams, 730)
	if err != nil {
		t.Fatal(err)
	}
	return w.Weekly(allTeams, teams, month, trend, last).Message("https://app.example").Text()
}

func says(t *testing.T, where, text string, all ...string) {
	t.Helper()
	for _, want := range all {
		if !strings.Contains(text, want) {
			t.Errorf("%s does not say %q:\n%s", where, want, text)
		}
	}
}

func TestAcceptedRisksAreNoFixes(t *testing.T) {
	for _, old := range []bool{false, true} {
		s := newStill(t)
		s.record(t, old)
		for i, cve := range []string{"CVE-2016-1", "CVE-2026-2", "CVE-2026-3"} {
			s.events = append(s.events, triage.Event{ID: fmt.Sprint("e", i), CVE: cve, Scope: "all", Value: "*", Severity: "Critical", MaxSeverity: []triage.Level{"Medium", "Critical", "High"}[i], State: "Risk accepted", Expires: "2027-12-01", Owner: "x", Actor: "ann", At: "2027-02-27T10:00:00.000Z", Hosts: []string{"1", "2"}})
		}
		m := s.report(t)
		if *m.Open.Now != 0 || *m.Open.Then != 4 || m.Why != "0 fixed, −4 accepted" {
			t.Errorf("%d open, %d before: %q", *m.Open.Now, *m.Open.Then, m.Why)
		}
		if a := m.Accepted; a.Findings != 4 || a.New != 4 || a.Levels != [5]int{0, 0, 2, 1, 1} || a.Exploited != 1 || a.Others != 0 {
			t.Errorf("accepted: %+v", a)
		}
		if *m.Critical.Now != 1 || *m.CriticalOpen != 0 {
			t.Errorf("%d critical, %d of them open", *m.Critical.Now, *m.CriticalOpen)
		}
		// The known exploited one first, then the critical one, and the one from 2016 last although it is on more hosts.
		var order []string
		for _, r := range m.Choices.Risks {
			order = append(order, r.CVE+" "+string(r.Severity))
		}
		if !slices.Equal(order, []string{"CVE-2026-3 High", "CVE-2026-2 Critical", "CVE-2016-1 Medium"}) {
			t.Errorf("order of the accepted risks: %v", order)
		}
		says(t, "the file", csvText(m.Table()), "0 fixed, −4 accepted", "Change of open findings,accepted,,-4,", `"Critical findings, open",,0`, "Accepted today,Critical,,1")
		more := " (+4 in a week)"
		if old {
			more = "" // nobody knows how many there were
		}
		says(t, "the message", s.mail(t), "All teams: week in review\n\nCritical findings stayed at 1 in the last 7 days.\n", "Open findings: 0 (-4 in a week)\n  - Why: 0 fixed, -4 accepted\n", "Accepted risks: 4"+more+", of which critical: 1")
	}
}

// The parts have their sign in the file of the report too, as numbers: a spreadsheet adds them up to the difference, and
// a script reads them. The same goes for what no change explains of a severity.
func TestThePartsAreNumbersInTheFile(t *testing.T) {
	other := -2
	m := &Management{Period: &ReportPeriod{}, Scope: &scope{Kind: allTeams}, Parts: &Parts{New: 5, Fixed: -3, Left: -4}}
	m.Balance.All = Moves{New: 5, Fixed: 3, Other: &other}
	text := csvText(m.Table())
	says(t, "the file", text, "Change of open findings,new,,5,", "Change of open findings,fixed,,-3,", "Change of open findings,hosts that left,,-4,", "Findings by severity,All,,,5,0,3,-2,")
	if strings.Contains(text, "'-") {
		t.Errorf("a number below zero is a text in the file:\n%s", text)
	}
}

// A risk that was accepted before the period is still a risk.
// What nobody reports any more is not fixed, and what a new version does not have any more is not either.
func TestWhatLeftIsNoFix(t *testing.T) {
	s := newStill(t)
	s.record(t, false)
	left := func(ago int, cve, why string, days int) {
		if err := s.db.AddLeft(t.Context(), s.now.AddDate(0, 0, -ago).Format(time.DateOnly), []triage.Change{{CVE: cve, Host: "1", Name: "web-1", Severity: 3, Days: days, Why: why}}); err != nil {
			t.Fatal(err)
		}
	}
	left(2, "CVE-2026-2", triage.WhyNewVersion, 38)
	left(3, "CVE-2026-3", triage.WhyQuiet, 37)
	left(3, "CVE-2026-9", triage.WhyQuiet, 5) // found and gone in the same time
	s.gone = []string{"CVE-2026-2", "CVE-2026-3"}
	m := s.report(t)
	if m.Why != "0 fixed, −1 gone with the new version, −1 no longer reported" {
		t.Errorf("%s: %+v", m.Why, m.Parts)
	}
}

func TestOlderAcceptedRisksStay(t *testing.T) {
	s := newStill(t)
	s.events = []triage.Event{{ID: "e", CVE: "CVE-2026-2", Scope: "all", Value: "*", Severity: "Critical", MaxSeverity: "Critical", State: "Risk accepted", Expires: "2027-12-01", Owner: "x", Actor: "ann", At: "2026-10-01T10:00:00.000Z", Hosts: []string{"1", "2"}}}
	s.record(t, false)
	m := s.report(t)
	if c := m.Choices; c.Made != 0 || c.RiskCount != 1 || c.Risks[0].Expires != "2027-12-01" {
		t.Errorf("%+v", c)
	}
	if m.Why != "" || m.Accepted.New != 0 {
		t.Errorf("%q, %d new", m.Why, m.Accepted.New)
	}
}

// Nobody should read that all stayed the same while the past-due findings multiplied.
func TestTheHeadlineNamesTheWorstChange(t *testing.T) {
	s := newStill(t)
	s.record(t, false)
	s.now = s.now.AddDate(0, 0, 60)
	w := s.world(t)
	for ago := 1; ago < 60; ago++ {
		if err := s.db.RecordStandings(t.Context(), s.now.AddDate(0, 0, -ago).Format(time.DateOnly), w.standings()); err != nil {
			t.Fatal(err)
		}
	}
	p, _ := w.PeriodOf(url.Values{"period": {"dates"}, "from": {"2027-02-20"}, "to": {"2027-04-30"}})
	m, err := w.Management(t.Context(), s.db, p, "", "", 730)
	if err != nil {
		t.Fatal(err)
	}
	if want := "Past-due findings rose from 2 to 4 since 20 February 2027. Critical findings stayed at 1 since 20 February 2027."; m.Sentence != want {
		t.Errorf("%q, expected %q", m.Sentence, want)
	}
	p, _ = w.PeriodOf(url.Values{"period": {"dates"}, "from": {"2027-04-25"}, "to": {"2027-04-30"}})
	if m, _ = w.Management(t.Context(), s.db, p, "", "", 730); !strings.HasPrefix(m.Sentence, "Critical findings stayed at 1") {
		t.Errorf("%q", m.Sentence)
	}
}

// A stored report that cannot be read takes its findings out of the figures. That is no repair, and the report says so.
func TestAReportThatCannotBeReadIsNoRepair(t *testing.T) {
	s := newStill(t)
	s.record(t, false)
	s.now = s.now.AddDate(0, 0, 60)
	w := s.world(t)
	for ago := 1; ago < 60; ago++ {
		w.Unreadable = map[bool]int{true: 2}[ago > 40 && ago < 50]
		if err := s.db.RecordStandings(t.Context(), s.now.AddDate(0, 0, -ago).Format(time.DateOnly), w.standings()); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		from, to  int // days ago
		today     int // unreadable now
		then, now int
		says      string
	}{
		{30, 0, 1, 0, 1, "1 stored report could not be read at the end of this time."},
		{45, 0, 0, 2, 0, "2 stored reports could not be read at the start of this time."},
		{47, 43, 0, 2, 2, "2 stored reports could not be read, neither"},
		{30, 0, 0, 0, 0, ""},
		{30, 5, 1, 0, 0, ""},
	} {
		w := s.world(t)
		w.Unreadable = c.today
		day := func(ago int) []string { return []string{s.now.AddDate(0, 0, -ago).Format(time.DateOnly)} }
		p, _ := w.PeriodOf(url.Values{"period": {"dates"}, "from": day(c.from), "to": day(c.to)})
		m, err := w.Management(t.Context(), s.db, p, "", "", 730)
		if err != nil {
			t.Fatal(err)
		}
		got := cmp.Or(m.Unreadable, &LackingReports{})
		if got.Then != c.then || got.Now != c.now || !strings.HasPrefix(m.Sentence, c.says) || c.says == "" && strings.Contains(m.Sentence, "stored report") {
			t.Errorf("%+v: %+v %q", c, got, m.Sentence)
		}
	}
}

func TestTheReportSaysWhoseDataIsOld(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	w := small("off", now)
	w.ReportDays = 30
	seen := func(days int) *triage.Agent {
		return &triage.Agent{Status: "disconnected", LastSeen: now.AddDate(0, 0, -days).Format(time.RFC3339)}
	}
	for n := range w.Inv.Hosts {
		w.Inv.Hosts[n].By = triage.ByWazuh
		w.Inv.Hosts[n].Agent = seen(n * 9)
		w.Inv.Hosts[n].Also = &triage.Known{Reports: []triage.Sighting{{Scanner: "Greenbone", Scanned: now.AddDate(0, 0, -45*(n/2))}}}
	}
	want := []string{"Greenbone: 1 of 3 hosts has old findings, because the last scan is 30 days old or more (the oldest: 45 days).", "Wazuh: 2 of 3 hosts have old findings, because the agent has not been seen for 7 days or more (the longest: 18 days)."}
	if got := w.oldSources(&scope{Kind: allTeams}); !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

func TestLongerDeadlinesAreNoFixes(t *testing.T) {
	s := newStill(t)
	s.record(t, false)
	save := func(at string, values string) {
		t.Helper()
		var overrides config.Overrides
		if err := json.Unmarshal([]byte(values), &overrides); err != nil {
			t.Fatal(err)
		}
		if err := s.db.SaveSettings(t.Context(), store.SettingsChange{Values: overrides, Changed: []string{"sla"}, Actor: "root", Name: "Root", At: at}, s.db.Settings().N); err != nil {
			t.Fatal(err)
		}
	}
	save("2027-02-26T10:00:00.000Z", `{"sla":{"days":{"Critical":90,"High":180},"kev":180}}`)
	const rule = "The deadlines were changed on 26 February 2027: critical 15 to 90 days, high 30 to 180 days, known exploited 15 to 180 days. With the earlier rules, 2 findings would be past due."
	m := s.report(t)
	if *m.Overdue.Then != 2 || *m.Overdue.Now != 0 || !slices.Equal(m.Rules, []string{rule}) || m.Why != "" {
		t.Errorf("%d past due, %d before: %q %q", *m.Overdue.Now, *m.Overdue.Then, m.Rules, m.Why)
	}
	says(t, "the file", csvText(m.Table()), rule)
	says(t, "the message", s.mail(t), "Past due: 0 (-2 in a week)\n  - "+rule)
	w := s.world(t)
	rules, err := RuleWords(t.Context(), w.Configured, s.db)
	if err != nil {
		t.Fatal(err)
	}
	says(t, "the audit trail", csvText(w.Audit(OtherEntries(rules, nil), nil)), "Remediation deadlines: critical 15 to 90 days, high 30 to 180 days, known exploited 15 to 180 days")

	// Back again: the same rules at both ends move nothing.
	save("2027-02-27T10:00:00.000Z", `{}`)
	if m := s.report(t); m.Rules != nil || *m.Overdue.Now != 2 {
		t.Errorf("%q", m.Rules)
	}
}

func TestEverySettingSaysItsValues(t *testing.T) {
	base := config.Standard()
	base.Owners = map[string]string{"g": "Web team"}
	for values, want := range map[string]string{
		`{"approval":"admin"}`:                             "Approval: off to admin",
		`{"reasonRequired":"always"}`:                      "Reason required: off to always",
		`{"maxExpiryDays":100}`:                            "Longest decision: 365 to 100 days",
		`{"notice":"Closed on Friday"}`:                    `Notice: none to "Closed on Friday"`,
		`{"owners":{"g":"Web team","o":"OT"}}`:             "Owner teams: added OT (o)",
		`{"hostOwners":[{"match":"web-*","team":"g"}]}`:    "Hosts of each team: added web-* = Web team",
		`{"hostContext":[{"match":"DB","critical":true}]}`: "Host facts: added DB = business-critical",
		`{"notify":{"enabled":true,"recipients":[{"team":"all","emails":["a@b.example"]}]}}`: "Notifications: messages off to on, added all = a@b.example",
	} {
		next, err := base.Change(nil, func() (v map[string]json.RawMessage) { _ = json.Unmarshal([]byte(values), &v); return }())
		if err != nil {
			t.Fatal(err)
		}
		after, _ := base.With(next)
		if got := changesOf([]Configured{{Settings: base}}, []store.SettingsChange{{Values: next, Changed: config.Changed(base, after)}}); got[0].Text != want {
			t.Errorf("%q, expected %q", got[0].Text, want)
		}
	}
}

// A change in the chart moves numbers like one in the app, and says so in the same way.
func TestTheConfigurationLeavesATrace(t *testing.T) {
	s := newStill(t)
	s.record(t, false)
	longer := s.base
	longer.SLA.Days = map[triage.Level]int{"Critical": 90, "High": 180, "Medium": 90, "Low": 180, "Unknown": 180}
	longer.SLA.KEV = 180
	conf := []Configured{
		{Settings: s.base, Others: map[string][]string{"FIX_VERIFY_DAYS": {"7 days"}, "HOST_GROUPS": {"a-* = A", "b-* = B"}}},
		{At: "2027-02-26T10:00:00.000Z", Settings: longer, Others: map[string][]string{"FIX_VERIFY_DAYS": {"14 days"}, "HOST_GROUPS": {"b-* = B", "c-* = C"}, "Connection Office": {"kind Greenbone"}}},
	}
	s.base = longer
	report := func() *Management {
		t.Helper()
		w := s.world(t)
		w.Configured = conf
		p, _ := w.PeriodOf(url.Values{})
		m, err := w.Management(t.Context(), s.db, p, "", "", 730)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	want := []string{
		"The deadlines were changed on 26 February 2027: critical 15 to 90 days, high 30 to 180 days, known exploited 15 to 180 days. With the earlier rules, 2 findings would be past due.",
		"Connection Office was changed in the configuration on 26 February 2027. Administrators see how in the history of the settings.",
		"FIX_VERIFY_DAYS was changed in the configuration on 26 February 2027. Administrators see how in the history of the settings.",
		"HOST_GROUPS was changed in the configuration on 26 February 2027. Administrators see how in the history of the settings.",
	}
	m := report()
	if !slices.Equal(m.Rules, want) {
		t.Errorf("%q", m.Rules)
	}
	copy(want[1:], []string{
		"Connection Office was changed in the configuration on 26 February 2027: added kind Greenbone.",
		"FIX_VERIFY_DAYS was changed in the configuration on 26 February 2027: 7 days to 14 days.",
		"HOST_GROUPS was changed in the configuration on 26 February 2027: removed a-* = A, added c-* = C.",
	})
	if all := m.ForAdmins(); !slices.Equal(all.Rules, want) || slices.Equal(m.Rules, want) {
		t.Errorf("for administrators: %q", all.Rules)
	}
	// What an administrator set in the app before stays in force, so the deadlines did not change for anybody.
	saved := []store.SettingsChange{{Values: config.Overrides{"sla": json.RawMessage(`{"kev":15}`)}, Changed: []string{"sla"}, Name: "Root", Actor: "root", At: "2027-01-05T10:00:00.000Z"}}
	changes := changesOf(conf, saved)
	if len(changes) != 2 || changes[1].Name != "Configuration" || strings.Contains(changes[1].Text, "deadlines") {
		t.Errorf("%+v", changes)
	}
	table := s.world(t).Audit(OtherEntries(changesOf(conf, nil), nil), nil)
	if row := table[1]; row[1] != "Changed in the configuration" || !strings.Contains(row[10], "Remediation deadlines: critical 15 to 90 days") || !strings.Contains(row[10], "FIX_VERIFY_DAYS: 7 days to 14 days") {
		t.Errorf("%q", row)
	}
}

func TestNewEntriesOfTheListOfExploitedOnes(t *testing.T) {
	s := newStill(t)
	s.record(t, false)
	w := s.world(t)
	w.Exploited = map[string]Exploit{"CVE-2016-1": {Added: "2027-02-20"}, "CVE-2026-2": {Added: "2027-02-20"}, "CVE-2026-3": {Added: "2026-02-20"}}
	p, _ := w.PeriodOf(url.Values{})
	m, err := w.Management(t.Context(), s.db, p, "", "", 730)
	if err != nil {
		t.Fatal(err)
	}
	// The critical one had 15 days before too.
	if want := []string{"1 CVE was added to the list of known exploited ones in this time: 2 open findings have a shorter deadline because of that."}; !slices.Equal(m.Rules, want) {
		t.Errorf("%q", m.Rules)
	}
}

// A finding that somebody rated critical had 15 days before too.
func TestNewExploitedOnesWithCustomRatings(t *testing.T) {
	s := newStill(t)
	s.rated = []store.Rating{{ID: "r1", CVE: "CVE-2016-1", Scope: "selection", Hosts: []string{"2"}, Severity: "Critical"}}
	s.record(t, false)
	w := s.world(t)
	w.Exploited = map[string]Exploit{"CVE-2016-1": {Added: "2027-02-20"}, "CVE-2026-3": {Added: "2026-02-20"}}
	p, _ := w.PeriodOf(url.Values{})
	m, err := w.Management(t.Context(), s.db, p, "", "", 730)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"1 CVE was added to the list of known exploited ones in this time: 1 open finding has a shorter deadline because of that."}; !slices.Equal(m.Rules, want) {
		t.Errorf("%q", m.Rules)
	}
}

func csvText(table [][]string) string { return string(CSV(table)) }
