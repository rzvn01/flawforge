package store

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/triage"

	"github.com/rzvn01/flawforge/internal/columns"
)

func TestPeriods(t *testing.T) { periods(t, demo(t)) }

func TestPeriodsInPostgres(t *testing.T) {
	a, _ := two(t)
	periods(t, a)
}

// periods is what both databases must do.
func periods(t *testing.T, s *Store) {
	ctx := t.Context()
	equal(t, "no history", must(s.Beginning(ctx))(t), "")
	equal(t, "no change", must(s.FirstChange(ctx))(t), "")
	one, two := &Standing{Findings: [5]int{0, 1, 2, 3, 4}, Exploited: new(7), Hosts: 2}, &Standing{Hosts: 3}
	ok(t, s.RecordStandings(ctx, "2027-01-02", map[string]*Standing{"all": two, "team:a": one}))
	ok(t, s.RecordStandings(ctx, "2027-01-02", map[string]*Standing{"all": one}))
	ok(t, s.RecordStandings(ctx, "2027-01-05", map[string]*Standing{"all": two}))
	equal(t, "days", must(s.Standings(ctx, "all", "2027-01-01", "2027-01-05"))(t), []StandingDay{{"2027-01-02", *one}, {"2027-01-05", *two}})
	equal(t, "one day", len(must(s.Standings(ctx, "all", "2027-01-03", "2027-01-05"))(t)), 1)
	equal(t, "first day", must(s.Beginning(ctx))(t), "2027-01-02")
	ok(t, s.RecordTeams(ctx, "2026-12-30", []TeamCount{{"a", 5, 1}}))
	equal(t, "first day of the older figures", must(s.Beginning(ctx))(t), "2026-12-30")
	ok(t, s.RecordTrend(ctx, TrendPoint{Date: "2027-01-02", Values: []int{1, 2, 3, 4, 5}}))
	equal(t, "trend", len(must(s.TrendBetween(ctx, "2027-01-02", "2027-01-02"))(t)), 1)

	// The days of a host can come in any order; the latest one says what it had.
	h := HostDay{"1@web", "web", "Web", "a", 9, 2}
	later := HostDay{"1@web", "web", "Kiosks", "b", 5, 1}
	ok(t, s.RecordHosts(ctx, "2027-01-05", []HostDay{later}))
	ok(t, s.RecordHosts(ctx, "2027-01-02", []HostDay{h, {ID: "2@db", Name: "db"}}))
	equal(t, "hosts", must(s.KnownHosts(ctx))(t), []KnownHost{{later, "2027-01-02", "2027-01-05"}, {HostDay{ID: "2@db", Name: "db"}, "2027-01-02", "2027-01-02"}})

	packages := map[string]string{"CVE-1": "it's \"one\"", "CVE-2": "two"}
	proof := &triage.Proof{By: triage.Wazuh, Again: true}
	record := func(kind, day, cve, host string, days, onTime int, proof *triage.Proof) {
		t.Helper()
		ok(t, s.AddChanges(ctx, kind, day, []triage.Change{{CVE: cve, Host: host, Severity: 4, Days: days, OnTime: onTime, Name: "n", Group: "Web", Pkg: packages[cve], Proof: proof}}))
	}
	add := func(kind, day, cve, host string, days, onTime int) {
		t.Helper()
		record(kind, day, cve, host, days, onTime, proof)
	}
	add(Fixed, "2027-01-03", "CVE-1", "1@web", 2, 1)
	add(Reopened, "2027-01-04", "CVE-1", "1@web", 0, 0)
	add(Fixed, "2027-01-05", "CVE-1", "1@web", 1, 0)
	add(Fixed, "2027-01-05", "CVE-1", "2@db", 90, 0)
	add(Fixed, "2027-01-09", "CVE-2", "3@it's, \"gone\"", 5, 1)
	all, mine := Span{First: "2027-01-03", Last: "2027-01-05"}, Span{First: "2027-01-03", Last: "2027-01-05", Hosts: []string{"1@web", "3@it's, \"gone\""}}
	// The two ways to count agree: the fixes by host, and by CVE and package.
	sums := func(p Span) (fixed, onTime, back int) {
		t.Helper()
		ok(t, s.EachRepair(ctx, p, func(r *Repair) {
			switch r.Kind {
			case Fixed:
				if fixed += r.N; r.OnTime {
					onTime += r.N
				}
			case Reopened:
				back += r.N
			}
		}))
		n := 0
		for _, c := range must(s.CVESums(ctx, p))(t) {
			n += c.N
		}
		equal(t, "by CVE and by host", n, fixed)
		return
	}
	equal(t, "first change", must(s.FirstChange(ctx))(t), "2027-01-03")
	// PostgreSQL refuses a NUL in JSON too. Some hosts have one in the name.
	add(Fixed, "2026-12-30", "CVE-90", "4@a\x00b", 1, 1)
	zero := Span{First: "2026-12-30", Last: "2026-12-30", Hosts: []string{"4@a\x00b"}}
	fixedZero, _, _ := sums(zero)
	equal(t, "a host with a NUL", fixedZero, 1)
	_, err := s.PassingHosts(ctx, zero, 0, []string{"a\x00b", ""})
	ok(t, err)
	a, b, c := sums(all)
	equal(t, "sums", []int{a, b, c}, []int{2, 0, 1})
	a, b, c = sums(mine)
	equal(t, "sums of some hosts", []int{a, b, c}, []int{1, 0, 1})
	a, _, _ = sums(Span{First: "2027-01-03", Last: "2027-01-05", Hosts: []string{}})
	equal(t, "sums of no host", a, 0)
	// A fix counts until its finding is back, and not without a record of what was seen.
	counts := func(first, last string) string {
		t.Helper()
		var out []string
		ok(t, s.EachRepair(ctx, Span{First: first, Last: last}, func(r *Repair) {
			out = append(out, fmt.Sprintf("%s %s %d days in time %t: %d", r.Host, r.Kind, r.Days, r.OnTime, r.N))
		}))
		slices.Sort(out)
		return strings.Join(out, "\n")
	}
	equal(t, "before it is back", counts("2027-01-03", "2027-01-03"), "1@web fixed 2 days in time true: 1")
	equal(t, "after that", counts("2027-01-03", "2027-01-04"), "1@web found-again 2 days in time true: 1\n1@web reopened 0 days in time false: 1")
	equal(t, "fixed again", counts("2027-01-03", "2027-01-05"), "1@web fixed 1 days in time false: 1\n1@web found-again 2 days in time true: 1\n1@web reopened 0 days in time false: 1\n2@db fixed 90 days in time false: 1")
	record(Fixed, "2027-01-20", "CVE-1", "1@web", 3, 1, nil)
	equal(t, "without a record", counts("2027-01-20", "2027-01-20"), "1@web no-record 3 days in time true: 1")
	kinds := func(kind string) (out []string) {
		t.Helper()
		rows, total, err := s.ChangesPage(ctx, "2027-01-03", kind, nil, nil, "day", true, 10, 0)
		ok(t, err)
		equal(t, "rows of "+kind, len(rows), total)
		for _, r := range rows {
			out = append(out, r.Day+" "+r.Host+" "+r.Kind)
		}
		return
	}
	gone := "2027-01-09 3@it's, \"gone\" fixed"
	equal(t, "the list", kinds(""), []string{"2027-01-03 1@web found-again", "2027-01-04 1@web reopened", "2027-01-05 1@web fixed", "2027-01-05 2@db fixed", gone, "2027-01-20 1@web no-record"})
	equal(t, "the list of fixes", kinds(Fixed), []string{"2027-01-05 1@web fixed", "2027-01-05 2@db fixed", gone})
	rows, _, err := s.ChangesPage(ctx, "2027-01-03", "", nil, nil, "kind", true, 10, 0)
	ok(t, err)
	var order []string
	for _, r := range rows {
		order = append(order, r.Kind)
	}
	// Each value of a column lists as many changes as it says, and the others without it.
	for _, column := range ChangeColumns {
		values, n, err := s.ChangeValues(ctx, "2027-01-03", "", nil, nil, column, 50)
		if err != nil {
			t.Fatal(column, err)
		}
		equal(t, column+": values", len(values), n)
		sum := 0
		for _, v := range values {
			sum += v.Rows
			_, only, err := s.ChangesPage(ctx, "2027-01-03", "", nil, columns.Filters{column: {Only: &[]string{v.Text}}}, "", false, 1, 0)
			ok(t, err)
			_, not, err := s.ChangesPage(ctx, "2027-01-03", "", nil, columns.Filters{column: {Not: []string{v.Text}}}, "", false, 1, 0)
			ok(t, err)
			equal(t, column+": "+v.Text, []int{only, not}, []int{v.Rows, 6 - v.Rows})
			_, some, err := s.ChangesPage(ctx, "2027-01-03", "", nil, columns.Filters{column: {Text: strings.ToUpper(v.Text)}}, "", false, 1, 0)
			ok(t, err)
			if some < v.Rows {
				t.Errorf("%s has %q %d times, and as a part of the text only %d", column, v.Text, v.Rows, some)
			}
		}
		equal(t, column+": all", sum, 6)
	}
	_, own, err := s.ChangesPage(ctx, "2027-01-03", "", []string{"2@db"}, nil, "", false, 10, 0)
	ok(t, err)
	_, nobody, err := s.ChangesPage(ctx, "2027-01-03", "", []string{}, nil, "", false, 10, 0)
	ok(t, err)
	equal(t, "of one host, and of none", []int{own, nobody}, []int{1, 0})
	equal(t, "by day, of one host", must(s.ChangesByDay(ctx, "2027-01-04", []string{"2@db"}))(t), []DayCount{{"2027-01-05", Fixed, 1}})
	days, _, err := s.ChangeValues(ctx, "2027-01-03", "", nil, nil, "day", 50)
	ok(t, err)
	equal(t, "the first day", days[0].Text, "3 Jan 2027")
	equal(t, "in the order of the kinds", order, []string{Fixed, Fixed, Fixed, FoundAgain, NoRecord, Reopened})
	equal(t, "the list of returns", kinds(Reopened), []string{"2027-01-04 1@web reopened"})
	equal(t, "by day", must(s.ChangesByDay(ctx, "2027-01-04", nil))(t), []DayCount{{"2027-01-04", Reopened, 1}, {"2027-01-05", Fixed, 2}, {"2027-01-09", Fixed, 1}})
	var each []string
	ok(t, s.EachChange(ctx, "2027-01-03", "2027-01-03", func(c *Change, proof string) error {
		each = append(each, fmt.Sprint(c.Day, " ", c.Host, " ", c.Kind, " ", proof != ""))
		return nil
	}))
	equal(t, "at the end of the third day", each, []string{"2027-01-03 1@web fixed true", "2027-01-04 1@web reopened false", "2027-01-05 1@web fixed true", "2027-01-20 1@web no-record false", "2027-01-05 2@db fixed true", "2027-01-09 3@it's, \"gone\" fixed true"})
	each = nil
	ok(t, s.EachGone(ctx, "2027-01-04", []string{"CVE-1", "CVE-7"}, func(c *Change) { each = append(each, fmt.Sprint(c.Day, " ", c.Host, " ", *c.Days)) }))
	slices.Sort(each)
	equal(t, "gone after the fourth day", each, []string{"2027-01-05 1@web 1", "2027-01-05 2@db 90", "2027-01-20 1@web 3"})
	ok(t, s.exec(ctx, "DELETE FROM triage_changes WHERE day='2027-01-20'"))
	names := []string{packages["CVE-1"], "two"}
	equal(t, "hosts of a package", must(s.FixedOn(ctx, all, names))(t), map[string]map[string]int{"it's \"one\"": {"host": 2}})
	equal(t, "some hosts of a package", must(s.FixedOn(ctx, mine, names))(t), map[string]map[string]int{"it's \"one\"": {"host": 1}})
	// The second fix of the first host came after it was back, and the one that took 90 days began earlier.
	equal(t, "found and fixed", must(s.Passings(ctx, mine, 60))(t), []Passing{{"CVE-1", names[0], "2027-01-03", 4, 2, 1}, {"CVE-2", "two", "2027-01-09", 4, 5, 1}})
	equal(t, "and their hosts", len(must(s.PassingHosts(ctx, mine, 60, names))(t)), 2)
	equal(t, "came back", must(s.ReopenedSince(ctx, "2027-01-04"))(t), map[Pair]bool{{"CVE-1", "1@web"}: true})
	equal(t, "hosts of a group", len(must(s.ChangedHosts(ctx, "2027-01-03", "Web"))(t)), 3)

	// A fix does not always name its package.
	ok(t, s.AddChanges(ctx, Fixed, "2027-01-05", []triage.Change{{CVE: "CVE-1", Host: "5@old", Severity: 4, Days: 1, OnTime: 1, Name: "n", Group: "Web", Proof: proof}}))
	equal(t, "not recorded", must(s.FixedOn(ctx, all, []string{""}))(t), map[string]map[string]int{"": {"host": 1}})
	equal(t, "no name for it", must(s.FixedOn(ctx, all, names[:1]))(t), map[string]map[string]int{names[0]: {"host": 2}})
	ok(t, s.exec(ctx, "DELETE FROM triage_changes WHERE host='5@old'"))

	ok(t, s.KeepPackages(ctx, map[string]string{"CVE-1": "old", "CVE-3": "nobody needs it"}))
	ok(t, s.KeepPackages(ctx, map[string]string{"CVE-1": "one"}))
	ok(t, s.PrunePeriods(ctx, "2027-01-04"))
	equal(t, "packages", must(s.Packages(ctx))(t), map[string]string{"CVE-1": "one"})
	equal(t, "hosts left", len(must(s.KnownHosts(ctx))(t)), 1)

	// A name from a scanned host can have a character that PostgreSQL refuses.
	add(Fixed, "2027-02-03", "CVE-3", "4@a\x00b", 1, 1)
	a, b, c = sums(Span{First: "2027-02-03", Last: "2027-02-03", Hosts: []string{"4@a\x00b"}})
	equal(t, "sums of a host with a strange name", []int{a, b, c}, []int{1, 1, 0})
}
