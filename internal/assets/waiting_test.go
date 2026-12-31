package assets

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// What stays open for longer than it has to. A test that is skipped fails without its first line.

// The lock file is deleted with all its packages. A scan that leaves the folder out looks the same.
func TestWaitingDeletedLockFile(t *testing.T) {
	t.Skip("next version: nothing shows whether a folder is deleted or left out, so a repair on a host or in an app stays open")
	file := func(parts ...string) string {
		return strings.Replace(trivyParts("", parts...), `"container_image"`, `"filesystem"`, 1)
	}
	one := part_("one/package-lock.json", "lang-pkgs", "npm", true, [][2]string{{"react", "18"}}, vul("CVE-2026-0002", "react", "18", ""))
	two := part_("two/package-lock.json", "lang-pkgs", "npm", true, [][2]string{{"lodash", "4.17.20"}}, vul("CVE-2026-0001", "lodash", "4.17.20", "4.17.21"))
	b := newBench(t)
	b.take(parsed(t, file(one, two)))
	b.take(parsed(t, file(one)))
	if b.set.all[0].Kept > 0 {
		t.Error("it stays open:", b.set.all[0].Lost["CVE-2026-0001"].Why)
	}
}

// As long as there is no such proof, it stays open and never counts as fixed, also when a person calls the report complete.
func TestDeletedLockFileStays(t *testing.T) {
	one := part_("one/package-lock.json", "lang-pkgs", "npm", true, [][2]string{{"react", "18"}}, vul("CVE-2026-0002", "react", "18", ""))
	two := part_("two/package-lock.json", "lang-pkgs", "npm", true, [][2]string{{"lodash", "4.17.20"}}, vul("CVE-2026-0001", "lodash", "4.17.20", "4.17.21"))
	for _, complete := range []bool{false, true} {
		b := newBench(t)
		file := func(parts ...string) report.Report {
			return parsed(t, strings.Replace(trivyParts("", parts...), `"container_image"`, `"filesystem"`, 1))
		}
		b.take(file(one, two))
		for range 3 {
			h := b.handed()
			h.Complete = complete
			if _, err := b.try(file(one), h); err != nil {
				t.Fatal(err)
			}
			if b.set.all[0].Lost["CVE-2026-0001"] == nil {
				t.Fatal("it left, complete:", complete)
			}
		}
	}
}

// An asset remembers 50 earlier looks. Those with the same settings are put together, so every finding can leave after the
// quiet days, however many looks found something else.
func TestManyLooks(t *testing.T) {
	b := newBench(t)
	quiet := func() *Handed {
		h := b.handed()
		h.Calm = &triage.Quiet{Days: 90, Exploited: func(string) bool { return false }}
		return h
	}
	scan := func(feed int, finds ...string) {
		t.Helper()
		r := host("nessus", "a", "10.0.0.1", "", finds...)
		r.Look.Feed = fmt.Sprintf("%04d", feed)
		if _, err := b.try(r, quiet()); err != nil {
			t.Fatal(err)
		}
		if n := len(b.set.all[0].Before); n > mostViews {
			t.Fatal(n, "looks are kept")
		}
	}
	const found = mostViews + 20
	for n := range found {
		scan(n, fmt.Sprint("CVE-2026-", 1000+n))
	}
	a := b.set.all[0]
	for cve, l := range a.Lost {
		if l.Last < 0 || !slices.Contains(a.Before[l.Last].Checks["check of "+cve], cve) {
			t.Errorf("nobody knows how %s was found", cve)
		}
	}
	if len(a.Lost) != found-1 {
		t.Error(len(a.Lost), "findings wait")
	}
	// The checks can have been withdrawn since. The same version again, or an earlier one, does not show that they have not.
	for _, feed := range []int{0, 1, 5, 19, 20, 21} {
		if l := a.Lost[fmt.Sprint("CVE-2026-", 1000+feed)]; !strings.HasSuffix(a.Before[l.Last].Look.Feed, severalFeeds) {
			continue
		}
		one := *b
		r := host("nessus", "a", "10.0.0.1", "")
		r.Look.Feed = strings.TrimSuffix(a.Before[0].Look.Feed, severalFeeds)
		if _, err := one.try(r, quiet()); err != nil {
			t.Fatal(err)
		}
		if l := one.set.all[0].Lost[fmt.Sprint("CVE-2026-", 1000+feed)]; l == nil || len(l.Scans) > len(a.Lost[fmt.Sprint("CVE-2026-", 1000+feed)].Scans) {
			t.Errorf("the look with the checks %s counts for what those of %d found", r.Look.Feed, feed)
		}
	}
	if !strings.HasSuffix(a.Before[0].Look.Feed, severalFeeds) {
		t.Error("nothing was put together")
	}
	for n := range 180 {
		scan(found + n)
		if len(b.last.Fixed) > 0 {
			t.Fatal("fixed without a proof", b.last.Fixed)
		}
	}
	if kept := b.set.all[0].Kept; kept > 0 {
		t.Errorf("%d findings stay open, although 180 scans in 180 days did not find them", kept)
	}
}

// Looks with other rights or settings, or at another machine, stay apart: what the one could see says nothing about the other.
func TestLooksThatStayApart(t *testing.T) {
	one := View{Scanner: "Nessus", Address: "10.0.0.1", Method: "a", Look: report.Look{Feed: "1", RightsKnown: true, Rights: []string{"ssh"}, Machine: []string{"mac:1"}}}
	key, err := one.settings()
	if err != nil {
		t.Fatal(err)
	}
	for what, change := range map[string]func(*View){
		"method": func(v *View) { v.Method = "b" }, "rights": func(v *View) { v.Look.Rights = nil }, "machine": func(v *View) { v.Look.Machine = []string{"mac:2"} }, "address": func(v *View) { v.Address = "10.0.0.2" },
		"sign-in": func(v *View) { v.NoSignIn = "no" }, "settings of a connection": func(v *View) { v.Looks = []string{"a b c"} }, "limit": func(v *View) { v.Look.Limited = "x" }, "system": func(v *View) { v.OS = "Debian 12" },
	} {
		other := one
		change(&other)
		if text, err := other.settings(); err != nil || text == key {
			t.Errorf("%s: put together, %v", what, err)
		}
	}
	later := one
	later.Look.Feed, later.At = "2", start
	if text, _ := later.settings(); text != key {
		t.Error("another day is no other setting")
	}
	both := one.with(&later)
	if both.Look.Feed != "2+" || both.with(&one).Look.Feed != "2+" || both.with(both).Look.Feed != "2+" || one.with(&one).Look.Feed != "1" || !both.At.Equal(start) {
		t.Errorf("%+v", both)
	}
}
