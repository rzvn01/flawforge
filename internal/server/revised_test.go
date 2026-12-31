package server

import (
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Fixes without a proof are looked at with the rule of today, once each.
func TestFixesWithoutAProofAreCheckedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := newUpgraded(t)
		defer u.db.Close()
		exploit(u.Server, "CVE-2020-0001")
		u.scanner.(*scan.Wazuh).Memory = &programMemory{s: u.Server}
		const os = "Red Hat Enterprise Linux 9.8 (Plow)"
		agent := func(id, runs string) {
			u.x.SetAgent(wazuhtest.Agent{ID: id, Name: "red", OS: os, Status: "active", Uname: "Linux |red |" + runs + ".x86_64 |#1 SMP |x86_64"})
			u.x.SetProgram(id, "kernel-core", "5.14.0-741.29.1.el9_9")
			u.x.SetProgram(id, "curl", "7.76.1-31.el9")
			u.x.Write(wazuhtest.Record{Agent: id, Name: "red", OS: os, Package: "other", Version: "1", CVE: "CVE-2026-1", Severity: "High", Score: 7, Detected: time.Now().AddDate(0, 0, -30)}, false)
			u.x.SetProgram(id, "other", "1")
		}
		for a := range 10 {
			for i := range 5 {
				r := u.record(fmt.Sprintf("%03d", a+1), i)
				r.Version = "1"
				u.x.Write(r, false)
			}
		}
		agent("020", "5.14.0-687.65.1.el9_8") // the new kernel is installed, and the one before runs
		agent("021", "5.14.0-687.65.1.el9_8")
		// Another host still has them, so it is known what repairs them.
		u.x.SetProgram("021", "kernel-core", "5.14.0-687.65.1.el9_8")
		u.x.SetProgram("021", "curl", "7.76.1-29.el9")
		for i, pkg := range []string{"kernel-core", "kernel-core", "kernel-core", "curl", "kernel-core", "kernel-core", "kernel-core"} {
			limit, had := "5.14.0-741.29.1.el9_9", "5.14.0-687.65.1.el9_8"
			if pkg == "curl" {
				limit, had = "7.76.1-31.el9", "7.76.1-29.el9"
			}
			u.x.Write(wazuhtest.Record{Agent: "021", Name: "red", OS: os, Package: pkg, Version: had, Condition: "Package less than " + limit, CVE: fmt.Sprint("CVE-2026-50", i), Severity: "High", Score: 7, Detected: time.Now().AddDate(0, 0, -30)}, false)
		}
		fixed := func(cve, host string, proof *triage.Proof) {
			ok(t, u.db.AddChanges(t.Context(), store.Fixed, time.Now().UTC().AddDate(0, 0, -1).Format(time.DateOnly), []triage.Change{{CVE: cve, Host: host, Name: "red", Severity: 3, Days: 12, OnTime: 1, Proof: proof}}))
		}
		daysAgo := func(cve string, days int) {
			ok(t, u.db.AddChanges(t.Context(), store.Fixed, time.Now().UTC().AddDate(0, 0, -days).Format(time.DateOnly), []triage.Change{{CVE: cve, Host: "020@red", Name: "red", Severity: 3, Days: 12}}))
		}
		history := func() (out []string) {
			rows, err := u.db.RecentChanges(t.Context(), "2000-01-01", 100)
			ok(t, err)
			for _, c := range rows {
				out = append(out, c.Kind+" "+c.CVE+" "+c.Host)
			}
			slices.Sort(out)
			return out
		}
		open := func(cve string) (day int) {
			inv := u.fresh().Inv
			i, n := inv.CVE(cve), inv.Host("020@red")
			if i < 0 || n < 0 || inv.Finding(i, n) < 0 {
				return 0
			}
			return int(inv.Seen[inv.Finding(i, n)])
		}
		hours := func(n int) {
			for range 4 * n {
				ok(t, u.round())
			}
		}

		fixed("CVE-2026-500", "020@red", nil)  // the kernel before still runs
		fixed("CVE-2026-503", "020@red", nil)  // right
		fixed("CVE-2026-500", "099@gone", nil) // the host is gone
		fixed("CVE-2026-999", "020@red", nil)  // nobody has it any more, so nobody knows the package
		// All three are wrong, and only those of the last 30 days are looked at.
		daysAgo("CVE-2026-504", 29)
		daysAgo("CVE-2026-505", 30)
		daysAgo("CVE-2026-506", 31)
		today := int(time.Now().Unix() / 86400)
		first := today - 1 - 12
		stay := []string{"no-record CVE-2026-500 099@gone", "no-record CVE-2026-503 020@red", "no-record CVE-2026-506 020@red", "no-record CVE-2026-999 020@red"}
		hours(30) // the lists of programs have to be known for a day
		equal(t, "the first check", history(), fmt.Sprint(stay))
		equal(t, "open again with its first day", open("CVE-2026-500"), first)
		equal(t, "after 29, 30 and 31 days", []int{open("CVE-2026-504"), open("CVE-2026-505"), open("CVE-2026-506")}, fmt.Sprint([]int{today - 29 - 12, today - 30 - 12, 0}))

		// One more without a proof, and one with it.
		fixed("CVE-2026-502", "020@red", &triage.Proof{By: triage.Wazuh})
		for _, when := range []string{"one more", "and once more"} {
			fixed("CVE-2026-501", "020@red", nil)
			first := int(time.Now().Unix()/86400) - 1 - 12
			hours(3)
			with := append([]string{"fixed CVE-2026-502 020@red"}, stay...)
			slices.Sort(with)
			equal(t, when, history(), fmt.Sprint(with))
			if open("CVE-2026-501") != first || open("CVE-2026-502") != 0 || open("CVE-2026-503") != 0 {
				t.Error(when, "open:", open("CVE-2026-501"), open("CVE-2026-502"), open("CVE-2026-503"))
			}
			ok(t, u.db.DropPending(t.Context(), []triage.Pending{{Change: triage.Change{CVE: "CVE-2026-501", Host: "020@red"}}})) // it forgets what waits
			// Nothing is checked twice. Those that nobody can check would be asked about at every read otherwise.
			some, err := u.db.Unchecked(t.Context(), "2000-01-01")
			ok(t, err)
			equal(t, when+", nothing is left", some, false)
			hours(30)
		}
	})
}

// The stricter way, which is off: what nobody can check loses the word, and only important ones are open again.
func TestFixesThatNobodyCanCheckLoseTheWord(t *testing.T) {
	one := func(cve, why string, grave bool) triage.Pending {
		return triage.Pending{Change: triage.Change{Day: "2027-01-01", CVE: cve, Host: "1@a", Name: "a", Severity: 3, Days: 4, Why: why}, Grave: grave}
	}
	r := &app.Rechecked{
		Back:      []triage.Pending{one("wrong", "", false)},
		Unchecked: []triage.Pending{one("critical", triage.WhyBefore, true), one("usual", triage.WhyBefore, false)},
		Updated:   []triage.Pending{one("newer", triage.WhyNewVersion, false)},
		Homeless:  []triage.Pending{one("gone", triage.WhyBefore, false)}, // nobody could ever close it
	}
	back, lost := r.LoseTheWord(true)
	names := func(list []triage.Pending) (out []string) {
		for _, p := range list {
			out = append(out, p.CVE+p.Why)
		}
		return out
	}
	equal(t, "open again", names(back), "[wrong critical]")
	equal(t, "no longer reported", names(lost), "[usualbefore-proof newernew-version gonebefore-proof]")
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	ok(t, err)
	defer db.Close()
	for _, p := range append(slices.Clone(back), lost...) {
		ok(t, db.AddChanges(t.Context(), store.Fixed, p.Day, []triage.Change{p.Change}))
	}
	ok(t, db.TakeBack(t.Context(), store.CheckTime(), true, nil, back, lost))
	rows, err := db.HistoryOfHost(t.Context(), "1@a", 20)
	ok(t, err)
	var kinds []string
	for _, x := range rows {
		kinds = append(kinds, x.CVE+" "+x.Day+" "+x.Kind+" "+x.Why)
	}
	slices.Sort(kinds)
	equal(t, "history", kinds, "[gone 2027-01-01 unreported before-proof newer 2027-01-01 unreported new-version usual 2027-01-01 unreported before-proof]")
	waiting, err := db.Pending(t.Context())
	ok(t, err)
	equal(t, "waiting", len(waiting), 2)
}

// The list of one host cannot be believed yet when the fixes are checked. Its fix is looked at again as soon as it can, and
// not in every round until then.
func TestAFixWaitsForTheListOfItsHost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := newUpgraded(t)
		defer u.db.Close()
		u.scanner.(*scan.Wazuh).Memory = &programMemory{s: u.Server}
		for a := range 10 {
			u.x.SetProgram(fmt.Sprintf("%03d", a+1), "p", "1")
		}
		for i := range 60 {
			u.x.SetProgram("001", fmt.Sprintf("base-%02d", i), "1")
		}
		for range 4 * 30 {
			ok(t, u.round())
		}
		// The list of 001 loses most, so it does not count for a week. An earlier version has recorded two wrong fixes.
		u.x.CutPrograms("001", 10)
		ok(t, u.round())
		for _, id := range []string{"001", "002"} {
			u.x.Delete((&wazuhtest.Record{Agent: id, Package: "p", CVE: "CVE-2026-1"}).Key(), false)
		}
		for range 4 {
			ok(t, u.round())
		}
		for _, id := range []string{"001", "002"} {
			ok(t, u.db.DropPending(t.Context(), []triage.Pending{{Change: triage.Change{CVE: "CVE-2026-1", Host: id + "@pc-" + id}}})) // it does not wait there
			ok(t, u.db.AddChanges(t.Context(), store.Fixed, time.Now().UTC().Format(time.DateOnly), []triage.Change{{CVE: "CVE-2026-1", Host: id + "@pc-" + id, Name: "pc-" + id, Severity: 3, Days: 12}}))
		}
		left := func() (out []string) {
			rows, err := u.db.ChangesOfCVE(t.Context(), "CVE-2026-1", 10)
			ok(t, err)
			for _, c := range rows {
				out = append(out, c.Kind+" "+c.Host)
			}
			return out
		}
		for range 4 * 5 {
			ok(t, u.round())
		}
		equal(t, "one can be checked", left(), "[fixed 001@pc-001]")
		u.x.CutPrograms("001", 0)
		for range 4 * 5 {
			ok(t, u.round())
		}
		equal(t, "and the other one later", fmt.Sprint(left()), "[]")
	})
}

// With FIX_CONFIRM_HOURS at 720, a list counts as whole only after 30 days, and then the fixes of the update are older than
// that. They are checked all the same: after a restart, and by another replica. Where no list ever counts, the finding is open
// again in the end.
func TestAFixWaitsLongerThanAMonth(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := newUpgraded(t)
		defer u.db.Close()
		exploit(u.Server, "CVE-2020-0001")
		u.cfg.FixConfirm = 720 * time.Hour
		w := u.scanner.(*scan.Wazuh)
		w.Memory, w.Pace.Confirm = &programMemory{s: u.Server}, u.cfg.FixConfirm
		for a := range 10 {
			id := fmt.Sprintf("%03d", a+1)
			for i := range 60 {
				u.x.SetProgram(id, fmt.Sprintf("base-%02d", i), "1")
			}
			u.x.SetProgram(id, "p", map[bool]string{true: "9", false: "1"}[id == "002"]) // there it was updated
		}
		hosts := []string{"001", "002", "003"}
		for _, id := range hosts {
			u.x.Delete((&wazuhtest.Record{Agent: id, Package: "p", CVE: "CVE-2026-1"}).Key(), false)
			ok(t, u.db.AddChanges(t.Context(), store.Fixed, time.Now().UTC().AddDate(0, 0, -1).Format(time.DateOnly), []triage.Change{{CVE: "CVE-2026-1", Host: id + "@pc-" + id, Name: "pc-" + id, Severity: 3, Days: 12}}))
		}
		u.x.CutPrograms("001", 10) // the program is there, and the list does not say so
		u.x.HidePrograms("003", true)
		state := func() (out []string) {
			rows, err := u.db.ChangesOfCVE(t.Context(), "CVE-2026-1", 10)
			ok(t, err)
			inv := u.fresh().Inv
			for _, id := range hosts {
				host, is := id+"@pc-"+id, "nowhere"
				for _, c := range rows {
					if c.Host == host {
						is = c.Kind
					}
				}
				if i, n := inv.CVE("CVE-2026-1"), inv.Host(host); inv.Finding(i, n) >= 0 {
					is += " open"
				}
				out = append(out, is)
			}
			return out
		}
		days := func(n int) {
			t.Helper()
			for range 4 * 24 * n {
				ok(t, u.round())
			}
		}
		days(10)
		equal(t, "after 10 days", state(), "[fixed fixed fixed]")
		u.someWait = time.Time{} // a restart, or the other replica
		days(25)
		// The list of the first one counts by now, although it was cut. That the program is missing in it proves no repair.
		equal(t, "after 35 days", state(), "[nowhere open fixed fixed]")
		u.x.CutPrograms("001", 0)
		days(5)
		equal(t, "after 40 days, the list of the first one is whole", state(), "[nowhere open fixed fixed]")
		days(15)
		equal(t, "after 55 days", state(), "[nowhere open fixed fixed]")
		days(10)
		equal(t, "after 65 days", state(), "[nowhere open fixed nowhere open]")
		some, err := u.db.Unchecked(t.Context(), "2000-01-01")
		ok(t, err)
		equal(t, "nothing is left", some, false)
		// Its list comes back at last, without the program. Nobody noted from which package the finding was, so that proves
		// nothing. The page says so, and a person closes it.
		u.x.SetProgram("003", "p", "")
		u.x.HidePrograms("003", false)
		days(35)
		equal(t, "after 100 days", state(), "[nowhere open fixed nowhere open]")
		me, why := &person{t: t}, any(nil)
		for _, x := range me.v1(u.Server, "GET /hosts/003@pc-003", nil, 200)["cves"].([]any) {
			if x := x.(map[string]any); x["id"] == "CVE-2026-1" {
				why = x["lost"].(map[string]any)["why"]
			}
		}
		equal(t, "the page says", why, "package-not-noted")
		me.v1(u.Server, "POST /decisions/unreported", object{"list": "unreported=yes&host=003@pc-003", "owner": "g-ot", "reason": "It was removed", "revision": len(u.db.Events())}, 201)
		decided := func() (out any) {
			for _, x := range me.v1(u.Server, "GET /vulnerabilities/CVE-2026-1", nil, 200)["hosts"].([]any) {
				if x := x.(map[string]any); x["id"] == "003@pc-003" {
					out = x["state"]
				}
			}
			return out
		}
		equal(t, "checked", decided(), "no-longer-reported")
		days(40)
		equal(t, "it stays closed", decided(), "no-longer-reported")
	})
}
