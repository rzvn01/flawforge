package server

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/notify"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// An earlier version has closed findings because their programs were missing in the list of a host for days. Then the list has them again: those in
// their old version are open as they were, and nothing counts them as fixed any more. A repaired version, and one that
// nobody can judge, opens nothing.
func TestARemovedProgramThatIsBack(t *testing.T) {
	defer func(d time.Duration) { triage.AwayFor = d }(triage.AwayFor)
	triage.AwayFor = 24 * time.Hour
	synctest.Test(t, func(t *testing.T) {
		u := newUpgraded(t)
		defer u.db.Close()
		u.scanner.(*scan.Wazuh).Memory = &programMemory{s: u.Server}
		const host = "001@pc-001"
		names := []string{"old", "repaired", "unclear", "gone"}
		record := func(i int) wazuhtest.Record {
			r := u.record("001", 70+i)
			r.Package, r.Version, r.Condition = names[i], "1.0", "Package less than 2.0"
			return r
		}
		for i := range 60 {
			u.x.SetProgram("001", fmt.Sprint("other-", i), "1")
		}
		for i, name := range names {
			u.x.SetProgram("001", name, "1.0")
			u.x.Write(record(i), false)
		}
		days := func(n int) {
			t.Helper()
			for range n * 24 * 4 {
				ok(t, u.round())
			}
		}
		open := func() (out string) {
			inv := u.fresh().Inv
			for i, name := range names {
				if k := inv.CVE(record(i).CVE); k >= 0 && inv.Finding(k, inv.Host(host)) >= 0 {
					out += name + " "
				}
			}
			return out
		}
		days(3)
		// marked tells what a claim of that time means for the first finding.
		marked := func(id string, at time.Time) string {
			now := u.fresh()
			e := triage.Event{ID: id, CVE: record(0).CVE, Scope: "host", Value: host, Hosts: []string{host}, State: "Fixed", MaxSeverity: "Critical", Actor: "ada", At: store.Stamp(at)}
			i := now.Inv.CVE(e.CVE)
			sum := triage.Summarize(now.Inv, triage.HistoryOf([]triage.Event{e}), triage.Options{Now: time.Now(), VerifyAfter: 7 * 24 * time.Hour})
			state := triage.States[0]
			if e := sum.Applied[i][now.Inv.Finding(i, now.Inv.Host(host))-int(now.Inv.First[i])]; e != nil {
				state = e.State
			}
			return fmt.Sprint(state, " ", len(sum.Unconfirmed[i]) > 0)
		}
		me := &person{t: t}
		in := object{"cve": record(0).CVE, "scope": "host", "value": host, "severity": "all", "state": "risk-accepted", "owner": "g-ot", "reason": "not reachable from outside", "expires": time.Now().AddDate(0, 6, 0).Format(time.DateOnly)}
		in["fingerprint"] = me.v1(u.Server, "POST /decisions/preview", in, 200)["fingerprint"]
		me.v1(u.Server, "POST /decisions", in, 201)
		first := func() int {
			inv := u.fresh().Inv
			if i := inv.CVE(record(0).CVE); i >= 0 && inv.Finding(i, inv.Host(host)) >= 0 {
				return int(inv.Seen[inv.Finding(i, inv.Host(host))])
			}
			return -1
		}
		day := first()

		for i, name := range names {
			u.x.SetProgram("001", name, "")
			r := record(i)
			u.x.Delete(r.Key(), false)
		}
		triage.RemovalProves = true // the earlier version
		days(4)
		triage.RemovalProves = false
		equal(t, "missing for days", []any{open(), u.fixed()}, "[ 4]")
		closed := ""
		rows, err := u.db.HistoryOfHost(t.Context(), host, 100)
		ok(t, err)
		for _, r := range rows {
			if r.Kind == store.Fixed && r.CVE == record(0).CVE {
				closed = r.Day
			}
		}

		u.x.SetProgram("001", "old", "1.0")
		u.x.SetProgram("001", "repaired", "2.1")
		u.x.SetProgram("001", "unclear", "unknown")
		days(2)
		equal(t, "back", []any{open(), u.fixed()}, "[old  3]")
		// What somebody said before that hides nothing, not even in its first days.
		equal(t, "marked as fixed before", marked("fixed", time.Now().Add(-3*24*time.Hour)), "Needs review true")
		equal(t, "marked as fixed since", marked("fixed", time.Now()), "Fixed false")
		equal(t, "its first day", first(), fmt.Sprint(day))
		now := u.fresh()
		i := now.Inv.CVE(record(0).CVE)
		if applied := now.Sum.Applied[i]; applied == nil || applied[now.Inv.Finding(i, now.Inv.Host(host))-int(now.Inv.First[i])] == nil {
			t.Error("the decision of before does not apply")
		}
		rows, err = u.db.HistoryOfHost(t.Context(), host, 100)
		ok(t, err)
		var says []string
		for _, r := range rows {
			if r.CVE == record(0).CVE {
				says = append(says, r.Kind+": "+r.Proof.String())
			}
		}
		equal(t, "the history", strings.Join(says, "; "), "restored: old 1.0 is back in the list of this host; closed on "+closed+" because the program was missing")

		// It is really repaired now, and that counts once.
		u.x.SetProgram("001", "old", "2.0")
		days(2)
		equal(t, "repaired", []any{open(), u.fixed()}, "[ 4]")
		days(40)

		// Months later, somebody installs the last one again in its old version, and Wazuh does not say so. Each of the older
		// fixes has its turn once a week.
		for range 100 {
			time.Sleep(24*time.Hour - 15*time.Minute)
			ok(t, u.round())
		}
		equal(t, "months later", []any{open(), u.fixed()}, "[ 4]")
		u.x.SetProgram("001", "gone", "1.0")
		for range 9 {
			time.Sleep(24*time.Hour - 15*time.Minute)
			ok(t, u.round())
		}
		equal(t, "back after months", []any{open(), u.fixed()}, "[gone  3]")
	})
}

// A whole clean-up comes back. That is one daily message with a number, and not one for each finding.
func TestTheMessageAboutAllThatIsBack(t *testing.T) {
	defer func(d time.Duration) { triage.AwayFor = d }(triage.AwayFor)
	triage.AwayFor = 24 * time.Hour
	synctest.Test(t, func(t *testing.T) {
		u := newUpgraded(t)
		defer u.db.Close()
		u.scanner.(*scan.Wazuh).Memory = &programMemory{s: u.Server}
		sent := posts{}
		u.channels = notify.New(config.Mail{}, config.Webhook{URL: "https://chat.example.org/x", Format: "json"}, &http.Client{Transport: &sent}, nil)
		ok(t, u.round())
		(&person{t: t}).v1(u.Server, "PATCH /settings", object{"values": object{"notify": object{"enabled": true, "hour": 6, "dueDays": 7, "weekday": nil, "recipients": []object{}}}, "revision": 0}, 200)
		const many = 40
		record := func(i int) wazuhtest.Record {
			r := u.record("001", 100+i)
			r.Package, r.Version, r.Condition, r.Detected = fmt.Sprint("tool-", i), "1.0", "Package less than 2.0", time.Now().AddDate(-1, 0, 0) // long past due
			return r
		}
		var all []wazuhtest.Record
		for i := range 500 {
			u.x.SetProgram("001", fmt.Sprint("other-", i), "1")
		}
		for i := range many {
			all = append(all, record(i))
			u.x.SetProgram("001", all[i].Package, "1.0")
			u.x.Write(all[i], false)
		}
		days := func(n int) (messages []string) {
			t.Helper()
			sent.texts = nil
			for range n * 24 * 4 {
				ok(t, u.round())
				u.sendMessages(t.Context())
			}
			return sent.texts
		}
		days(3)
		for _, r := range all {
			u.x.SetProgram("001", r.Package, "")
			u.x.Delete(r.Key(), false)
		}
		triage.RemovalProves = true // an earlier version
		days(4)
		triage.RemovalProves = false
		equal(t, "closed", u.fixed(), many)
		for _, r := range all {
			u.x.SetProgram("001", r.Package, "1.0")
		}
		got := days(3)
		equal(t, "still closed", u.fixed(), 0)
		if len(got) > 3 {
			t.Errorf("%d messages in three days: %q", len(got), got)
		}
		about := 0
		for _, text := range got {
			if strings.Contains(text, fmt.Sprint(many)) {
				about++
			}
		}
		if about == 0 {
			t.Errorf("no message says that %d findings are open again: %q", many, got)
		}
	})
}

// posts collects what is sent to a chat.
type posts struct{ texts []string }

func (p *posts) RoundTrip(r *http.Request) (*http.Response, error) {
	text, _ := io.ReadAll(r.Body)
	p.texts = append(p.texts, string(text))
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
}
