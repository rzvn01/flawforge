package upgrade

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
)

// On Windows, a program that is missing in the list is no proof of a repair. A newer version is one. Under
// another name it can stand beside the old one, so then the old one has to be missing for FIX_CONFIRM_HOURS as well.
// Some of it happens before the update, some at the same time, and some later.
func TestMissingProgramsOfWindows(t *testing.T) {
	each(t, func(t *testing.T, version string) {
		if !clocked(this) || !clocked(version) {
			t.Skip("no build of both whose clock can be set")
		}
		for _, hours := range []string{"24", "720"} {
			t.Run(hours+" hours", func(t *testing.T) {
				t.Parallel()
				missingOnWindows(t, version, hours)
			})
		}
	})
}

func missingOnWindows(t *testing.T, version, hours string) {
	const day = 24 * time.Hour
	const java, kit, zip = "Java 8 Update 401 (64-bit)", "Java(TM) SE Development Kit 17.0.10 (64-bit)", "7-Zip 23.01 (x64)"
	type host struct {
		name, os            string
		program, had, limit string
		day                 float64 // when it changes
		then, now           string  // the program that is there afterwards, and its version; none when it is only removed
		want                string  // two days after everything has changed; "" when it is only written down
	}
	late := map[bool]string{true: "closed", false: ""}[hours == "24"] // with 720 hours it is too early
	hosts := []host{
		// Another host still has the CVE, which says which program it is about.
		{"removed-long-before", oldWindows, "Example App", "1.0", "9.0", 1.25, "", "", "open"},
		{"updated-long-before", oldWindows, "Example App", "1.0", "9.0", 1.25, "Example App", "9.1", "closed"},
		{"7-zip-long-before", oldWindows, zip, "23.01", "24.07", 1.25, "7-Zip 24.09 (x64)", "24.09", late},
		{"java-kit-long-before", oldWindows, kit, "17.0.10.0", "17.0.11", 1.25, "Java(TM) SE Development Kit 17.0.12 (64-bit)", "17.0.12.0", late},
		{"java-not-far-enough-long-before", oldWindows, java, "8.0.4010.10", "8.0.4300.0", 1.25, "Java 8 Update 421 (64-bit)", "8.0.4210.9", "open"},
		{"linux-removed-long-before", "Ubuntu 22.04", "example-app", "1.0", "9.0", 1.25, "", "", "open"},
		{"removed-at-the-update", oldWindows, "Example App", "1.0", "9.0", 2.75, "", "", "open"},
		{"removed", oldWindows, "Example App", "1.0", "9.0", 4, "", "", "open"},
		{"removed-and-marked", oldWindows, "Example App", "1.0", "9.0", 4, "", "", "closed"},
		{"updated", oldWindows, "Example App", "1.0", "9.0", 4, "Example App", "9.1", "closed"},
		{"java-kit-new-name", oldWindows, kit, "17.0.10.0", "17.0.11", 4, "Java(TM) SE Development Kit 17.0.12 (64-bit)", "17.0.12.0", late},
		{"java-kit-beside-the-old-one", oldWindows, kit, "17.0.10.0", "17.0.11", 100, "", "", "open"},
		// The name counts in another way than the version (8.0.431 and 8.0.4310), so nobody can tell, and it stays open.
		{"java-8-new-name", oldWindows, java, "8.0.4010.10", "8.0.4300.0", 4, "Java 8 Update 431 (64-bit)", "8.0.4310.10", "open"},
		{"java-not-far-enough", oldWindows, java, "8.0.4010.10", "8.0.4300.0", 4, "Java 8 Update 421 (64-bit)", "8.0.4210.9", "open"},
		{"7-zip-new-name", oldWindows, zip, "23.01", "24.07", 4, "7-Zip 24.09 (x64)", "24.09", late},
		{"7-zip-at-the-update", oldWindows, zip, "23.01", "24.07", 2.75, "7-Zip 24.09 (x64)", "24.09", late},
		{"linux-removed", "Ubuntu 22.04", "example-app", "1.0", "9.0", 4, "", "", "open"},
		{"as-before", oldWindows, "Example App", "1.0", "9.0", 4, "Example App", "1.0", "open"},
	}
	s := newSite(t)
	s.makeClock()
	s.rounds = true
	s.env["LISTEN_MINUTES"], s.env["FIX_CONFIRM_HOURS"] = "15", hours
	id := func(i int) string { return fmt.Sprint(700+i) + "@" + hosts[i].name }
	key := func(i int) string { return fmt.Sprint("CVE-2026-", 2000+i, " ", id(i)) }
	record := func(i int) wazuhtest.Record {
		h := hosts[i]
		return wazuhtest.Record{Agent: fmt.Sprint(700 + i), Name: h.name, OS: h.os, Package: h.program, Version: h.had, Condition: "Package less than " + h.limit, CVE: fmt.Sprint("CVE-2026-", 2000+i), Severity: "High", Score: 7.5, Type: map[bool]string{true: "win", false: "deb"}[h.os == oldWindows], Detected: time.Now().AddDate(0, 0, -20)}
	}
	for i, h := range hosts {
		for n := range 25 {
			more := record(i)
			more.CVE, more.Package, more.Version, more.Condition = fmt.Sprint("CVE-2026-", 3000+n), fmt.Sprintf("part-%02d", n), "1", ""
			s.wazuh.SetProgram(more.Agent, more.Package, "1")
			s.wazuh.Write(more, false)
		}
		s.wazuh.SetProgram(record(i).Agent, h.program, h.had)
		s.wazuh.Write(record(i), false)
		other := record(i)
		if other.Agent, other.Name = "790", "witness-windows"; h.os != oldWindows {
			other.Agent, other.Name = "791", "witness-linux"
		}
		s.wazuh.SetProgram(other.Agent, h.program, h.had)
		s.wazuh.Write(other, false)
	}
	beside := slices.IndexFunc(hosts, func(h host) bool { return h.name == "java-kit-beside-the-old-one" })
	ada := &person{t: t, name: "ada"}
	last := time.Duration(-1)
	look := func(v string, at time.Duration, more func(p *program)) {
		t.Helper()
		for i, h := range hosts { // what happened since the look before
			if when := time.Duration(h.day * float64(day)); when > last && when <= at {
				if h.then != h.program {
					s.wazuh.SetProgram(record(i).Agent, h.program, "")
				}
				if h.then != "" {
					s.wazuh.SetProgram(record(i).Agent, h.then, h.now)
				}
				r := record(i)
				s.wazuh.Delete(r.Key(), false)
			}
		}
		if at >= 4*day {
			r := record(beside)
			s.wazuh.SetProgram(r.Agent, "Java(TM) SE Development Kit 17.0.12 (64-bit)", "17.0.12.0")
			s.wazuh.Delete(r.Key(), false)
		}
		last = at
		s.setClock(at)
		for i, h := range hosts {
			s.agent(wazuhtest.Agent{ID: record(i).Agent, Name: h.name, OS: h.os, Status: "active", Seen: time.Now().Add(at)})
		}
		s.agent(wazuhtest.Agent{ID: "790", Name: "witness-windows", OS: oldWindows, Status: "active", Seen: time.Now().Add(at)})
		s.agent(wazuhtest.Agent{ID: "791", Name: "witness-linux", OS: "Ubuntu 22.04", Status: "active", Seen: time.Now().Add(at)})
		p := s.start(v)
		for range 500 {
			var new bool
			if err := s.db.QueryRow(t.Context(), "SELECT GREATEST((to_jsonb(c)->>'checked')::timestamptz, created) > pg_catalog.now() + $1 * interval '1 second' - interval '90 seconds' FROM triage_cache c", int64(at/time.Second)).Scan(&new); err == nil && new {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(500 * time.Millisecond)
		if more != nil {
			if ada.cookie == "" || !ada.signedIn(p) {
				ada.cookie = ""
				ada.signIn(p, laterPassword)
			}
			more(p)
		}
		complains(p)
		p.stop()
	}
	is := func(now *picture, i int) string {
		f, there := now.findings[key(i)]
		if there && slices.Contains(open, f.State) {
			return "open"
		}
		return "closed"
	}
	// show writes down how all of them are, and what the history says about them.
	show := func(p *program, when string) *picture {
		now, changes := ada.look(p), s.stored()["triage_changes"]
		for i, h := range hosts {
			var history []string
			for _, c := range sorted(changes) {
				if row := changes[c]; fmt.Sprint(row["cve"], " ", row["host"]) == key(i) {
					history = append(history, fmt.Sprint(row["kind"], " ", row["day"]))
				}
			}
			t.Logf("%s, %s: %s %v; history %v", when, h.name, is(now, i), now.findings[key(i)], history)
		}
		return now
	}
	expect := func(now *picture, when string) {
		t.Helper()
		for i, h := range hosts {
			if got := is(now, i); h.want != "" && got != h.want {
				t.Errorf("%s: %s is %s, and should be %s (%v), stored: %s", when, h.name, got, h.want, now.findings[key(i)], mustJSON(s.stored()["triage_pending"][key(i)]))
			}
		}
	}

	look(version, 0, nil)
	p := s.start(version)
	ada.signIn(p, firstPassword)
	ada.call(p, "PUT", "/api/v1/me/password", object{"current": firstPassword, "next": laterPassword})
	ada.cookie = ""
	p.stop()
	const step = 6 * time.Hour
	at := step
	for ; at < 3*day; at += step {
		look(version, at, nil)
	}
	look(version, at-step+time.Hour, func(p *program) { show(p, "before the update, with "+version) })
	look(this, at, func(p *program) { show(p, "at the first look after the update") })
	for at += step; at < 7*day; at += step {
		look(this, at, nil)
	}
	look(this, at, func(p *program) {
		show(p, "before the mark")
		marked := slices.IndexFunc(hosts, func(h host) bool { return h.name == "removed-and-marked" })
		if now := ada.look(p); is(now, marked) == "open" {
			in := object{"list": "state=open&unreported=true&q=" + strings.Fields(key(marked))[0], "owner": "g-ot", "reason": "It was removed", "revision": ada.revision(p)}
			status, data := ada.do(p, "POST", "/api/v1/decisions/unreported/preview", "application/json", mustJSON(in))
			var seen object
			json.Unmarshal(data, &seen)
			if seen["stillThere"] != nil {
				t.Errorf("the preview says that a removed program is still there: %.300s", data)
			}
			in["fingerprint"] = seen["fingerprint"]
			if status, data = ada.do(p, "POST", "/api/v1/decisions/unreported", "application/json", mustJSON(in)); status/100 != 2 {
				t.Errorf("a removed program cannot be marked: %d %.300s", status, data)
			}
		}
	})
	for at += step; at < 9*day; at += step {
		look(this, at, nil)
	}
	look(this, at, func(p *program) { expect(show(p, "two days after the mark"), "two days after the mark") })
	for at += step; at < 12*day; at += step {
		look(this, at, nil)
	}
	look(this, at, func(p *program) { expect(show(p, "at the end"), "at the end") })
}
