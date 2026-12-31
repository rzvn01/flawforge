package upgrade

import (
	"slices"
	"strings"
	"testing"
)

// each runs a test for every version of which somebody can have the data.
func each(t *testing.T, test func(t *testing.T, version string)) {
	for _, v := range versions(t) {
		t.Run(v, func(t *testing.T) {
			t.Parallel()
			test(t, v)
		})
	}
}

// says logs a list, or reports it as a fault.
func says(t *testing.T, fault bool, what string, list []string) {
	t.Helper()
	if len(list) == 0 {
		return
	}
	text := what + ":\n  " + strings.Join(list[:min(len(list), 100)], "\n  ")
	if fault {
		t.Error(text)
	} else {
		t.Log(text)
	}
}

// complains reports the errors in the log of a program, and shows the warnings.
func complains(p *program) {
	p.t.Helper()
	errors, warnings := p.complaints()
	says(p.t, true, p.version+" reports errors", errors)
	says(p.t, false, p.version+" warns", warnings)
}

// The data that an earlier version has made is there after the update, and every page shows the same. Then everybody works on.
func TestUpdate(t *testing.T) {
	each(t, func(t *testing.T, version string) { update(t, version, false) })
}

// The same with rounds that read only what changed.
func TestUpdateWithRounds(t *testing.T) {
	each(t, func(t *testing.T, version string) { update(t, version, true) })
}

func update(t *testing.T, version string, rounds bool) {
	s := newSite(t)
	s.rounds = rounds
	all := madeBy(s, version)
	ada, bob := all.ada, all.bob
	p := s.start(version)
	first, had := ada.look(p), s.stored()
	p.stop()
	t.Logf("made by %s: %s", version, had.counts())

	p = s.start(this)
	t.Logf("%s is ready after %v", this, p.ready)
	if !ada.signedIn(p) || !bob.signedIn(p) {
		t.Fatal("the sessions ended")
	}
	if n := status(all.script, p, "/api/v1/summary"); n != 200 {
		t.Errorf("the token answers %d", n)
	}
	now := ada.look(p)
	gone, changed := had.converted().compare(s.stored())
	says(t, true, "lost in the database", gone)
	says(t, true, "changed in the database", changed)
	closed, other := first.against(now)
	says(t, true, "closed or later without anybody", closed)
	says(t, true, "different on the pages", other)

	// People work, and Wazuh is read.
	bob.decide(p, object{"cve": cve(25), "scope": "all", "value": "*", "state": "risk-accepted", "expires": inDays(33), "reason": "Decided after the update"})
	all.comment(p, bob, cve(1), "Written after the update")
	all.token(p, "made after the update", "")
	all.settings(p, object{"defaultExpiryDays": 25})
	complains(p)
	p.stop()
	s.patch(6, 3)
	repaired := append(s.goesOn(this, 0), cve(6)+" "+hostID(3), cve(23)+" "+hostID(0)) // the last one was repaired before the update
	for range map[bool]int{false: 3, true: 5}[rounds] {
		s.nextDay(this).stop()
	}
	p = s.nextDay(this) // now what is gone counts
	after := ada.look(p)
	closed, other = now.against(after, repaired...)
	says(t, !rounds || quick(this), "after days of work, closed or later without anybody", slices.DeleteFunc(closed, func(line string) bool { return strings.HasPrefix(line, cve(25)+" ") }))
	says(t, false, "after days of work, different on the pages", other)
	complains(p)
	p.stop()
	t.Logf("in the end: %s", s.stored().counts())
}
