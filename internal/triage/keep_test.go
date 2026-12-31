package triage

import (
	"testing"
	"time"
)

// The scanner writes the records of a host again one after the other, and the one with the highest score can be the last.
// Until the host is read completely, a finding is not shown lower and does not count as back. Then a new rating counts.
func TestNothingGetsLowerWhileAHostIsWrittenAgain(t *testing.T) {
	const os = "Ubuntu 22.04.4 LTS"
	at := time.Now()
	fleet := func(severity Level, score float64) *Inventory {
		b := NewBuilder()
		for _, id := range []string{"001@a", "002@b"} {
			add(t, b, Host{ID: id, Name: id[4:], OS: os}, Record{CVE: "X", Package: "curl", Version: "1", Condition: "Package less than 2", Severity: severity, Score: &score, Seen: at.AddDate(0, 0, -1)})
		}
		return b.Finish(at)
	}
	before := fleet("Critical", 9.8)
	h := &before.Hosts[before.Host("001@a")]
	for what, now := range map[string]*Inventory{"score": fleet("Critical", 9.1), "severity": fleet("Medium", 5), "same": fleet("Critical", 9.8)} {
		n := now.Host("001@a")
		is, was := now.Code[now.Finding(0, n)], before.Code[before.Finding(0, before.Host("001@a"))]
		p := Pending{Change: Change{CVE: "X", Host: "001@a", Severity: int(was >> 7), Day: at.UTC().Format(time.DateOnly), Days: 9}, Code: was, Since: at.Add(-72 * time.Hour), Kept: at, Family: OSFamily(os), Programs: before.ProgramsOf("X", h)}
		check := func(when string, want uint16, back bool) {
			t.Helper()
			returned, confirmed := Settle([]Pending{p}, now, 0)
			shown := now.Keep([]Pending{p})
			if got := shown.Code[shown.Finding(0, n)]; got != want || (len(returned) == 1) != back || len(confirmed) > 0 {
				t.Errorf("%s, %s: shown with %x, not %x; back %v, repaired %v", what, when, got, want, len(returned) == 1, len(confirmed) > 0)
			}
			if other := now.Host("002@b"); shown.Code[shown.Finding(0, other)] != now.Code[now.Finding(0, other)] || shown.Count() != 2 {
				t.Errorf("%s, %s: the other host changed too", what, when)
			}
		}
		reading := &Reading{Added: true}
		now.Watch = &Watch{Agents: map[string]*Reading{"001": reading}}
		check("read in part", was, is == was)
		reading.Added = false
		check("read completely", is, true)
		now.Hosts[n].HeldSince = at.UTC().Format(timeText)
		check("held", was, is == was)
		now.Hosts[n].HeldSince, now.Watch = "", nil
		check("only complete reads", is, true)
	}
}
