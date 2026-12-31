package triage

import (
	"testing"
	"time"
)

// A Critical finding of curl waits for its proof. Now its host reports curl with the CVE as Medium, and so does another one.
// But Wazuh changed something on the host that was not read yet, so what is read about it is not the newest. Until the host is
// read completely, its finding must not get lower, and it must go on waiting. After that, the CVE was rated anew.
func TestNothingGetsLowerOnAHostThatChangedSinceItWasRead(t *testing.T) {
	const os = "Ubuntu 22.04.4 LTS"
	at := time.Now()
	record := func(pkg string, severity Level) Record {
		return Record{CVE: "X", Package: pkg, Version: "1", Condition: "Package less than 2", Severity: severity, Seen: at.AddDate(0, 0, -3)}
	}
	a, c := Host{ID: "001@a", Name: "a", OS: os}, Host{ID: "002@b", Name: "b", OS: os}
	b := NewBuilder()
	add(t, b, a, record("curl", "Critical"))
	before := b.Finish(at)
	b = NewBuilder()
	add(t, b, a, record("curl", "Medium"))
	add(t, b, c, record("curl", "Medium"))
	now := b.Finish(at)

	h := &before.Hosts[before.Host("001@a")]
	code := before.Code[before.Finding(before.CVE("X"), h.N)]
	p := Pending{Change: Change{CVE: "X", Host: "001@a", Severity: int(code >> 7), Day: at.UTC().Format(time.DateOnly), Days: 3}, Code: code, Since: at.Add(-72 * time.Hour), Family: OSFamily(os), Packages: []string{"curl"}, Programs: before.ProgramsOf("X", h)}

	read := &Reading{Data: Mark{N: 1, Max: 1, Sum: 1}, Look: Mark{N: 1, Max: 2, Sum: 2}, At: at.Unix()} // changed, nothing added
	now.Watch = &Watch{Agents: map[string]*Reading{"001": read}}
	check := func(when string, want uint16, back int) {
		t.Helper()
		shown := now.Keep([]Pending{p})
		returned, _ := Settle([]Pending{p}, now, 0)
		if got := shown.Code[shown.Finding(shown.CVE("X"), shown.Host("001@a"))]; got != want || len(returned) != back {
			t.Errorf("%s: shown with %x instead of %x; %d back instead of %d", when, got, want, len(returned), back)
		}
	}
	check("changed since it was read", code, 0)
	read.Data = read.Look
	n := now.Host("001@a")
	check("read completely", now.Code[now.Finding(now.CVE("X"), n)], 1)
}
