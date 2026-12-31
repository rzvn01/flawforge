package triage

import (
	"testing"
	"time"
)

// A High finding of one package waits for its proof. Then the same CVE is reported on the same host for another package, as
// Medium. That says nothing about the first package: the finding stays High and goes on waiting, until its own package is
// repaired. Only then what is reported today counts.
func TestALowerFindingDoesNotEndAHigherOneThatWaits(t *testing.T) {
	const os = "Ubuntu 22.04.4 LTS"
	at := time.Now()
	high, medium := 9.0, 5.0
	fleet := func(packages ...string) *Inventory {
		b := NewBuilder()
		if err := b.AddHost(&Host{ID: "001@a", Name: "a", OS: os, Agent: &Agent{Status: "active"}}); err != nil {
			t.Fatal(err)
		}
		add(t, b, Host{ID: "002@b", Name: "b", OS: os}, Record{CVE: "Z", Package: "other", Version: "1", Condition: "Package less than 2"})
		for _, name := range packages {
			r := Record{CVE: "X", Package: name, Version: "1", Condition: "Package less than 2", Severity: "Medium", Score: &medium, Seen: at.AddDate(0, 0, -3)}
			if name == "curl" {
				r.Severity, r.Score, r.Seen = "High", &high, at.AddDate(0, 0, -30)
			}
			add(t, b, Host{ID: "001@a", Name: "a", OS: os}, r)
		}
		return b.Finish(at)
	}
	before := fleet("curl")
	h := &before.Hosts[before.Host("001@a")]
	code := before.Code[before.Finding(before.CVE("X"), h.N)]
	p := Pending{Change: Change{CVE: "X", Host: "001@a", Severity: 3, Day: at.UTC().Format(time.DateOnly), Days: 30}, Code: code, Since: at.Add(-72 * time.Hour), Kept: at, Family: OSFamily(os), Programs: before.ProgramsOf("X", h)}

	now := fleet("wget")
	shown := now.Keep([]Pending{p})
	f := shown.Finding(shown.CVE("X"), shown.Host("001@a"))
	if f < 0 || shown.Code[f] != code {
		t.Fatalf("shown as %#x instead of %#x", shown.Code[f], code)
	}
	if first := int(shown.Seen[f]); first != p.First() {
		t.Errorf("first day %d instead of %d", first, p.First())
	}
	if shown.Count() != now.Count() {
		t.Errorf("%d findings instead of %d: it is one finding", shown.Count(), now.Count())
	}
	if w := shown.Base().Finding(shown.Base().CVE("X"), shown.Host("001@a")); shown.Base().Code[w] == code {
		t.Error("what Wazuh reports has changed")
	}
	if back, _ := Settle([]Pending{p}, now, 0); len(back) != 0 {
		t.Error("it does not wait any more, although nothing shows a repair of curl")
	}
	// Reported again itself, or something as severe: then it is back.
	for _, name := range []string{"curl"} { // High again
		if back, _ := Settle([]Pending{p}, fleet(name, "wget"), 0); len(back) != 1 {
			t.Error("it is reported again:", name)
		}
	}
	// Repaired: the higher one goes, and that is no fix of the CVE on this host, because the other package still has it.
	if _, sure := Settle([]Pending{p}, now, 0); len(sure) != 1 {
		t.Error("nobody asks whether it is repaired")
	}
}

// A CVE is rated anew: the same package comes back with a lower severity. Then nothing waits any more, or else the finding
// would keep the old severity for ever.
func TestAFindingThatIsRatedAnew(t *testing.T) {
	const os, other = "Ubuntu 22.04.4 LTS", "Red Hat Enterprise Linux 9.4 (Plow)"
	at := time.Now()
	type on struct{ host, os, pkg, severity string }
	fleet := func(list ...on) *Inventory {
		b := NewBuilder()
		for _, x := range list {
			add(t, b, Host{ID: x.host, Name: x.host[4:], OS: x.os}, Record{CVE: "X", Package: x.pkg, Version: "1", Condition: "Package less than 2", Severity: Level(x.severity), Seen: at.AddDate(0, 0, -3)})
		}
		return b.Finish(at)
	}
	mine := func(pkg, severity string) on { return on{"001@a", os, pkg, severity} }
	for what, c := range map[string]struct {
		before, now []on
		back        bool
	}{
		"the same package, lower":                           {[]on{mine("curl", "High")}, []on{mine("curl", "Low")}, true},
		"another package, lower":                            {[]on{mine("curl", "High")}, []on{mine("wget", "Low")}, false},
		"another one, and this one elsewhere still as high": {[]on{mine("curl", "High")}, []on{mine("wget", "Low"), {"002@b", os, "curl", "High"}}, false},
		"it can be either, and one is still as high":        {[]on{mine("curl", "High"), {"002@b", os, "wget", "High"}}, []on{mine("wget", "Low"), {"002@b", os, "curl", "High"}}, false},
		"lower for all":                                     {[]on{mine("curl", "High"), {"002@b", os, "curl", "High"}}, []on{mine("curl", "Low"), {"002@b", os, "curl", "Low"}}, true},
		"still as high only on another system":              {[]on{mine("curl", "High")}, []on{mine("curl", "Low"), {"002@b", other, "curl", "High"}}, true},
		"lower, and another package is new elsewhere":       {[]on{mine("curl", "High")}, []on{mine("curl", "Low"), {"002@b", os, "wget", "Low"}}, true},
		"as high as before":                                 {[]on{mine("curl", "High")}, []on{mine("wget", "High")}, true},
		"another package, and this one lower elsewhere":     {[]on{mine("curl", "High")}, []on{mine("wget", "Low"), {"002@b", os, "curl", "Low"}}, false},
		"it can be either, and both are lower elsewhere":    {[]on{mine("curl", "High"), {"002@b", os, "wget", "High"}}, []on{mine("wget", "Low"), {"002@b", os, "curl", "Low"}}, false},
	} {
		before, now := fleet(c.before...), fleet(c.now...)
		h := &before.Hosts[before.Host("001@a")]
		p := Pending{Change: Change{CVE: "X", Host: "001@a", Severity: 3, Day: at.UTC().Format(time.DateOnly)}, Code: 3 << 7, Since: at.Add(-72 * time.Hour), Kept: at, Family: OSFamily(os), Programs: before.ProgramsOf("X", h)}
		for _, p.Packages = range [][]string{nil, {"curl"}} {
			if back, _ := Settle([]Pending{p}, now, 0); (len(back) == 1) != c.back {
				t.Errorf("%s, noted %v: back %v, want %v", what, p.Packages, len(back) == 1, c.back)
			}
			shown := now.Keep([]Pending{p})
			if high := shown.Code[shown.Finding(shown.CVE("X"), shown.Host("001@a"))]>>7 == 3; high != (!c.back || now.Code[now.Finding(0, now.Host("001@a"))]>>7 == 3) {
				t.Errorf("%s, noted %v: shown as high %v", what, p.Packages, high)
			}
		}
	}
}
