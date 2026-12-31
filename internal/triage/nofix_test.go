package triage

import "testing"

// A version of any scanner is worth more than the reason of another one, and of two reasons the later one counts.
func TestReasonsOfSeveralReports(t *testing.T) {
	learn := func(flaws ...Flaw) Condition {
		c := &CVE{ID: "CVE-1", Pkg: "tar"}
		for i := range flaws {
			flaws[i].CVE, flaws[i].Pkg = c.ID, c.Pkg
			c.learn(&flaws[i], "Debian 12", uint8(2<<i), true, map[string]map[place]int{})
		}
		return c.Conditions[0]
	}
	for _, x := range []struct {
		flaws []Flaw
		noFix NoFix
		text  string
	}{
		{[]Flaw{{NoFix: Deferred}}, Deferred, ""},
		{[]Flaw{{NoFix: WillNotFix}, {NoFix: NotYet}}, WillNotFix, ""},
		{[]Flaw{{NoFix: WillNotFix}, {Installed: "1", Fixed: "2"}}, Unexplained, "Package less than 2"},
		{[]Flaw{{Installed: "1", Fixed: "2"}, {NoFix: WillNotFix}}, Unexplained, "Package less than 2"},
	} {
		if c := learn(x.flaws...); c.NoFix != x.noFix || c.Text != x.text {
			t.Errorf("%+v: %v %q", x.flaws, c.NoFix, c.Text)
		}
	}
	for i, word := range NoFixes {
		if NoFixOf(word) != NoFix(i) || NoFix(i).String() != word {
			t.Errorf("%s is not read back", word)
		}
	}
	if NoFixOf("anything") != Unexplained {
		t.Error("an unknown word explains nothing")
	}
}
