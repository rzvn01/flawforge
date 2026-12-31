package triage

import "testing"

func TestWithout(t *testing.T) {
	inv := read(t, now, "a active CVE-1 CVE-2", "b active CVE-1")
	if got := inv.Without([]Change{{CVE: "CVE-2", Host: "a"}, {CVE: "CVE-1", Host: "b"}, {CVE: "CVE-9", Host: "a"}, {CVE: "CVE-1", Host: "x"}}); got.Count() != 1 || got.CVE("CVE-2") >= 0 || got.Finding(got.CVE("CVE-1"), got.Host("a")) != 0 || len(got.Hosts) != 2 || inv.Count() != 3 {
		t.Errorf("%d findings, %d of the original", got.Count(), inv.Count())
	}
	if inv.Without(nil) != inv {
		t.Error("nothing to leave out")
	}
}
