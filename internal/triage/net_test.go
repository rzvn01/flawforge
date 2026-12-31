package triage

import (
	"testing"

	"github.com/rzvn01/flawforge/internal/report"
)

// A mistake of the program costs one finding its verdict and nothing else. It is never a repair, and it does not count as a
// look that found nothing.
func TestAVerdictThatFails(t *testing.T) {
	missing := &Missing{CVE: "CVE-2027-0001", Packages: []Flawed{{Name: "curl", Version: "1", Fixed: "2"}}}
	evidence := func(holds func(*Flawed, Present) (bool, bool)) *Evidence {
		return &Evidence{By: Wazuh, Thing: Yes, Looked: true, Release: Yes, Order: Dpkg, Holds: holds,
			Packages: &report.Packages{Versions: map[string][]string{"curl": {"2"}}, Worth: report.Complete, All: true}}
	}
	if got := Judge(missing, evidence(func(*Flawed, Present) (bool, bool) { return false, true })); got.Word != FateFixed || got.Failed {
		t.Fatalf("the example is no repair, so it shows nothing: %+v", got)
	}
	for range 2 {
		if got := Judge(missing, evidence(func(*Flawed, Present) (bool, bool) { panic("a name like no other") })); got.Word != FateOpen || got.Why != WhyUnclear || !got.Failed {
			t.Errorf("%+v", got)
		}
	}
}
