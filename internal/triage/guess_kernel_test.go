package triage

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// An earlier version noted only the packages of other hosts. For a flaw of the kernel, a repaired one that runs is a proof
// nevertheless. It is none while nobody knows which one runs, nor when the CVE can be in another package too.
func TestAGuessedKernelIsProvenByTheOneThatRuns(t *testing.T) {
	flawed := func(name string) Flawed { return Flawed{Name: name, Fixed: "2"} }
	for _, c := range []struct {
		what     string
		packages []Flawed
		running  string
		fixed    bool
	}{
		{"the repaired kernel runs", []Flawed{flawed("kernel-core")}, "", true},
		{"nobody knows which one runs", []Flawed{flawed("kernel-core")}, WhyKernelSeen, false},
		{"the one before runs", []Flawed{flawed("kernel-core")}, WhyKernel, false},
		{"it can be in another package too", []Flawed{flawed("kernel-core"), flawed("app")}, "", false},
		{"it is no kernel", []Flawed{flawed("app")}, "", false},
	} {
		m := &Missing{Packages: c.packages, Guess: true}
		e := &Evidence{At: time.Now(), Thing: Yes, Looked: true, Running: map[string]string{}, Holds: func(_ *Flawed, now Present) (bool, bool) { return now.Version != "2", true },
			Packages: &report.Packages{Versions: map[string][]string{"kernel-core": {"2"}, "app": {"2"}}, Worth: report.Complete, All: true}}
		if c.running != "" {
			e.Running["kernel-core"] = c.running
		}
		if got := judge(m, e); (got.Word == FateFixed) != c.fixed {
			t.Errorf("%s: fate %d, %s", c.what, got.Word, got.Why)
		}
	}
}
