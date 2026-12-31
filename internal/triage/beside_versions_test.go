package triage

import (
	"fmt"
	"testing"
	"time"
)

func TestSideName(t *testing.T) {
	for _, x := range []struct {
		windows   bool
		name, out string
	}{
		{false, "requests", "requests"},
		{false, "linux-image-6.1.0-18-amd64", ""},
		{false, "kernel-core", ""},
		{false, "gpg-pubkey", ""},
		{true, "Example Tool 1.0.0", "example tool #"},
		{true, "Example Tool 9.0.0", "example tool #"},
	} {
		if got := sideName(x.windows, x.name); got != x.out {
			t.Errorf("WRONG: %s: %q", x.name, got)
		}
	}
}

// What is noted stays for some weeks, and there is a limit for each host and for all.
func TestSideBySideIsBounded(t *testing.T) {
	now := time.Unix(2e9, 0)
	inv := &Inventory{}
	f := NewFitting(inv)
	before := map[string][]SideBySide{}
	for a := range 1100 {
		for p := range mostSides + 10 {
			agent := fmt.Sprint(a)
			before[agent] = append(before[agent], SideBySide{Name: fmt.Sprint(p), N: 2, Seen: now.Unix() - 100, At: now.Unix() - 100})
		}
	}
	total := 0
	for agent, list := range f.beside(before, now) {
		if len(list) > mostSides {
			t.Fatal("WRONG: of a host", agent, len(list))
		}
		total += len(list)
	}
	if total != allSides {
		t.Fatal("WRONG: of all", total)
	}
	if out := f.beside(before, now.Add(sideKept)); len(out) != 0 {
		t.Fatal("WRONG: nothing is forgotten", len(out))
	}
}
