package triage

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// What nobody has changed is worked out once, however often it is asked. What nobody has needed for a day is forgotten.
func TestVerdictsAreRemembered(t *testing.T) {
	worked := 0
	beforeVerdict = func(*Pending) { worked++ }
	defer func() { beforeVerdict = nil }()
	b := NewBuilder()
	var missing []*Pending
	lists := map[string]map[string][]string{}
	for n := range 10 {
		id := fmt.Sprintf("%03d", n)
		b.Add(&Host{ID: id + "@h", Name: "h", OS: "Debian 12"}, &Record{CVE: "CVE-9", Severity: "High", Package: "other", Version: "1"})
		lists[id] = map[string][]string{"p": {"1.0"}}
		missing = append(missing, &Pending{Change: Change{CVE: "CVE-1", Host: id + "@h"}, Programs: []Program{{Name: "p", Condition: "Package less than 1.3", Versions: "1.0"}}})
	}
	inv, v := b.Finish(time.Now()), &Verdicts{}
	ask := func(what string, installed map[string]map[string][]string, verdict Verdict, want int) {
		t.Helper()
		worked = 0
		StillThereAs(slices.Values(missing), inv, func(_, _ []string) map[string]map[string][]string { return installed }, v, func(p *Pending, got Verdict, left Left) {
			if got != verdict || got == There && (left.Name != "p" || left.Version != "1.0") {
				t.Errorf("%s: %s is %v with %+v", what, p.Host, got, left)
			}
		})
		if worked != want {
			t.Errorf("%s: %d worked out instead of %d", what, worked, want)
		}
	}
	ask("the first time", lists, There, 1) // all of them are equal
	ask("again", lists, There, 0)
	ask("no one was asked", map[string]map[string][]string{}, Unasked, 10) // that costs nothing
	ask("again after that", lists, There, 0)
	if len(v.known) != 1 || len(v.shared) != 1 {
		t.Errorf("%d are remembered, with %d answers", len(v.known), len(v.shared))
	}
	for key, x := range v.known {
		x.used -= int32(forgetAfter/time.Minute) + 1
		v.known[key] = x
	}
	ask("and nobody again", map[string]map[string][]string{}, Unasked, 10)
	if len(v.known)+len(v.shared) != 0 {
		t.Errorf("%d are still remembered, with %d answers", len(v.known), len(v.shared))
	}
}

// Two findings of one host that differ only in the CVE, or only in the program that was seen before.
func TestVerdictsAreNotMixedUp(t *testing.T) {
	b := NewBuilder()
	b.Add(&Host{ID: "001@h", Name: "h", OS: "Red Hat Enterprise Linux 9.4", Agent: &Agent{}}, &Record{CVE: "CVE-9", Severity: "High", Package: "other", Version: "1"})
	inv, v := b.Finish(time.Now()), &Verdicts{}
	lists := map[string]map[string][]string{"001": {"kernel-core": {"5.14.0-427.13.1.el9_4"}, "kernel": {"5.14.0-427.13.1.el9_4"}, "a": {"1.4-1"}, "b": {"1.4-1"}}}
	kernel := []Program{{Name: "kernel", Versions: "5.14.0-427.13.1.el9_4"}}
	two := []Program{{Name: "a", Versions: "1.0-1"}, {Name: "b", Versions: "1.0-1"}} // no limit is known: an earlier look says which one it saw
	missing := []*Pending{
		{Change: Change{CVE: "CVE-2024-0340", Host: "001@h"}, Programs: kernel},
		{Change: Change{CVE: "CVE-1", Host: "001@h"}, Programs: kernel},
		{Change: Change{CVE: "CVE-1", Host: "001@h"}, Programs: two, Program: "a", Version: "1.4-1"},
		{Change: Change{CVE: "CVE-1", Host: "001@h"}, Programs: two, Program: "b", Version: "1.4-1"},
	}
	ask := func(v *Verdicts) (out []string) {
		StillThereAs(slices.Values(missing), inv, func(_, _ []string) map[string]map[string][]string { return lists }, v, func(p *Pending, got Verdict, left Left) {
			out = append(out, fmt.Sprint(got, left.Name, left.Version, left.Limit))
		})
		return
	}
	want := ask(nil)
	if want[0] == want[1] || want[2] == want[3] {
		t.Fatalf("these say the same: %q", want)
	}
	for range 2 {
		if got := ask(v); !slices.Equal(got, want) {
			t.Errorf("remembered %q, worked out %q", got, want)
		}
	}
}

// Whoever gets the names of the missing programs sorts and shortens them, see Missed. What is remembered stays as it was.
func TestVerdictsBelongToNobody(t *testing.T) {
	b := NewBuilder()
	b.Add(&Host{ID: "001@h", Name: "h", OS: "Debian 12"}, &Record{CVE: "CVE-9", Severity: "High", Package: "other", Version: "1"})
	inv, v := b.Finish(time.Now()), &Verdicts{}
	p := &Pending{Change: Change{CVE: "CVE-1", Host: "001@h"}, Shown: true, Programs: []Program{{Name: "b-1.0.0", Condition: "Package less than 1.3", Versions: "1.0"}, {Name: "a-1.0.0", Condition: "Package less than 1.3", Versions: "1.0"}}} // each has its version in the name
	for look := range 3 {
		StillThereAs(slices.Values([]*Pending{p}), inv, func(_, _ []string) map[string]map[string][]string {
			return map[string]map[string][]string{"001": {"other": {"1"}, "a-1.3.0": {"1.3"}, "b-1.3.0": {"1.3"}}}
		}, v, func(_ *Pending, got Verdict, left Left) {
			slices.Sort(left.Missing)
			if got != Gone || !slices.Equal(left.Missing, []string{"a-1.0.0", "b-1.0.0"}) || left.Proof == nil || !left.Proof.At.Equal(inv.Updated) {
				t.Errorf("look %d: %v %+v", look, got, left)
				return
			}
			left.Missing[0], left.Proof.At = "z", time.Time{}
		})
	}
}
