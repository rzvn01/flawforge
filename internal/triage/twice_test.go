package triage

import (
	"slices"
	"testing"
	"time"
)

// The limits of a program are the same on every Windows, so a finding that waits can have the words of several releases for
// one package. They become one condition, whichever of them comes first, and a known version is not lost.
func TestAPackageHasOneConditionForASystem(t *testing.T) {
	const known, unknown = "Package less than 8", "Package default status"
	for _, texts := range [][2]string{{known, unknown}, {unknown, known}} {
		for _, reported := range []bool{false, true} { // whether another host still has the CVE, in another package
			b := NewBuilder()
			for i, os := range []string{"Microsoft Windows Server 2019 10.0.17763.1", "Microsoft Windows Server 2022 10.0.20348.1"} {
				add(t, b, Host{ID: os, Name: os, OS: os}, Record{CVE: "X", Package: "curl", Version: string(rune('6' + i)), Condition: texts[i]})
			}
			host := Host{ID: "h", Name: "h", OS: "Microsoft Windows 11 Pro 10.0.22631.1"}
			now := NewBuilder()
			now.AddHost(&host)
			if reported {
				add(t, now, Host{ID: "o", Name: "o", OS: host.OS}, Record{CVE: "X", Package: "other"})
			}
			before, after := b.Finish(time.Now()), now.Finish(time.Now())
			for _, packages := range [][]string{nil, {"curl"}} {
				p := Pending{Change: Change{CVE: "X", Host: "h"}, Family: OSFamily(host.OS), Packages: packages, Programs: before.ProgramsOf("X", &host)}
				if len(p.Programs) != 2 {
					t.Fatalf("the case is gone: %+v", p.Programs)
				}
				inv := after.Keep([]Pending{p})
				i := inv.CVE("X")
				at, list := inv.Finding(i, inv.Host("h")), slices.DeleteFunc(slices.Clone(inv.CVEs[i].Conditions), func(k Condition) bool { return k.Pkg != "curl" })
				if len(list) != 1 || list[0].Versions != "6\n7" {
					t.Errorf("%q, reported %v, packages %v: %v", texts, reported, packages, list)
				}
				among := inv.Among()
				fix := among.Fixes(i, "curl", slices.Values([]int{at}))[OSFamily(host.OS)]
				if fix == nil || fix.Version != "8" {
					t.Errorf("%q, reported %v, packages %v: fixed by %v", texts, reported, packages, fix)
				}
			}
		}
	}
}

// Of two words for one package, one is about another system. Only its name counts, and the version of the other stays.
func TestAVersionForAnotherSystemTakesNothingFromTheOther(t *testing.T) {
	const own, foreign = "Package less than 8", "Package less than 9"
	host := Host{ID: "h", Name: "h", OS: "Microsoft Windows 11 Pro 10.0.22631.1"}
	b := NewBuilder()
	b.AddHost(&host)
	// Today, only Ubuntu has the CVE, with the limit that an earlier version took for this host too.
	add(t, b, Host{ID: "o", Name: "o", OS: "Ubuntu 24.04"}, Record{CVE: "X", Package: "curl", Version: "1", Condition: foreign})
	now := b.Finish(time.Now())
	for _, list := range [][]Program{
		{{Name: "curl", Condition: own, Versions: "6"}, {Name: "curl", Condition: foreign, Versions: "7", System: true}},
		{{Name: "curl", Condition: foreign, Versions: "7", System: true}, {Name: "curl", Condition: own, Versions: "6"}},
	} {
		inv := now.Keep([]Pending{{Change: Change{CVE: "X", Host: "h"}, Programs: list}})
		i, family := inv.CVE("X"), OSFamily(host.OS)
		var got []Condition
		for _, k := range inv.CVEs[i].Conditions {
			if k.Family == family {
				got = append(got, k)
			}
		}
		if len(got) != 1 || got[0].Text != own || got[0].Others != "" || got[0].Versions != "6" || !got[0].System {
			t.Errorf("%s first: %v", list[0].Condition, got)
		}
		among, p := inv.Among(), inv.Finding(i, inv.Host("h"))
		if fix := among.Fixes(i, "curl", slices.Values([]int{p}))[family]; fix == nil || fix.Version != "8" {
			t.Errorf("%s first: fixed by %v", list[0].Condition, fix)
		}
	}
}
