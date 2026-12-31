package triage

import (
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

func TestJudge(t *testing.T) {
	day := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	list := func(worth report.Worth, pairs ...string) *report.Packages {
		p := &report.Packages{Worth: worth, Kinds: []string{"deb"}}
		for i := 0; i < len(pairs); i += 2 {
			p.Add(pairs[i], pairs[i+1])
		}
		return p
	}
	one := &Missing{Gone: day, Kinds: []string{"deb"}, Packages: []Flawed{{Name: "openssl", Version: "3.0.1", Fixed: "3.0.2"}}}
	system := &Missing{Gone: day, Packages: []Flawed{{Name: "openssl", Version: "3.0.1-1", Fixed: "3.0.2-1"}}}
	no := &Missing{Packages: []Flawed{{Name: "openssl", Version: "3.0.1", Fixed: ""}}}
	el := func(version string, grave bool) *Missing {
		return &Missing{Kinds: []string{"deb"}, Grave: grave, Packages: []Flawed{{Name: "kernel", Version: version}}}
	}
	two := &Missing{Kinds: []string{"deb"}, Packages: []Flawed{{Name: "openssl", Version: "3.0.1", Fixed: "3.0.2"}, {Name: "libssl", Version: "3.0.1", Fixed: "3.0.2"}}}
	const unsaid = Sameness(99) // most cases are about the same thing, and leave it out
	for _, c := range []struct {
		what string
		m    *Missing
		e    *Evidence
		word Fate
		why  string
	}{
		{"nobody answers", one, nil, FateOpen, WhyNotLooked},
		{"nothing is said", one, &Evidence{At: day}, FateOpen, WhyNotLooked},
		{"only that it looked", one, &Evidence{At: day, Looked: true, Thing: Yes}, FateOpen, WhyNoList},
		{"from before", one, &Evidence{At: day.Add(-time.Hour), Packages: list(report.Complete, "openssl", "3.0.2")}, FateOpen, WhyEarlier},
		{"repaired", one, &Evidence{At: day, Packages: list(report.Complete, "openssl", "3.0.2")}, FateFixed, ""},
		{"repaired, a package of the system", system, &Evidence{Release: Yes, At: day, Packages: list(report.Unknown, "openssl", "3.0.2-1")}, FateFixed, ""},
		{"a higher one", system, &Evidence{Release: Yes, At: day, Packages: list(report.Affected, "openssl", "3.1-1")}, FateFixed, ""},
		{"a package of the system, and another release of it", system, &Evidence{At: day, Release: No, Looked: true, Packages: list(report.Complete, "openssl", "3.0.2-1")}, FateOpen, WhyUnclear},
		{"the same in the next build of an image", system, &Evidence{At: day, Release: No, Build: No, Looked: true, Packages: list(report.Complete, "openssl", "3.0.2-1")}, FateNewVersion, WhyNewVersion},
		{"nobody names the release, and the version is another one", system, &Evidence{At: day, Looked: true, Packages: list(report.Complete, "openssl", "3.0.2-1")}, FateOpen, WhyUnclear},
		{"a library that can be beside the old one", one, &Evidence{At: day, Looked: true, Packages: list(report.Affected, "openssl", "3.1")}, FateOpen, WhyNotListed},
		{"the same in the next build", one, &Evidence{At: day, Looked: true, Build: No, Packages: list(report.Affected, "openssl", "3.1")}, FateNewVersion, WhyNewVersion},
		{"the same version", one, &Evidence{At: day, Looked: true, Build: No, Packages: list(report.Complete, "openssl", "3.0.1")}, FateOpen, WhyStill},
		{"both versions", one, &Evidence{At: day, Looked: true, Packages: list(report.Complete, "openssl", "3.0.1", "openssl", "3.0.2")}, FateOpen, WhyStill},
		{"a lower one", one, &Evidence{At: day, Looked: true, Build: No, Packages: list(report.Complete, "openssl", "3.0.0")}, FateOpen, WhyFlawed},
		{"gone from a complete list", one, &Evidence{At: day, Packages: list(report.Complete, "curl", "8")}, FateFixed, ""},
		{"gone from another one", one, &Evidence{At: day, Packages: list(report.Unknown, "curl", "8")}, FateOpen, WhyNotLooked},
		{"its kind was not looked for", one, &Evidence{At: day, Looked: true, Packages: &report.Packages{Worth: report.Complete, Kinds: []string{"npm"}}}, FateOpen, WhyNotListed},
		{"no one asked for it", one, &Evidence{At: day, Looked: true, Packages: list(report.Complete), Asked: map[string]bool{"curl": true}}, FateOpen, WhyNotListed},
		{"there were more packages", &Missing{More: true, Kinds: []string{"deb"}, Packages: one.Packages}, &Evidence{Looked: true, Packages: list(report.Complete, "openssl", "3.0.2")}, FateOpen, WhyUnproven},
		{"one of two is repaired", two, &Evidence{Looked: true, Packages: list(report.Complete, "openssl", "3.0.2", "libssl", "3.0.1")}, FateOpen, WhyStill},
		{"both are", two, &Evidence{Packages: list(report.Complete, "openssl", "3.0.2")}, FateFixed, ""},
		{"another name", one, &Evidence{At: day, Looked: true, Packages: list(report.Complete), Related: map[string][]Present{"openssl": {{"openssl 3.0.0", "3.0.0"}}}}, FateOpen, WhyFlawed},
		{"another name, repaired", one, &Evidence{At: day, Packages: list(report.Complete), Related: map[string][]Present{"openssl": {{"openssl 3.0.3", "3.0.3"}}}}, FateFixed, ""},

		{"the same digest", one, &Evidence{At: day, Looked: true, Build: Yes, Packages: list(report.Complete)}, FateOpen, WhySameBuild},
		{"another digest", one, &Evidence{At: day, Looked: true, Build: No}, FateNewVersion, WhyNewVersion},
		{"an older digest", one, &Evidence{At: day, Looked: true, Build: No, Newer: No, Packages: list(report.Complete, "openssl", "3.0.2")}, FateOpen, WhyOlder},
		{"a newer digest, repaired", one, &Evidence{At: day, Build: No, Newer: Yes, Packages: list(report.Complete, "openssl", "3.0.2")}, FateFixed, ""},
		{"another digest, other settings", one, &Evidence{At: day, NotLooked: WhyMethod, Build: No}, FateOpen, WhyMethod},
		{"nobody knows whether it is the same machine", one, &Evidence{At: day, Looked: true, Thing: unsaid, Packages: list(report.Complete, "openssl", "3.0.2")}, FateOpen, WhyUnproven},
		{"nobody knows where it was", &Missing{Packages: one.Packages}, &Evidence{At: day, Looked: true, Packages: list(report.Complete)}, FateOpen, WhyNotListed},
		{"another machine", one, &Evidence{At: day, Looked: true, Thing: No, Packages: list(report.Complete)}, FateOpen, WhyMachine},
		{"ignored", one, &Evidence{At: day, Looked: true, Build: No, Ignored: true, Packages: list(report.Complete)}, FateUnreported, WhyIgnored},

		{"a list of fixed versions that was cut", &Missing{Packages: []Flawed{{Name: "openssl", Version: "3.0.1", Fixed: "1.1.1, …"}}}, &Evidence{Looked: true, Packages: list(report.Complete, "openssl", "3.0.1b")}, FateOpen, WhyUnclear},
		{"a version that was cut", &Missing{Packages: []Flawed{{Name: "openssl", Version: "3.0.1…", Fixed: "3.0.2"}}}, &Evidence{Looked: true, Packages: list(report.Complete, "openssl", "3.0.2")}, FateOpen, WhyUnclear},
		{"a name that was cut", &Missing{Packages: []Flawed{{Name: "openss…", Version: "3.0.1", Fixed: "3.0.2"}}}, &Evidence{Looked: true, Packages: list(report.Complete)}, FateOpen, WhyUnclear},
		{"no fixed version, higher", no, &Evidence{Looked: true, Packages: list(report.Complete, "openssl", "3.0.2")}, FateNewVersion, WhyNewVersion},
		{"no fixed version, another suffix", no, &Evidence{Looked: true, Packages: list(report.Complete, "openssl", "3.0.1-build7")}, FateOpen, WhyUnclear},
		{"no fixed version, a higher build for the same release", el("5.14.0-687.54.1.el9_8", false), &Evidence{Looked: true, Packages: list(report.Complete, "kernel", "5.14.0-687.65.1.el9_8")}, FateNewVersion, WhyNewVersion},
		{"the same, and it is critical", el("5.14.0-687.54.1.el9_8", true), &Evidence{Looked: true, Packages: list(report.Complete, "kernel", "5.14.0-687.65.1.el9_8")}, FateOpen, WhyUpdated},
		{"a higher version, and it is critical", el("5.14.0-687.54.1.el9_8", true), &Evidence{Looked: true, Packages: list(report.Complete, "kernel", "5.15.0-1.el9_8")}, FateOpen, WhyUpdated},
		{"critical, in another build of an image", el("5.14.0-687.54.1.el9_8", true), &Evidence{Looked: true, Build: No, All: true, Packages: list(report.Complete, "kernel", "5.14.0-687.65.1.el9_8")}, FateNewVersion, WhyNewVersion},
		{"the same, and perhaps it was left out", el("5.14.0-687.54.1.el9_8", true), &Evidence{Looked: true, Build: No, Packages: list(report.Complete, "kernel", "5.14.0-687.65.1.el9_8")}, FateOpen, WhyNotAll},
		{"a lower build", el("5.14.0-687.65.1.el9_8", false), &Evidence{Looked: true, Packages: list(report.Complete, "kernel", "5.14.0-687.54.1.el9_8")}, FateOpen, WhyUnclear},
		{"a build for another release", el("5.14.0-687.54.1.el9_8", false), &Evidence{Looked: true, Packages: list(report.Complete, "kernel", "5.14.0-700.1.el10_1")}, FateOpen, WhyUnclear},
		{"no fixed version, lower", no, &Evidence{Looked: true, Packages: list(report.Complete, "openssl", "2.9")}, FateOpen, WhyUnclear},
		{"no fixed version, higher, but it did not look", no, &Evidence{NotLooked: WhyRights, Packages: list(report.Complete, "openssl", "3.0.2")}, FateOpen, WhyRights},

		{"a network scanner looked again", &Missing{}, &Evidence{Network: true, Looked: true, Thing: Yes, Check: Yes}, FateFixed, ""},
		{"perhaps without that check", &Missing{}, &Evidence{Network: true, Looked: true, Thing: Yes}, FateOpen, WhyCheck},
		{"the service did not answer", &Missing{}, &Evidence{Network: true, Looked: true, Thing: Yes, Check: Yes, Silent: true}, FateOpen, WhyPort},
		{"with fewer rights", &Missing{}, &Evidence{Network: true, NotLooked: WhyRights, Thing: Yes}, FateOpen, WhyRights},
		{"perhaps at another machine", &Missing{}, &Evidence{Network: true, Looked: true, Thing: unsaid}, FateOpen, WhyNoPackage},
		{"but the program is still there", one, &Evidence{At: day, Network: true, Looked: true, Thing: Yes, Packages: list(report.Affected, "openssl", "3.0.1")}, FateOpen, WhyStill},
		{"no package at all", &Missing{}, &Evidence{Looked: true, Thing: Yes, Packages: list(report.Complete)}, FateOpen, WhyNoPackage},
	} {
		if c.e != nil && c.e.Thing == Unknown {
			c.e.Thing = Yes
		}
		got := Judge(c.m, c.e)
		if got.Word != c.word || got.Why != c.why {
			t.Errorf("%s: %d %q, expected %d %q", c.what, got.Word, got.Why, c.word, c.why)
		}
		if got.Word == FateFixed && !got.Proof.Again && len(got.Proof.Seen) == 0 {
			t.Errorf("%s: fixed without anything that was seen", c.what)
		}
	}
}

// Whatever the evidence says in whatever combination: fixed needs something that was seen.
func TestNothingButAProofFixes(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	some := func(p float64) bool { return r.Float64() < p }
	versions := []string{"", "1.0", "1.1", "1.2", "1.2-b1", "2024.1"}
	words := map[Fate]int{}
	for range 200_000 {
		m := &Missing{More: some(0.1)}
		for _, name := range []string{"a", "b"}[:r.IntN(3)] {
			m.Packages = append(m.Packages, Flawed{Name: name, Version: versions[1+r.IntN(2)], Fixed: []string{"", "1.2", "1.1, 1.2"}[r.IntN(3)]})
		}
		if some(0.3) {
			m.Kinds = []string{"deb"}
		}
		e := &Evidence{Thing: Sameness(r.IntN(3)), Build: Sameness(r.IntN(3)), Looked: some(0.5), Network: some(0.3), Ignored: some(0.1), NotLooked: WhyMethod, Newer: Sameness(r.IntN(3)), Check: Sameness(r.IntN(3))}
		if some(0.7) {
			e.Packages = &report.Packages{Worth: []report.Worth{report.Complete, report.Affected, report.Unknown}[r.IntN(3)], Kinds: []string{"deb", "npm"}[:r.IntN(3)]}
			for _, name := range []string{"a", "b", "c"} {
				if some(0.5) {
					e.Packages.Add(name, versions[r.IntN(len(versions))])
				}
			}
		}
		got := Judge(m, e)
		words[got.Word]++
		if got.Word != FateFixed {
			if got.Why == "" {
				t.Fatalf("no reason: %+v %+v", m, e)
			}
			continue
		}
		if e.Thing != Yes || e.Build == Yes || e.Newer == No || e.Ignored {
			t.Fatalf("fixed on something else: %+v %+v", m, e)
		}
		again := e.Network && e.Looked && e.Thing == Yes && e.Check == Yes
		for _, p := range m.Packages {
			now := e.Packages.Of(p.Name)
			if e.Packages.Has(p.Name, p.Version) {
				t.Fatalf("fixed in the same version: %+v %+v", m, e)
			}
			gone := len(now) == 0 && e.Packages != nil && e.Packages.Worth == report.Complete && len(m.Kinds) > 0 && slices.Contains(e.Packages.Kinds, "deb")
			repaired := len(now) == 1 && p.Fixed != "" && CompareVersions(now[0], "1.1") >= 0
			if !again && !gone && !repaired {
				t.Fatalf("fixed without a proof: %+v %+v %v", m, e, now)
			}
		}
		if !again && (m.More || len(m.Packages) == 0) {
			t.Fatalf("fixed without knowing all packages: %+v %+v", m, e)
		}
	}
	for _, w := range []Fate{FateOpen, FateFixed, FateNewVersion, FateUnreported} {
		if words[w] < 500 {
			t.Error("hardly ever tried:", w, words[w])
		}
	}
}
