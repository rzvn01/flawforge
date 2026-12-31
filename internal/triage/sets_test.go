package triage

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/testrace"
)

const jammy = "Ubuntu 22.04.4 LTS"

// truth is what a scanner reports, by CVE and host.
type truth map[[2]string][]string

func (s truth) build(t *testing.T, r *rand.Rand, hosts ...string) *Inventory {
	t.Helper()
	b := NewBuilder()
	for _, id := range hosts {
		if err := b.AddHost(&Host{ID: id, Name: id, OS: jammy}); err != nil {
			t.Fatal(err)
		}
	}
	type one struct{ cve, host, pkg string }
	var list []one
	for key, packages := range s {
		if !slices.Contains(hosts, key[1]) {
			continue
		}
		for _, p := range packages {
			list = append(list, one{key[0], key[1], p})
		}
	}
	slices.SortFunc(list, func(a, b one) int { return strings.Compare(a.cve+a.host+a.pkg, b.cve+b.host+b.pkg) })
	r.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
	for _, x := range list {
		if err := b.Add(&Host{ID: x.host, Name: x.host, OS: jammy}, &Record{CVE: x.cve, Package: x.pkg, Severity: "High", Condition: "Package less than 2", Seen: time.Unix(0, 0)}); err != nil {
			t.Fatal(err)
		}
	}
	return b.Finish(time.Now())
}

// check compares every finding with what the scanner said about it.
func (s truth) check(t *testing.T, what string, inv *Inventory) {
	t.Helper()
	count := 0
	for i := range inv.CVEs {
		for p := int(inv.First[i]); p < int(inv.First[i+1]); p++ {
			count++
			key := [2]string{inv.CVEs[i].ID, inv.Hosts[inv.On[p]].ID}
			want := slices.Sorted(slices.Values(s[key]))
			if got := inv.NamesAt(i, p); !slices.Equal(got, slices.Compact(want)) {
				t.Errorf("%s: %v has %q, want %q", what, key, got, want)
			}
		}
	}
	if count != len(s) || len(inv.Own) != count {
		t.Errorf("%s: %d findings with %d sets, want %d", what, count, len(inv.Own), len(s))
	}
}

func random(r *rand.Rand, hosts []string) truth {
	out := truth{}
	for c := range 12 {
		for _, h := range hosts {
			for k := range 1 + c%4 {
				if r.IntN(2) == 0 {
					key := [2]string{fmt.Sprintf("CVE-%d", c), h}
					out[key] = append(out[key], fmt.Sprintf("linux-image-%d", k))
				}
			}
		}
	}
	return out
}

// Each finding keeps the packages of its own host through everything that is done with an inventory.
func TestPackagesOfAFinding(t *testing.T) {
	hosts := []string{"a", "b", "c", "d", "e"}
	for seed := range uint64(60) {
		r := rand.New(rand.NewPCG(seed, 1))
		all := random(r, hosts)
		inv := all.build(t, r, hosts...)
		all.check(t, "built", inv)
		read, err := Decode(encoded(inv))
		if err != nil {
			t.Fatal(err)
		}
		all.check(t, "stored", read)
		if !Same(inv, read) {
			t.Error("the stored one is another one")
		}

		// Some hosts are read again and changed.
		part, after := random(r, []string{"b", "d"}), truth{}
		for key, packages := range all {
			if key[1] != "b" && key[1] != "d" {
				after[key] = packages
			}
		}
		for key, packages := range part {
			after[key] = packages
		}
		next, _ := Merge(read, part.build(t, r, "b", "d"), []How{Replace, Replace}, false)
		after.check(t, "some hosts read again", next)
		again := after.build(t, r, hosts...)
		full, _ := Merge(read, again, make([]How, len(again.Hosts)), true)
		after.check(t, "all read again", full)

		// Reports name others, also for hosts that Wazuh does not have.
		told, both := random(r, []string{"a", "c", "x", "y"}), truth{}
		for key, packages := range after {
			both[key] = packages
		}
		places := map[string]*Place{}
		reports := &Reports{Scanners: []string{Wazuh, "Trivy", "Grype"}}
		for key, packages := range told {
			both[key] = slices.Concat(both[key], packages)
			for k, pkg := range packages {
				h := key[1]
				if places[h] == nil {
					places[h] = &Place{Host: Host{ID: h, Name: h, OS: jammy}, Sheets: []Sheet{{Bit: 2, Family: "Ubuntu 22.04"}, {Bit: 4, Family: "Ubuntu 22.04"}}}
				}
				s := &places[h].Sheets[k%2]
				s.Hits = append(s.Hits, Hit{Flaw: uint32(len(reports.Flaws))})
				reports.Flaws = append(reports.Flaws, Flaw{CVE: key[0], Pkg: pkg})
			}
		}
		for _, h := range []string{"a", "c", "x", "y"} {
			if places[h] != nil {
				reports.Places = append(reports.Places, *places[h])
			}
		}
		joined := Join(next, reports)
		both.check(t, "with reports", joined)
		for i := range joined.CVEs {
			for p := int(joined.First[i]); p < int(joined.First[i+1]); p++ {
				list, sure := joined.PackagesOf(int(joined.On[p]))(i)
				var got []string
				for _, x := range list {
					got = append(got, x.Name)
				}
				slices.Sort(got)
				if !sure || !slices.Equal(got, joined.NamesAt(i, p)) {
					t.Errorf("%s on %s: %q, want %q", joined.CVEs[i].ID, joined.Hosts[joined.On[p]].Name, got, joined.NamesAt(i, p))
				}
			}
		}
		if base := joined.Base(); !Same(base, next) {
			t.Error("Wazuh alone is another inventory after the reports")
		}
		after.check(t, "without the reports", joined.Base())
	}
}

func TestOnlyThePackagesDiffer(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 1))
	a := truth{{"CVE-1", "a"}: {"x"}, {"CVE-1", "b"}: {"y"}}.build(t, r, "a", "b")
	b := truth{{"CVE-1", "a"}: {"y"}, {"CVE-1", "b"}: {"x"}}.build(t, r, "a", "b")
	if Same(a, b) {
		t.Error("two inventories with other packages are the same")
	}
	if old := *a; !Same(a, &old) {
		t.Error("not like itself")
	}
	bare := *a
	bare.Own, bare.Sets = nil, nil
	if Same(&bare, a) {
		t.Error("what an earlier version read is as good as what this one does")
	}
	if out, err := Decode(encoded(&bare)); err != nil || out.NamesAt(0, 0) != nil || len(out.Own) != 2 {
		t.Error(err, out)
	}
}

func TestARecordWithoutAPackage(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 1))
	inv := truth{{"CVE-1", "a"}: {"x", ""}, {"CVE-1", "b"}: {"y"}, {"CVE-1", "c"}: {"x", "y"}}.build(t, r, "a", "b", "c")
	var got []string
	for _, h := range []string{"a", "b", "c"} {
		got = append(got, strings.Join(inv.NamesAt(0, inv.Finding(0, inv.Host(h))), "+"))
	}
	if fmt.Sprint(got) != "[Unknown package y x+y]" {
		t.Error(got)
	}
}

// With more sets than numbers, a finding has none. It never gets that of another one.
func TestTooManySets(t *testing.T) {
	var s sets
	for n := range mostSets + 5 {
		got := s.number([]string{fmt.Sprint(n)})
		if want := uint16(n + 1); n < int(mostSets) && got != want || n >= mostSets && got != 0 {
			t.Fatal(n, got)
		}
	}
	if got := s.both(1, 2, "x"); got != 0 {
		t.Error(got)
	}
	s = sets{}
	many := make([]string, 1_200_000)
	for n := range many {
		many[n] = fmt.Sprintf("%07d", n)
	}
	if a, b := s.number(many), s.number(many[1:]); a != 1 || b != 0 {
		t.Error(a, b)
	}
}

// A finding can have thousands of packages. Only the whole set is kept, and none for each package that was added.
func TestManyPackagesOfOneFinding(t *testing.T) {
	const many = 20_000
	b := NewBuilder()
	r := &Reports{Scanners: []string{Wazuh, "Trivy"}, Places: []Place{{Host: Host{ID: "image:a", Name: "a", Kind: "image"}, Sheets: []Sheet{{Bit: 2}}}}}
	for n := range many {
		name := fmt.Sprintf("package-%05d", n*7919%many)
		if n < 3000 {
			if err := b.Add(&Host{ID: "1", Name: "a", OS: jammy}, &Record{CVE: "CVE-1", Package: name, Severity: "High"}); err != nil {
				t.Fatal(err)
			}
		}
		r.Places[0].Sheets[0].Hits = append(r.Places[0].Sheets[0].Hits, Hit{Flaw: uint32(n)})
		r.Flaws = append(r.Flaws, Flaw{CVE: "CVE-2", Pkg: name})
	}
	began := time.Now()
	inv := Join(b.Finish(time.Now()), r)
	if len(inv.NamesAt(0, 0)) != 3000 || len(inv.NamesAt(1, 1)) != many || len(inv.Sets) != 3 || !slices.IsSorted(inv.NamesAt(1, 1)) {
		t.Error(len(inv.NamesAt(0, 0)), len(inv.NamesAt(1, 1)), len(inv.Sets))
	}
	if took := time.Since(began); took > testrace.Time(5*time.Second) {
		t.Error("it takes", took)
	}
}

func TestAKeptFindingHasItsPackage(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 1))
	inv := truth{{"CVE-1", "a"}: {"x"}, {"CVE-1", "b"}: {"y"}}.build(t, r, "a", "b", "c", "d")
	wait := func(host string, p Pending) Pending { p.CVE, p.Host, p.Day = "CVE-1", host, "2026-12-01"; return p }
	next := inv.Keep([]Pending{wait("c", Pending{Packages: []string{"z"}, Programs: []Program{{Name: "x"}, {Name: "z"}}}), wait("d", Pending{Programs: []Program{{Name: "x"}, {Name: "y"}}})})
	got := []string{}
	for _, h := range []string{"a", "b", "c", "d"} {
		got = append(got, strings.Join(next.NamesAt(0, next.Finding(0, next.Host(h))), "+"))
	}
	if fmt.Sprint(got) != "[x y z ]" || len(inv.Sets) != 3 {
		t.Error(got, inv.Sets)
	}
}

// Without a package in its record, a finding never gets that of another host: not while the CVE has one package, not when
// a second one comes, and not after it was stored.
func TestTheNameOfAnotherHostIsNotBorrowed(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 1))
	names := func(inv *Inventory) (out []string) {
		for _, h := range []string{"a", "b", "c"} {
			if n := inv.Host(h); n >= 0 && inv.Finding(0, n) >= 0 {
				out = append(out, h+" "+strings.Join(inv.NamesAt(0, inv.Finding(0, n)), "+"))
			}
		}
		return
	}
	check := func(what string, inv *Inventory, want string) *Inventory {
		t.Helper()
		if got := strings.Join(names(inv), ", "); got != want {
			t.Errorf("%s: %s, want %s", what, got, want)
		}
		read, err := Decode(encoded(inv))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(names(read), ", "); got != want {
			t.Errorf("%s, stored: %s, want %s", what, got, want)
		}
		if !Same(inv, read) || !Same(read, inv) {
			t.Errorf("%s: not the same after it was stored", what)
		}
		return read
	}
	first := check("one package", truth{{"CVE-1", "a"}: {"curl"}, {"CVE-1", "b"}: {""}}.build(t, r, "a", "b", "c"), "a curl, b Unknown package")
	part := truth{{"CVE-1", "c"}: {"libcurl"}}.build(t, r, "c")
	next, _ := Merge(first, part, []How{Replace}, false)
	next = check("a second package", next, "a curl, b Unknown package, c libcurl")
	gone, _ := Merge(next, truth{}.build(t, r, "a", "c"), []How{Replace, Replace}, false)
	check("only the one without a package is left", gone, "b Unknown package")

	joined := Join(first, &Reports{Scanners: []string{Wazuh, "Trivy"}, Flaws: []Flaw{{CVE: "CVE-1", Pkg: "libcurl"}},
		Places: []Place{{Host: Host{ID: "c", Name: "c", OS: jammy}, Sheets: []Sheet{{Bit: 2, Hits: []Hit{{}}}}}}})
	if got := strings.Join(names(joined), ", "); got != "a curl, b Unknown package, c libcurl" {
		t.Error("with a report:", got)
	}
	if !Same(joined.Base(), first) {
		t.Error("Wazuh alone is another inventory after the report")
	}

	// Of the data of an earlier version nothing is certain, also not where the CVE has one package only.
	old := *first
	old.Own, old.Sets = nil, nil
	read, err := Decode(encoded(&old))
	if err != nil || strings.Join(names(read), ", ") != "a , b " || read.OnePackage(0) {
		t.Error(err, names(read))
	}
	next, _ = Merge(read, part, []How{Replace}, false)
	next = check("on top of older data", next, "a , b , c libcurl")
	again := truth{{"CVE-1", "a"}: {"curl"}, {"CVE-1", "b"}: {""}, {"CVE-1", "c"}: {"libcurl"}}.build(t, r, "a", "b", "c")
	next, _ = Merge(next, again, make([]How, 3), true)
	check("after a full read", next, "a curl, b Unknown package, c libcurl")
}

func TestWithoutKeepsThePackagesOfTheOthers(t *testing.T) {
	b := NewBuilder()
	for _, name := range []string{"a", "b", "c", "d"} {
		r := Record{CVE: "CVE-1", Severity: "High", Package: "pkg-" + name, Seen: now}
		if name == "d" {
			r.Package = ""
		}
		if err := b.Add(&Host{ID: name, Name: name, OS: "Ubuntu 24.04"}, &r); err != nil {
			t.Fatal(err)
		}
	}
	inv := b.Finish(now).Without([]Change{{CVE: "CVE-1", Host: "b"}})
	if got := fmt.Sprint(inv.NamesAt(0, 0), inv.NamesAt(0, 1), inv.NamesAt(0, 2)); got != "[pkg-a] [pkg-c] [Unknown package]" {
		t.Error(got)
	}
}

// What a snapshot knows about packages, whoever wrote it. X is on one host with curl, on one without a package in its
// record, and on a third one with libcurl that came with a later read of some hosts.
func TestSnapshotsOfEveryVersion(t *testing.T) {
	const os = "Ubuntu 24.04"
	read := func(records ...[2]string) *Inventory {
		b := NewBuilder()
		for _, id := range []string{"001", "002", "003"} {
			add(t, b, Host{ID: id, Name: id, OS: os}, Record{CVE: "stays", Package: "bash"})
		}
		for _, r := range records {
			add(t, b, Host{ID: r[0], Name: r[0], OS: os}, Record{CVE: "X", Package: r[1], Version: "1", Condition: "Package less than 2"})
		}
		return b.Finish(now)
	}
	again := func(data []byte) *Inventory {
		inv, err := Decode(data)
		if err != nil {
			t.Fatal(err)
		}
		return inv
	}
	first := read([2]string{"001", "curl"}, [2]string{"002", ""})
	third := NewBuilder()
	add(t, third, Host{ID: "003", Name: "003", OS: os}, Record{CVE: "stays", Package: "bash"})
	add(t, third, Host{ID: "003", Name: "003", OS: os}, Record{CVE: "X", Package: "libcurl", Version: "1", Condition: "Package less than 2"})
	grown := func(prev *Inventory) *Inventory { // the first two hosts were not read again
		next, _ := Merge(prev, third.Finish(now), []How{Replace}, false)
		third = NewBuilder()
		add(t, third, Host{ID: "003", Name: "003", OS: os}, Record{CVE: "stays", Package: "bash"})
		add(t, third, Host{ID: "003", Name: "003", OS: os}, Record{CVE: "X", Package: "libcurl", Version: "1", Condition: "Package less than 2"})
		return next
	}
	all := grown(first)
	old := again(withoutNote(t, encoded(first))) // as the version without any note wrote it
	partly := grown(old)
	site := read([2]string{"009", ""}) // it has a record without a package, otherwise all had one before, too: see Settled
	for _, c := range []struct {
		what  string
		inv   *Inventory
		mark  int
		names string
		// When nothing of it is in the list any more: whether its own program is known to be missing. That proves no repair.
		gone [3]bool
	}{
		{"all noted", all, 1, "[[curl] [Unknown package] [libcurl]]", [3]bool{true, false, true}},
		{"all noted, stored", again(encoded(all)), 1, "[[curl] [Unknown package] [libcurl]]", [3]bool{true, false, true}},
		{"nothing noted", old, 0, "[[] []]", [3]bool{}},
		{"some noted", partly, 2, "[[] [] [libcurl]]", [3]bool{false, false, true}},
		{"some noted, stored", again(encoded(partly)), 2, "[[] [] [libcurl]]", [3]bool{false, false, true}},
	} {
		if got := c.inv.snapshotKnown(); got != c.mark {
			t.Errorf("%s: mark %d, want %d", c.what, got, c.mark)
		}
		i, names := c.inv.CVE("X"), [][]string{}
		for p := int(c.inv.First[i]); p < int(c.inv.First[i+1]); p++ {
			names = append(names, c.inv.NamesAt(i, p))
			h := &c.inv.Hosts[c.inv.On[p]]
			pending := Pending{Change: Change{CVE: "X", Host: h.ID}, Family: OSFamily(os), Programs: c.inv.ProgramsOf("X", h)}
			got, left := pending.verdict(site, map[string]map[string][]string{h.ID: {"bash": {"5"}}})
			if want := c.gone[len(names)-1]; got != Unsure || (left.Reason == WhySignedIn) != want {
				t.Errorf("%s, %s: verdict %d %+v, known to be missing %v", c.what, h.ID, got, left, want)
			}
		}
		if got := fmt.Sprint(names); got != c.names {
			t.Errorf("%s: %s, want %s", c.what, got, c.names)
		}
	}
	// A record without a package beside findings that nobody noted: the small release has one number for both.
	mixed, _ := Merge(old, read([2]string{"001", "curl"}, [2]string{"002", ""}), []How{Grow, Replace, Grow}, false)
	stored := again(encoded(mixed))
	i := stored.CVE("X")
	if from := int(stored.First[i]); stored.snapshotKnown() != 2 || stored.Recorded(from) || !stored.Nameless(from+1) || !Same(mixed, stored) {
		t.Error(stored.Own, mixed.Own)
	}
}

// Every pair of what a finding can have: the special numbers, and sets with and without the one package.
func TestEveryPairOfSets(t *testing.T) {
	var s sets
	pkg, other := s.number([]string{"curl"}), s.number([]string{"libcurl4"})
	name := map[uint16]string{unread: "unread", nameless: "nameless", only: "curl", pkg: "curl", other: "libcurl4"}
	all := []uint16{unread, nameless, only, pkg, other, s.number([]string{"curl", "libcurl4"})}
	name[all[5]] = "curl+libcurl4"
	for _, a := range all {
		for _, b := range all {
			got := s.both(a, b, "curl")
			x, y := name[a], name[b]
			want := map[bool]string{true: x, false: "curl+libcurl4"}[x == y]
			if x == "nameless" || y == "nameless" { // the stronger doubt
				want = "nameless"
			} else if x == "unread" || y == "unread" {
				want = "unread"
			}
			text, ok := name[got]
			if !ok {
				text = strings.Join(s.list[got], "+")
			}
			if text != want {
				t.Errorf("%s and %s: %s, want %s", x, y, text, want)
			}
		}
	}
	// Without room for another set, nothing is said.
	full := newSets(s.list)
	full.size = mostNames
	for _, a := range all {
		for _, b := range all {
			full.both(a, b, "nginx")
		}
	}
}

// Findings are read, some are lost and kept, reports come, and the next read is put on top. Each keeps the packages of its
// own host, and every package has its conditions.
func TestPackagesThroughEverything(t *testing.T) {
	hosts := []string{"a", "b", "c", "d"}
	bare := func(list []string) []string { // what is recorded: one record without a package hides the others
		if slices.Contains(list, "") {
			return []string{unknownPackage}
		}
		return slices.Compact(slices.Sorted(slices.Values(list)))
	}
	for seed := range uint64(400) {
		r := rand.New(rand.NewPCG(seed, 9))
		pick := func(most int) (out []string) {
			for range 1 + r.IntN(most) {
				out = append(out, []string{"curl", "libcurl4", "curl", ""}[r.IntN(4)])
			}
			return
		}
		had := truth{}
		for c := range 3 {
			for _, h := range hosts {
				if r.IntN(3) > 0 {
					had[[2]string{fmt.Sprint("CVE-", c), h}] = pick(2)
				}
			}
		}
		prev := had.build(t, r, hosts...)
		now, want, waiting := truth{}, map[[2]string][]string{}, []Pending{}
		for _, key := range slices.SortedFunc(maps.Keys(had), func(a, b [2]string) int { return strings.Compare(a[0]+a[1], b[0]+b[1]) }) {
			want[key] = bare(had[key])
			if r.IntN(2) == 0 {
				now[key] = had[key]
				continue
			}
			i, n := prev.CVE(key[0]), prev.Host(key[1])
			waiting = append(waiting, Pending{Change: Change{CVE: key[0], Host: key[1], Day: "2026-12-01", Severity: 3}, Packages: prev.NamesAt(i, prev.Finding(i, n)), Programs: prev.ProgramsOf(key[0], &prev.Hosts[n])})
		}
		next := now.build(t, r, hosts...)
		kept := next.Keep(waiting)
		reports := &Reports{Scanners: []string{Wazuh, "Trivy"}}
		for _, h := range append(hosts, "e") {
			s := Sheet{Bit: 2, Family: "Ubuntu 22.04"}
			for c := range 4 {
				if r.IntN(3) > 0 {
					continue
				}
				key, names := [2]string{fmt.Sprint("CVE-", c), h}, pick(2)
				for _, name := range names {
					s.Hits = append(s.Hits, Hit{Flaw: uint32(len(reports.Flaws))})
					reports.Flaws = append(reports.Flaws, Flaw{CVE: key[0], Pkg: name, Fixed: "2", Installed: "1"})
				}
				x, y := want[key], bare(names)
				switch {
				case x == nil || x[0] == unknownPackage:
					want[key] = y
				case y[0] != unknownPackage:
					want[key] = bare(slices.Concat(x, y))
				}
			}
			if len(s.Hits) > 0 {
				reports.Places = append(reports.Places, Place{Host: Host{ID: h, Name: h, OS: jammy}, Sheets: []Sheet{s}})
			}
		}
		joined := Join(kept, reports)
		count := 0
		for i := range joined.CVEs {
			c := &joined.CVEs[i]
			for p := int(joined.First[i]); p < int(joined.First[i+1]); p++ {
				count++
				key := [2]string{c.ID, joined.Hosts[joined.On[p]].ID}
				got := joined.NamesAt(i, p)
				if !slices.Equal(got, want[key]) {
					t.Errorf("seed %d, %v: %q, want %q", seed, key, got, want[key])
				}
				for _, name := range got {
					if name != unknownPackage && !slices.ContainsFunc(c.Conditions, func(k Condition) bool { return k.Pkg == name && k.Family == "Ubuntu 22.04" }) {
						t.Errorf("seed %d, %v: nothing is known about %s", seed, key, name)
					}
				}
			}
		}
		if count != len(want) {
			t.Errorf("seed %d: %d findings, want %d", seed, count, len(want))
		}
		if base := joined.Base(); base != nil && !Same(base, next) {
			t.Errorf("seed %d: Wazuh alone is another inventory after everything", seed)
		}
		if _, err := Decode(encoded(next)); next.Count() > 0 && err != nil {
			t.Error(err)
		}
		how := make([]How, len(hosts))
		for m := range how {
			how[m] = How(r.IntN(3))
		}
		Merge(prev, next, how, r.IntN(2) == 0)
		if t.Failed() {
			return
		}
	}
}
