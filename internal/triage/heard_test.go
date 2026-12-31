package triage

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
	"time"
)

// Many findings share a list of programs. What is kept about it for one call gives the same verdict, for the same reasons,
// as working it out for each finding: whatever its CVE is, its system now and when it was found, and what is installed.
func TestVerdictsOfManyWithTheSamePrograms(t *testing.T) {
	kinds, programs, kept := map[Verdict]int{}, 0, 0
	names := []string{"curl", "libssl3", "kernel", "kernel-core", "linux-image-6.1.0-18-amd64", "linux-image-6.1.0-22-amd64", "Python 3.11.4 (64-bit)", "Python 3.11.5 (64-bit)", "Microsoft Windows 10 Pro 10.0.19045.5011", "Ubuntu 22.04.5 LTS", "Examplix 9.0"}
	systems := []string{"Debian GNU/Linux 12", "Debian GNU/Linux 11", "Ubuntu 22.04.5 LTS", "Red Hat Enterprise Linux 9.4", "Red Hat Enterprise Linux 8.10", "Microsoft Windows 10 Pro 10.0.19045.5608", "Microsoft Windows 11 Pro 10.0.22631.4890", "Examplix 9.1"}
	versions := []string{"1.0", "1.2-1", "1.3", "1:1.3-2", "1.4-1.el9", "6.1.76-1", "6.1.90-1", "5.14.0-427.13.1.el9_4", "5.14.0-503.11.1.el9_5", "3.11.4", "3.11.5"}
	texts := []string{"", "Package less than 1.3", "Package less than 1.4-1", "Package less than or equal to 1.2", "Package less than 6.1.90-1", "Package less than 3.11.5", "Package equal to 1.2-1"}
	cves := []string{"CVE-1", "CVE-2", "CVE-2024-0340"} // Red Hat says which kernel repairs the last one
	for seed := range uint64(250) {
		r := rand.New(rand.NewPCG(seed, 3))
		some := func(list []string) string { return list[r.IntN(len(list))] }
		var shared [][]Program
		for range 4 {
			var list []Program
			for range 1 + r.IntN(3) {
				list = append(list, Program{Name: some(names), Condition: some(texts), Others: some(texts), Versions: some(versions) + "\n" + some(versions), Noted: Noted(r.IntN(4)), More: r.IntN(9) == 0, Guess: r.IntN(6) == 0})
			}
			shared = append(shared, list)
		}
		b, lists := NewBuilder(), map[string]map[string][]string{}
		var missing []*Pending
		for n := range 12 {
			id := fmt.Sprintf("%03d", n)
			h := &Host{ID: id + "@h", Name: "h", OS: some(systems), Agent: &Agent{Status: "active"}}
			if r.IntN(2) == 0 {
				h.Agent.Kernel = &Uname{Release: []string{"6.1.0-18-amd64", "5.14.0-427.13.1.el9_4.x86_64"}[r.IntN(2)], Build: "#1 SMP Debian 6.1.76-1 (2024-02-01)"}
			}
			for range 1 + r.IntN(3) {
				b.Add(h, &Record{CVE: some(cves), Severity: "High", Package: some(names), Version: some(versions), Condition: some(texts)})
			}
			if lists[id] = map[string][]string{}; r.IntN(5) == 0 {
				lists[id][PartOfList] = nil
			}
			for _, name := range names {
				if r.IntN(3) == 0 {
					lists[id][name] = []string{some(versions)}
				}
			}
			for range 8 {
				missing = append(missing, &Pending{Change: Change{CVE: some(cves), Host: h.ID}, Programs: shared[r.IntN(len(shared))], Family: OSFamily(some(systems)), Grave: r.IntN(3) == 0, Shown: r.IntN(2) == 0})
			}
		}
		inv := b.Finish(time.Now())
		type result struct {
			v    Verdict
			left Left
		}
		var want []result
		for _, p := range missing {
			alone := *p
			alone.markSystemsOrNot(inv, nil)
			v, left := alone.verdictOrOpen(inv, lists, nil)
			want = append(want, result{v, left})
			kinds[v]++
		}
		at := 0
		StillThere(slices.Values(missing), inv, func(_, _ []string) map[string]map[string][]string { return lists }, func(p *Pending, v Verdict, left Left) {
			if got := (result{v, left}); !reflect.DeepEqual(got, want[at]) {
				t.Fatalf("seed %d, %s on %s with %+v: %d %+v\nalone: %d %+v", seed, p.CVE, p.Host, p.Programs, got.v, got.left, want[at].v, want[at].left)
			}
			at++
		})
		h := &heard{}
		for _, p := range missing {
			p.verdictOrOpen(inv, lists, h)
			programs += len(p.Programs)
		}
		kept += len(h.of)
	}
	for _, v := range []Verdict{Gone, There, Unsure, Updated, InPart} {
		if kinds[v] < 100 {
			t.Errorf("verdict %d came only %d times: %v", v, kinds[v], kinds)
		}
	}
	if kept == 0 || kept > programs*2/3 {
		t.Errorf("%d of %d were worked out", kept, programs)
	}
}
