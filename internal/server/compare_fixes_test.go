package server

import (
	"cmp"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// TestCompareFixes judges the fixes of the last 30 days with the rule of this version, on a COPY of a database with
// old fixes and with the lists of programs of its Wazuh, of which it only reads. It changes nothing in the history. The
// environment is that of the server with DATABASE_URL of the copy and COMPARE_FIXES=yes. A new version has to prove about as many as the
// one before; what it does not prove any more is listed with the reason, without the names of hosts.
func TestCompareFixes(t *testing.T) {
	if os.Getenv("COMPARE_FIXES") != "yes" {
		t.Skip("only on a copy of a database with old fixes")
	}
	c, problems := config.Load(os.Getenv)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	s, err := prepare(c)
	ok(t, err)
	s.db, err = store.OpenPostgres(t.Context(), c.DatabaseURL, s.roots)
	ok(t, err)
	defer s.db.Close()
	reader := s.scanner.(*scan.Wazuh)
	reader.Memory = nil     // the copy need not learn anything
	reader.Pace.Confirm = 0 // and an earlier version noted no lengths of lists, which have to be known for a day otherwise
	src := s.source()
	src.Decode = triage.Decode
	snapshot, err := s.db.Latest(t.Context(), "", src)
	ok(t, err)
	if snapshot == nil {
		t.Fatal("the copy has no inventory: dump triage_cache with its data")
	}
	settings, _ := s.settings()
	world := app.NewWorld(snapshot.Inventory, s.db.Events(), settings, nil, nil, c.FixVerifyDays, c.StaleDays, time.Now)
	ask := scan.Asker(t.Context(), reader)
	unlisted, asked := 0, 0
	var installed map[string]map[string][]string
	lists := func(agents, names []string) map[string]map[string][]string {
		got := ask(agents, names)
		asked, unlisted = len(agents), len(agents)-len(got)
		installed = got
		return got
	}
	// What the agents say about their kernels is not in the copy of an earlier version.
	names := map[string]*triage.Uname{}
	for _, a := range reader.Kernels(t.Context()) {
		names[a.ID] = a.Kernel
	}
	for n := range snapshot.Inventory.Hosts {
		h := &snapshot.Inventory.Hosts[n]
		if h.Agent != nil {
			agent := *h.Agent
			agent.Kernel, h.Agent = names[triage.AgentID(h.ID)], &agent
		}
	}
	fmt.Printf("\n%d agents say which kernel runs, of %d hosts\n", len(names), len(snapshot.Inventory.Hosts))
	began := time.Now()
	got, err := world.Unproven(t.Context(), s.db, snapshot.Inventory, time.Now().AddDate(0, 0, -revisedDays), lists)
	ok(t, err)
	fmt.Printf("\nFIXES of the last %d days: %d proven, %d new version (nobody can tell whether it repairs the flaw), %d not proven, %d cannot be checked (host or CVE is gone, or there is no list). %d hosts asked, %d without a list that can be believed. %.1f s\n", revisedDays, got.Proven, len(got.Updated), len(got.Back), got.Unknown, asked, unlisted, time.Since(began).Seconds())
	// No fix of before has its condition with it. So it matters who says today what repairs the flaw.
	from, there, systems, several := map[string]int{}, map[string]int{}, map[string]int{}, 0
	of := func(p *triage.Pending) string {
		return triage.OSFamily(snapshot.Inventory.Hosts[snapshot.Inventory.Host(p.Host)].OS)
	}
	for i := range got.Updated {
		systems[of(&got.Updated[i])+": new version"]++
	}
	for i := range got.Back {
		systems[of(&got.Back[i])+": not proven"]++
	}
	for i := range got.Unsure {
		p, names := &got.Unsure[i], ""
		for i, x := range p.Programs {
			if i < 2 {
				names += " " + x.Name
			}
		}
		systems[of(p)+": cannot be checked, the only names are of another system:"+names]++
	}
	for _, p := range got.Sure {
		h := &snapshot.Inventory.Hosts[snapshot.Inventory.Host(p.Host)]
		family, open := triage.OSFamily(h.OS), snapshot.Inventory.CVEs[snapshot.Inventory.CVE(p.CVE)].Conditions
		what := "the package is gone, no limit is needed"
		for _, x := range p.Proof.Seen {
			if x.Now != "" {
				what = "a version above the limit"
			}
		}
		who := "of a host with the same release of the system, today"
		for _, x := range p.Programs {
			switch same := slices.ContainsFunc(open, func(c triage.Condition) bool { return c.Pkg == x.Name && c.Family == family }); {
			case x.Borrowed:
				who = "OTHER: a name of another system proves nothing"
			case !same && strings.Contains(strings.ToLower(family), "windows"):
				who = "of another Windows, where the limits are the same"
			case !same:
				who = "OTHER"
			}
		}
		from[what+"; the condition is "+who]++
		// Apart from Judge: is a version below the limit, or the one that is reported elsewhere, still installed there?
		still := "no version below the limit is installed any more"
		for _, x := range p.Programs {
			bound := triage.FixedIn(x.Condition)
			for _, v := range installed[triage.AgentID(p.Host)][x.Name] {
				switch {
				case slices.Contains(strings.Split(x.Versions, "\n"), v):
					still = "A VERSION THAT OTHERS STILL HAVE IT WITH IS INSTALLED: " + x.Name + " " + v + ", " + x.Condition
				case bound != nil && triage.CompareVersions(v, bound.Version) < 0:
					still = "A VERSION BELOW THE LIMIT IS INSTALLED: " + x.Name + " " + v + ", " + x.Condition
				}
			}
		}
		there[still]++
		if len(p.Programs) > 1 {
			several++
		}
		systems[family+": proven"]++
	}
	fmt.Println("PROVEN, by what proves it and where the condition comes from (none is stored with a fix of before)")
	for _, text := range slices.Sorted(maps.Keys(from)) {
		fmt.Printf("  %4d  %s\n", from[text], text)
	}
	fmt.Println("IS WHAT HAD THE FLAW STILL INSTALLED, looked up apart from the rule")
	for _, text := range slices.Sorted(maps.Keys(there)) {
		fmt.Printf("  %4d  %s\n", there[text], text)
	}
	fmt.Printf("  %4d  of the proven ones can come from several packages; all of them were looked at\n", several)
	fmt.Println("BY SYSTEM")
	for _, text := range slices.Sorted(maps.Keys(systems)) {
		fmt.Printf("  %4d  %s\n", systems[text], text)
	}
	kernels := map[string]int{}
	count := func(list []triage.Pending, what func(p *triage.Pending) string) {
		for i := range list {
			if p := &list[i]; slices.ContainsFunc(p.Programs, func(x triage.Program) bool { return triage.IsKernel(x.Name) }) {
				kernels[what(p)]++
			}
		}
	}
	count(got.Sure, func(*triage.Pending) string { return "the host runs a repaired one: fixed" })
	count(got.Updated, func(p *triage.Pending) string { return "not known which one runs (" + p.Why + ")" })
	count(got.Back, func(p *triage.Pending) string {
		if p.Runs {
			return "the host runs an older one with the flaw: open again"
		}
		return "not proven for another reason"
	})
	fmt.Println("KERNELS among these fixes")
	for _, text := range slices.Sorted(maps.Keys(kernels)) {
		fmt.Printf("  %4d  %s\n", kernels[text], text)
	}
	type reason struct {
		program, version, was, about string
		sure                         bool
	}
	for what, list := range map[string][]triage.Pending{"NOT PROVEN, open again at the update": got.Back, "NEW VERSION, keeps its word in the history, but would not count as fixed today": got.Updated} {
		if len(list) == 0 {
			continue
		}
		fmt.Println(what)
		by, example := map[reason]int{}, map[reason]string{}
		for _, p := range list {
			r := reason{program: p.Program, version: p.Version, sure: p.Sure}
			if p.Proof != nil && len(p.Proof.Seen) > 0 {
				r.program, r.version = p.Proof.Seen[0].Name, strings.TrimSpace(p.Proof.Seen[0].Before+" is now "+p.Proof.Seen[0].Now)
			}
			for i, x := range p.Programs {
				if i < 3 {
					r.was += " " + x.Name
					r.about += " " + strings.ReplaceAll(cmp.Or(x.Condition, "no condition"), "\n", ", ") + ";"
				}
			}
			by[r]++
			example[r] = p.CVE
		}
		for _, r := range slices.SortedFunc(maps.Keys(by), func(a, b reason) int { return cmp.Or(by[b]-by[a], cmp.Compare(a.program, b.program)) })[:min(60, len(by))] {
			fmt.Printf("  %4d  sure %-5v  %s  %s  (such as %s; the finding was about%s:%s)\n", by[r], r.sure, r.program, r.version, example[r], r.was, r.about)
		}
	}
}
