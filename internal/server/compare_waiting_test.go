package server

import (
	"cmp"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// control prints what this version says about cases that nobody disputes, so that two equal outputs cannot come from the same
// rule twice. Nothing is repaired in the first two. The version f07242f says "fixed" to all.
func control(t *testing.T) {
	const system = "Red Hat Enterprise Linux 9.4 (Plow)"
	b := triage.NewBuilder()
	ok(t, b.AddHost(&triage.Host{ID: "001@control", Name: "control", OS: system, Agent: &triage.Agent{Status: "active"}}))
	inv := b.Finish(time.Now())
	const limit = "Package less than 5.14.0-427.20.1.el9_4"
	for _, c := range []struct{ what, condition, versions, asked, now string }{
		{"the first kernel of a release is still installed, below the limit", limit, "5.14.0-362.8.1.el9_4\n5.14.0-427.el9_4\n5.14.0-427.13.1.el9_4", "", "5.14.0-427.el9_4"},
		{"a newer kernel of Red Hat 9, and nobody names a limit", "Package default status", "5.14.0-427.13.1.el9_4", "5.14.0-427.13.1.el9_4", "5.14.0-427.16.1.el9_4"},
		{"a kernel above the limit: a real repair", limit, "5.14.0-427.13.1.el9_4", "", "5.14.0-427.22.1.el9_4"},
	} {
		inv.Hosts[0].Agent.Kernel = &triage.Uname{Release: c.now + ".x86_64"} // what is installed runs too
		p := &triage.Pending{Change: triage.Change{CVE: "CVE-1", Host: "001@control"}, Version: c.asked, Programs: []triage.Program{{Name: "kernel-core", Condition: c.condition, Versions: c.versions}}}
		triage.StillThere(slices.Values([]*triage.Pending{p}), inv, func([]string, []string) map[string]map[string][]string {
			return map[string]map[string][]string{"001": {"kernel-core": {c.now}}}
		}, func(_ *triage.Pending, v triage.Verdict, left triage.Left) {
			word := "NOT fixed (" + left.Why + ")"
			if v == triage.Gone {
				word = "fixed"
			}
			fmt.Printf("CONTROL  %s: %s\n", c.what, word)
		})
	}
}

// TestCompareFixesThatWait counts what the rule of this version makes of all findings that Wazuh does not report any more, on a
// COPY of the database of a real site and with the lists of programs of its Wazuh. It only reads, and names no host. The
// environment is that of the site with DATABASE_URL of the copy and COMPARE_FIXES=yes.
func TestCompareFixesThatWait(t *testing.T) {
	control(t)
	if os.Getenv("COMPARE_FIXES") != "yes" {
		t.Skip("only on a copy of the database of a real site")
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
	inv := snapshot.Inventory
	rows, err := s.db.Pending(t.Context())
	ok(t, err)
	// What the agents say about their kernels is not in the copy of an earlier version.
	names := map[string]*triage.Uname{}
	for _, a := range reader.Kernels(t.Context()) {
		names[a.ID] = a.Kernel
	}
	for n := range inv.Hosts {
		if h := &inv.Hosts[n]; h.Agent != nil {
			agent := *h.Agent
			agent.Kernel, h.Agent = names[triage.AgentID(h.ID)], &agent
		}
	}
	// Only a complete read of this version counts the records without a package. COMPARE_UNNAMED says how many there are.
	bare, _ := strconv.Atoi(os.Getenv("COMPARE_UNNAMED"))
	for i := range rows {
		if rows[i].SaysUnnamed() {
			bare++
		}
	}
	for i := range inv.CVEs {
		if inv.CVEs[i].Pkg == "Unknown package" {
			bare++
		}
	}
	inv.Unnamed = &bare
	fmt.Printf("\n%d agents say which kernel runs, of %d hosts. Signs of records without a package: %d. The list of exploited CVEs is not used: only critical ones count as grave.\n", len(names), len(inv.Hosts), bare)
	quiet := &triage.Quiet{Exploited: func(string) bool { return false }}

	family := func(p *triage.Pending) string {
		n := inv.Host(p.Host)
		if n < 0 {
			return "(the host is gone)"
		}
		return triage.OSFamily(inv.Hosts[n].OS)
	}
	// Apart from the code that is measured, so that this file fits earlier versions too.
	kernels := regexp.MustCompile(`^(?:kernel(?:-.*)?|bpftool|perf|python3-perf|rv|rtla|libperf(?:-.*)?|kpatch-patch(?:-.*)?)$`)
	kernel := func(p *triage.Pending) bool {
		return family(p) == "Red Hat Enterprise Linux 9" && slices.ContainsFunc(p.Programs, func(x triage.Program) bool { return kernels.MatchString(x.Name) })
	}
	states, tried := map[string]int{}, []*triage.Pending{}
	for i := range rows {
		p := &rows[i]
		n := inv.Host(p.Host)
		if n < 0 {
			states["the host is gone, nothing happens"]++
			continue
		}
		if k := inv.CVE(p.CVE); k >= 0 && inv.Finding(k, n) >= 0 && p.Kept.IsZero() {
			states["it is reported again, so it is simply open"]++
			continue
		}
		switch {
		case !p.Kept.IsZero():
			states["shown as open already"]++
		case inv.Hosts[n].HeldSince != "":
			states["waits, because its host is held"]++
		default:
			states["waits"]++
		}
		one := []triage.Pending{*p}
		app.Noted(inv, inv, one)
		*p = one[0]
		p.Grave = quiet.Never(p.CVE, max(p.Severity, int(p.Code>>7)))
		tried = append(tried, p)
	}
	// The fixes that are recorded already, without what is open again. Earlier versions did not note their programs.
	recorded := map[*triage.Pending]bool{}
	fixes, err := s.db.FixesSince(t.Context(), time.Now().AddDate(0, 0, -30).Format(time.DateOnly))
	ok(t, err)
	unknown := 0
	for _, c := range fixes {
		n := inv.Host(c.Host)
		if n < 0 {
			unknown++
			continue
		}
		if k := inv.CVE(c.CVE); k >= 0 && inv.Finding(k, n) >= 0 {
			continue
		}
		p := &triage.Pending{Change: c, Programs: inv.ProgramsOf(c.CVE, &inv.Hosts[n])}
		if p.Programs == nil {
			unknown++
			continue
		}
		recorded[p] = true
		tried = append(tried, p)
	}
	print := func(title string, count map[string]int) {
		fmt.Println(title)
		for _, text := range slices.Sorted(maps.Keys(count)) {
			fmt.Printf("  %6d  %s\n", count[text], text)
		}
	}
	print(fmt.Sprintf("\nWAITING ROWS on the copy: %d", len(rows)), states)

	words := map[triage.Verdict]string{triage.Gone: "1 fixed", triage.There: "2 open, surely with the flaw", triage.Unsure: "3 open, nobody can tell", triage.System: "4 open, no package", triage.Unasked: "5 waits, no list of this host", triage.NoList: "6 open, no lists", triage.Updated: "7 gone with the new version"}
	number := regexp.MustCompile(`\d[\w.+~:-]*`)
	all, by, red, why, again := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	old, stuck, stuckOld := map[string]int{}, map[string]int{}, map[string]int{}
	// Windows itself, worked out here and not by the rule: the build of the host against the limits of its own line.
	windows, windowsBy, cut := map[string]int{}, map[string]int{}, map[string]int{}
	named := regexp.MustCompile(`(?i)^(?:microsoft )?windows .*\s(\d+\.\d+\.\d{4,5}(?:\.\d+)*)$`)
	limits := regexp.MustCompile(`(?i)less than (?:or equal to )?(\d+\.\d+\.\d{4,5})\.(\d+)`)
	ofHost := regexp.MustCompile(`(\d+\.\d+\.\d{4,5})(?:\.(\d+))?$`)
	itself := func(p *triage.Pending) string {
		if !slices.ContainsFunc(p.Programs, func(x triage.Program) bool { return named.MatchString(x.Name) }) {
			return ""
		}
		build := ofHost.FindStringSubmatch(inv.Hosts[inv.Host(p.Host)].OS)
		if build == nil || build[2] == "" {
			return "no build is known"
		}
		text := ""
		for _, x := range p.Programs {
			text += x.Condition + "\n" + x.Others + "\n"
		}
		if k := inv.CVE(p.CVE); k >= 0 {
			for _, c := range inv.CVEs[k].Conditions {
				text += c.Text + "\n" + c.Others + "\n"
			}
		}
		have, _ := strconv.Atoi(build[2])
		found, below := false, false
		for _, m := range limits.FindAllStringSubmatch(text, -1) {
			if m[1] == build[1] {
				limit, _ := strconv.Atoi(m[2])
				found, below = true, below || have < limit
			}
		}
		switch {
		case below:
			return "below a limit of its line"
		case found:
			return "at or above every limit of its line"
		}
		return "no limit for its line"
	}
	type about struct{ cve, program, version string }
	silent := map[about][]*triage.Pending{}
	ask := scan.Asker(t.Context(), reader)
	asked, listed := 0, 0
	absent, whole := map[string]int{}, regexp.MustCompile(`^(?:linux-|kernel).*\d+\.\d+\.\d+`)
	var lists map[string]map[string][]string
	triage.StillThere(slices.Values(tried), inv, func(agents, names []string) map[string]map[string][]string {
		got := ask(agents, names)
		asked, listed, lists = len(agents), len(got), got
		return got
	}, func(p *triage.Pending, v triage.Verdict, left triage.Left) {
		word := words[v]
		if word == "" {
			word = fmt.Sprint("8 another word: ", v)
		}
		// A repair as far as the versions tell, that only the barrier holds back: somebody was reported with this version.
		if what := itself(p); what != "" && !recorded[p] {
			windows["all"]++
			windows[what+": "+word]++
			windowsBy[family(p)+", "+what]++
		}
		if !recorded[p] {
			// Which lists of versions are not whole. A version before did not say so, and left them out.
			empty, some := false, false
			for _, x := range p.Programs {
				if !x.System && !named.MatchString(x.Name) {
					some = true
					empty = empty || x.Versions == "" || x.Noted > 1
				}
			}
			if some && empty {
				cut["a list is cut or left out: "+word]++
			} else if some {
				cut["all lists are whole: "+word]++
			}
			if strings.HasPrefix(left.Why, "nobody noted all versions") {
				cut["HELD OPEN BY THIS ALONE, "+family(p)]++
				if p.Severity >= len(triage.Levels)-1 {
					cut["HELD OPEN BY THIS ALONE, critical"]++
				}
			}
		} else if strings.HasPrefix(left.Why, "nobody noted all versions") {
			cut["RECORDED FIXES HELD OPEN BY THIS ALONE, "+family(p)]++
		}
		barrier := strings.HasPrefix(left.Why, "the CVE was reported for this version, although")
		if recorded[p] {
			if old[word]++; barrier {
				stuckOld[family(p)]++
			}
			return
		}
		if barrier {
			stuck[family(p)]++
			stuck["all"]++
			if p.Severity >= len(triage.Levels)-1 {
				stuck["all, critical"]++
			}
			if others := inv.Reports(p.CVE, left.Name, left.Version); others {
				stuck["all, and another host is reported with this version today"]++
			}
		}
		if list, known := lists[triage.AgentID(p.Host)]; known {
			packages, there, named := 0, false, false
			for _, x := range p.Programs {
				if !x.System {
					packages++
					there = there || len(list[x.Name]) > 0
					named = named || whole.MatchString(x.Name)
				}
			}
			kind := "several possible packages"
			if packages == 1 {
				kind = "one possible package"
			}
			if named {
				kind += ", a kernel with its version in the name"
			}
			if packages > 0 && !there {
				absent["all"]++
				absent[kind]++
				absent["now: "+word]++
			}
		}
		all[word]++
		by[family(p)+": "+word]++
		if kernel(p) {
			red[word]++
		}
		if !p.Kept.IsZero() {
			again[word]++
		}
		if text, _, _ := strings.Cut(left.Why, ": "); v == triage.There || v == triage.Unsure {
			why[word+": "+number.ReplaceAllString(text, "N")]++
			if !inv.Reports(p.CVE, left.Name, left.Version) {
				k := about{p.CVE, left.Name, left.Version}
				silent[k] = append(silent[k], p)
			}
		}
	})
	fmt.Printf("%d hosts asked, %d gave a list\n", asked, listed)
	// The same with one record without a package on the site: then a missing package proves nothing for rows from before.
	strict, waiting := map[string]int{}, []*triage.Pending{}
	for _, p := range tried {
		if !recorded[p] {
			waiting = append(waiting, p)
		}
	}
	one := 1
	inv.Unnamed = &one
	triage.StillThere(slices.Values(waiting), inv, func(_, _ []string) map[string]map[string][]string { return lists }, func(p *triage.Pending, v triage.Verdict, left triage.Left) {
		strict[cmp.Or(words[v], "8 another word")]++
	})
	inv.Unnamed = &bare
	if asked > 0 && listed == 0 {
		t.Fatal("no lists, so the numbers would mean nothing")
	}
	print("WHAT THE RULE OF THIS VERSION SAYS, as if the time to confirm were over for all", all)
	print("THE SAME, IF THE SITE HAD ONE RECORD WITHOUT A PACKAGE", strict)
	print("OF THESE, shown as open already", again)
	print("KERNELS OF RED HAT 9 among them", red)
	print("NONE OF THE POSSIBLE PACKAGES IS ON THE HOST", absent)
	print("WINDOWS ITSELF, by the build of the host as this program reads it, and the word of the rule", windows)
	print("WINDOWS ITSELF by system", windowsBy)
	print("LISTS OF VERSIONS of programs", cut)
	print("HELD BACK BY THE BARRIER ALONE (above the limit, but reported with this version on some host)", stuck)
	print(fmt.Sprintf("RECORDED FIXES of 30 days, %d; %d of them cannot be checked", len(fixes), unknown), old)
	print("OF THESE held back by the barrier alone", stuckOld)
	print("BY SYSTEM", by)
	print("WHY OPEN", why)
	leaving, leavingRed := 0, 0
	for _, list := range silent {
		if len(list) < 3 {
			continue
		}
		leaving += len(list)
		for _, p := range list {
			if kernel(p) {
				leavingRed++
			}
		}
	}
	fmt.Printf("OPEN, BUT REPORTED BY NOBODY on three hosts or more: %d, of these kernels of Red Hat 9: %d. These are the ones that can leave after the quiet days, except critical ones, exploited ones and these kernels.\n", leaving, leavingRed)
}
