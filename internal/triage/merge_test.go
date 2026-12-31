package triage

import (
	"slices"
	"testing"
)

func names(inv *Inventory) (hosts, cves []string) {
	for _, h := range inv.Hosts {
		hosts = append(hosts, h.ID)
	}
	for _, c := range inv.CVEs {
		cves = append(cves, c.ID)
	}
	return
}

func TestMerge(t *testing.T) {
	b := NewBuilder()
	a, c := Host{ID: "a", Name: "A", OS: "Ubuntu 22.04"}, Host{ID: "c", Name: "C", OS: "Ubuntu 22.04"}
	add(t, b, a, Record{CVE: "Z", Severity: "High", Score: score(7), Package: "p", Condition: "Package less than 1", Seen: now, Evaluating: true})
	add(t, b, a, Record{CVE: "Y", Severity: "High", Score: score(7), Package: "p", Seen: now})
	add(t, b, c, Record{CVE: "Z", Severity: "Low", Score: score(2), Package: "p", Seen: now.Add(-9 * day), Evaluating: true})
	prev := b.Finish(now)
	b = NewBuilder()
	add(t, b, c, Record{CVE: "X", Severity: "Low", Score: score(2), Package: "p", Seen: now})
	add(t, b, a, Record{CVE: "Z", Severity: "Low", Score: score(3), Package: "p", Condition: "Package less than 2", Seen: now.Add(-2 * day)})
	part := b.Finish(now)
	code := func(inv *Inventory, cve, host string) uint16 {
		if p := inv.Finding(inv.CVE(cve), inv.Host(host)); p >= 0 {
			return inv.Code[p]
		}
		return 0
	}

	// Host a was read completely, host c only in part.
	next, added := Merge(prev, part, []How{Grow, Replace}, false)
	if hosts, cves := names(next); !slices.Equal(hosts, []string{"a", "c"}) || !slices.Equal(cves, []string{"Z", "X"}) {
		t.Errorf("the order changed: %v %v", hosts, cves)
	}
	if code(next, "Z", "a") != 1*128+31 || code(next, "Z", "c") != 1*128+21 || code(next, "X", "c") == 0 || next.Count() != 3 {
		t.Errorf("findings %v %v", next.On, next.Code)
	}
	if !slices.Equal(added, []bool{false, true}) {
		t.Errorf("added %v", added)
	}
	z := next.CVEs[0]
	if z.Evaluating != 1 || z.Fixes["Ubuntu 22.04"].Version != "2" {
		t.Errorf("%+v", z)
	}
	if Same(prev, next) || !Same(next, next) {
		t.Error("the difference was not seen")
	}

	// A part of the records cannot lower or remove anything, only move the first day back.
	next, added = Merge(prev, part, []How{Grow, Grow}, false)
	if p := next.Finding(0, 0); next.Code[p] != 3*128+71 || next.Seen[p] != uint16(now.Unix()/86400)-2 || next.Count() != 4 || !slices.Equal(added, []bool{false, true}) {
		t.Errorf("findings %v %v %v", next.On, next.Code, added)
	}
	// Reading the same again changes nothing.
	if again, _ := Merge(next, part, []How{Grow, Grow}, false); !Same(next, again) {
		t.Error("not the same after the second time")
	}
	// A full read says everything about a CVE, but not about the package on a host whose list is not believed.
	b = NewBuilder()
	add(t, b, c, Record{CVE: "Z", Severity: "Low", Score: score(3), Package: "q", Condition: "Package less than 3", Seen: now})
	ok := b.AddHost(&a) == nil
	part = b.Finish(now)
	for held, want := range map[How]int{Hold: 2, Replace: 1} {
		how := []How{Replace, Replace}
		how[part.Host("a")] = held
		if next, _ = Merge(prev, part, how, true); !ok || len(next.CVEs[next.CVE("Z")].Conditions) != want {
			t.Errorf("%d: %+v", held, next.CVEs)
		}
	}
	// A host that a full read does not have is gone.
	only := read(t, now, "c none Z")
	if next, _ = Merge(prev, only, []How{Replace}, true); len(next.Hosts) != 1 || next.Count() != 1 || next.CVEs[0].ID != "Z" {
		t.Errorf("after a full read: %+v", next.Hosts)
	}
}

// A change in what is not checked makes an inventory another one, also when it is the only change. Else the old one stays.
func TestWhatIsNotCheckedCounts(t *testing.T) {
	with := func(change func(*Checks, *Misfit, *Misfit)) *Inventory {
		inv := Make([]Host{{ID: "001@a", Name: "a", Agent: &Agent{Status: "active"}}}, map[string][]Finding{"CVE-1": {{Host: 0, Level: 3}}})
		old, none := Misfit{N: 1, Name: "x", Version: "1", Now: "2", With: 5, Of: 6}, Misfit{N: 1, Name: "y", Version: "1", With: 5, Of: 6}
		c := &Checks{At: 1000, Listed: map[string]string{"001": "1000"}, Lost: map[string]string{}, Absent: map[string]Without{}}
		change(c, &old, &none)
		c.Fit = &Fit{At: 1000, Old: map[string]Misfit{"001": old}, None: map[string]Misfit{"001": none}}
		inv.Checks = c
		return inv
	}
	before := with(func(*Checks, *Misfit, *Misfit) {})
	if !Same(before, with(func(*Checks, *Misfit, *Misfit) {})) {
		t.Fatal("nothing has changed")
	}
	for what, change := range map[string]func(*Checks, *Misfit, *Misfit){
		"no programs":     func(c *Checks, _, _ *Misfit) { c.Listed["001"] = "" },
		"a lost list":     func(c *Checks, _, _ *Misfit) { c.Lost["001"] = "libc6" },
		"a program":       func(c *Checks, _, _ *Misfit) { c.Absent["001"] = Without{Name: "x"} },
		"reported old":    func(_ *Checks, old, _ *Misfit) { old.N = 0 },
		"not judged":      func(_ *Checks, _, none *Misfit) { none.N = 0 },
		"another number":  func(_ *Checks, old, _ *Misfit) { old.N = 2 },
		"another name":    func(_ *Checks, old, _ *Misfit) { old.Name = "z" },
		"another version": func(_ *Checks, old, _ *Misfit) { old.Version = "3" },
		"installed now":   func(_ *Checks, old, _ *Misfit) { old.Now = "3" },
		"other hosts":     func(_ *Checks, old, _ *Misfit) { old.With = 4 },
		"all of them":     func(_ *Checks, old, _ *Misfit) { old.Of = 7 },
	} {
		if Same(before, with(change)) {
			t.Error(what)
		}
	}
}
