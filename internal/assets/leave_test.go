package assets

import (
	"maps"
	"slices"
	"testing"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// The ID of a host that only reports know was made for one asset, and what was decided under it before the others came is
// about that one. So it keeps the ID when it is separated, and takes the decisions along when it moves.
func TestTheFirstKeepsItsDecisions(t *testing.T) {
	at := func(b *bench, name string) int {
		return slices.IndexFunc(b.set.all, func(a *Asset) bool { return a.Scanner+" "+a.Name == name })
	}
	is := func(what string, b *bench, former map[string]string, want map[string]string) {
		t.Helper()
		for name, id := range want {
			if got := b.set.all[at(b, name)].Host; got != id {
				t.Errorf("%s: %s is %s, want %s", what, name, got, id)
			}
		}
		if !maps.Equal(b.set.Former, former) {
			t.Errorf("%s: %v lead to others, want %v", what, b.set.Former, former)
		}
	}
	separate := func(b *bench, name string) {
		t.Helper()
		c := b.set.Change()
		if err := c.Separate(c.now[at(b, name)], b.handed()); err != nil {
			t.Fatal(err)
		}
		b.save(c)
	}
	two := func() *bench {
		b := newBench(t)
		b.take(host("nessus", "first", "10.0.0.1", "uuid", "CVE-2026-1"))
		b.take(host("trivy", "second", "10.0.0.2", "", "CVE-2026-1"))
		return b
	}
	none := map[string]string{}
	b := two()
	b.join(1, "host:first")
	separate(b, "Nessus first")
	is("the first of two", b, none, map[string]string{"Nessus first": "host:first", "Trivy second": "host:second"})
	if first, second := b.set.all[0], b.set.all[1]; !first.Alone || first.Agreed || second.Was != "" || b.doubles() != "" {
		t.Errorf("%+v, %+v, %s", first, second, b.doubles())
	}

	b = two()
	b.join(0, "host:second") // the older one was joined in
	separate(b, "Trivy second")
	is("the later one, whose ID it is", b, none, map[string]string{"Nessus first": "host:first", "Trivy second": "host:second"})

	b = two()
	b.take(host("greenbone", "third", "10.0.0.3", "", "CVE-2026-1"))
	b.join(1, "host:first")
	b.join(2, "host:first")
	separate(b, "Nessus first")
	is("the first of three", b, map[string]string{"host:third": "host:second"}, map[string]string{"Nessus first": "host:first", "Trivy second": "host:second", "Greenbone third": "host:second"})
	separate(b, "Trivy second")
	is("and the first of the others", b, none, map[string]string{"Nessus first": "host:first", "Trivy second": "host:second", "Greenbone third": "host:third"})

	// Both have the name that the ID was made from: it belongs to the one that was there first, whichever is separated.
	for _, name := range []string{"Nessus first", "Trivy first"} {
		b = newBench(t)
		b.take(host("nessus", "first", "10.0.0.1", "", "CVE-2026-1"))
		b.take(host("trivy", "first", "10.0.0.1", "", "CVE-2026-1"))
		separate(b, name)
		is(name+" of two with one name", b, none, map[string]string{"Nessus first": "host:first", "Trivy first": "host:first~2"})
	}

	// It was only known by its address when the ID was made.
	b = newBench(t)
	b.take(host("nessus", "10.0.0.1", "10.0.0.1", "", "CVE-2026-1"))
	b.take(host("nessus", "first", "10.0.0.1", "", "CVE-2026-1"))
	b.take(host("trivy", "second", "10.0.0.2", "", "CVE-2026-1"))
	b.join(1, "host:10.0.0.1")
	separate(b, "Nessus first")
	is("with another name since", b, none, map[string]string{"Nessus first": "host:10.0.0.1", "Trivy second": "host:second"})

	b = newBench(t)
	finding := report.Finding{CVE: "CVE-2026-1", Package: "p", Installed: "1", Severity: "High"}
	b.take(image("trivy", "shop:1", finding))
	b.take(image("grype", "store:1", finding))
	b.join(1, "image:shop:1")
	separate(b, "Trivy shop:1")
	is("images", b, none, map[string]string{"Trivy shop:1": "image:shop:1", "Grype store:1": "image:store:1"})

	// Joined with another host, it takes its decisions there.
	b = two()
	b.take(host("greenbone", "third", "10.0.0.3", "", "CVE-2026-1"))
	b.join(1, "host:first")
	b.join(0, "host:third")
	is("moved", b, map[string]string{"host:first": "host:third"}, map[string]string{"Nessus first": "host:third", "Trivy second": "host:second", "Greenbone third": "host:third"})
	separate(b, "Nessus first")
	is("moved and separated", b, none, map[string]string{"Nessus first": "host:first", "Trivy second": "host:second", "Greenbone third": "host:third"})
}

// An asset that was joined with the wrong host takes the decisions of its own along when a person corrects that. What
// people decided about the wrong host stays there, and does not come to the right one.
func TestDecisionsLeaveTheWrongHost(t *testing.T) {
	wazuh := triage.Make([]triage.Host{agent("001", "wrong", "10.0.0.8", "active"), agent("002", "right", "10.0.0.9", "active")}, map[string][]triage.Finding{
		"CVE-2026-1": {{Host: 0, Level: 3, Score: 75, Day: 20000}, {Host: 1, Level: 3, Score: 75, Day: 20000}}})
	start := func() *bench {
		b := newBench(t)
		b.take(host("nessus", "first", "10.0.0.1", "uuid", "CVE-2026-1"))
		b.wazuh = wazuh
		c := b.set.Change()
		if err := c.Join(c.now[0], "001@wrong", b.handed()); err != nil {
			t.Fatal(err)
		}
		b.save(c)
		return b
	}
	decided := []triage.Event{
		{ID: "own", CVE: "CVE-2026-1", Scope: "host", Value: "host:first", Hosts: []string{"host:first"}},
		{ID: "there", CVE: "CVE-2026-1", Scope: "host", Value: "001@wrong", Hosts: []string{"001@wrong"}},
	}
	on := func(b *bench) (out []string) {
		inv := *b.wazuh
		inv.Former = b.set.Former
		for _, e := range inv.Translate(decided).All() {
			if e.Hosts[0] != e.Value {
				t.Error(e.ID, e.Hosts, e.Value)
			}
			out = append(out, e.Value)
		}
		return out
	}
	do := func(b *bench, what func(*Change, *Asset) error) {
		t.Helper()
		c := b.set.Change()
		if err := what(c, c.now[0]); err != nil {
			t.Fatal(err)
		}
		b.save(c)
	}
	is := func(what string, b *bench, want ...string) {
		t.Helper()
		if got := on(b); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v (%v)", what, got, want, maps.Collect(maps.All(b.set.Former)))
		}
	}
	b := start()
	is("joined with the wrong one", b, "001@wrong", "001@wrong")
	do(b, func(c *Change, a *Asset) error { return c.Join(a, "002@right", b.handed()) })
	is("moved to the right one", b, "002@right", "001@wrong")
	do(b, func(c *Change, a *Asset) error { return c.Join(a, "001@wrong", b.handed()) })
	is("and back", b, "001@wrong", "001@wrong")
	do(b, func(c *Change, a *Asset) error { return c.Join(a, "002@right", b.handed()) })
	do(b, func(c *Change, a *Asset) error { return c.Separate(a, b.handed()) })
	is("separated after a move", b, "host:first", "001@wrong")
	if got := b.set.all[0]; got.Host != "host:first" || len(b.set.Former) != 0 {
		t.Error(got.Host, b.set.Former)
	}

	// Another asset with the same ID of before is still on the wrong host: its decisions are the same, so they stay.
	b = newBench(t)
	b.take(host("nessus", "first", "10.0.0.1", "uuid", "CVE-2026-1"))
	b.take(host("trivy", "first", "10.0.0.1", "uuid", "CVE-2026-1"))
	if b.set.all[0].Host != b.set.all[1].Host {
		t.Fatal("two hosts")
	}
	b.wazuh = triage.Make([]triage.Host{agent("001", "first", "10.0.0.1", "active"), agent("002", "right", "10.0.0.9", "active")}, map[string][]triage.Finding{"CVE-2026-1": {{Host: 0, Level: 3, Score: 75, Day: 20000}}})
	b.save(b.set.Meet(nil, b.wazuh))
	decided[1].Value, decided[1].Hosts = "001@first", []string{"001@first"}
	is("both joined", b, "001@first", "001@first")
	do(b, func(c *Change, a *Asset) error { return c.Join(a, "002@right", b.handed()) })
	is("one of two moved", b, "001@first", "001@first")
	do(b, func(c *Change, a *Asset) error {
		return c.Join(c.now[slices.IndexFunc(c.now, func(a *Asset) bool { return a.Host == "001@first" })], "002@right", b.handed())
	})
	is("the other one too", b, "002@right", "001@first")

	// An ID from before the last one goes along as well, with a move and with a separation.
	for _, separate := range []bool{false, true} {
		b = newBench(t)
		b.take(host("nessus", "first", "10.0.0.1", "uuid", "CVE-2026-1"))
		b.take(host("trivy", "second", "10.0.0.2", "other", "CVE-2026-1"))
		first := func(c *Change) *Asset {
			return c.now[slices.IndexFunc(c.now, func(a *Asset) bool { return a.Name == "first" })]
		}
		c := b.set.Change()
		if err := c.Join(first(c), "host:second", b.handed()); err != nil {
			t.Fatal(err)
		}
		b.save(c)
		c = b.set.Change()
		c.Remove(c.now[slices.IndexFunc(c.now, func(a *Asset) bool { return a.Name == "second" })], b.handed())
		b.save(c)
		b.wazuh = wazuh
		do(b, func(c *Change, a *Asset) error { return c.Join(a, "001@wrong", b.handed()) })
		decided[1].Value, decided[1].Hosts = "001@wrong", []string{"001@wrong"}
		is("an older ID", b, "001@wrong", "001@wrong")
		if separate {
			do(b, func(c *Change, a *Asset) error { return c.Separate(a, b.handed()) })
			is("an older ID, separated", b, b.set.all[0].Host, "001@wrong")
			do(b, func(c *Change, a *Asset) error { return c.Join(a, "001@wrong", b.handed()) })
		}
		do(b, func(c *Change, a *Asset) error { return c.Join(a, "002@right", b.handed()) })
		is("an older ID, moved", b, "002@right", "001@wrong")
	}
}
