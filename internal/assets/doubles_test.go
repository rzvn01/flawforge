package assets

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// join is what a person does with one click.
func (b *bench) join(at int, to string) {
	b.Helper()
	c := b.set.Change()
	if err := c.Join(c.now[at], to, b.handed()); err != nil {
		b.Fatal(err)
	}
	b.save(c)
}

func (b *bench) doubles() string {
	var out []string
	for _, x := range b.set.Doubles(b.wazuh) {
		out = append(out, fmt.Sprintf("%s=%s %s %v/%v joined %v", x.Host, x.Other, x.Why, x.Here, x.There, x.Joined))
	}
	return strings.Join(out, "; ")
}

func (b *bench) meet(wazuh *triage.Inventory) {
	before := b.wazuh
	b.wazuh = wazuh
	b.save(b.set.Meet(before, wazuh))
}

func fleet(hosts ...triage.Host) *triage.Inventory { return triage.Make(hosts, nil) }

// What contradicts is not joined by itself, whichever comes first. A person sees it, and joins it or says that it is not.
func TestWhatContradictsIsNotJoined(t *testing.T) {
	for _, c := range []struct{ what, agent, agentAt, name, at, want string }{
		{"no domain, another address", "web", "10.0.0.1", "web", "10.0.0.2", OtherAddress},
		{"a domain on one side, another address", "web", "10.0.0.1", "web.example.org", "10.0.0.2", OtherAddress},
		{"the same address, another name", "web", "10.0.0.1", "db.example.org", "10.0.0.1", OtherName},
		{"the same address, another domain", "web.a.example", "10.0.0.1", "web.b.example", "10.0.0.1", OtherName},
		{"the whole name, another address", "web.example.org", "10.0.0.1", "WEB.example.org", "10.0.0.2", ""},
		{"no address on one side", "web", "", "web", "10.0.0.2", ""},
		{"no name on one side", "web", "10.0.0.1", "", "10.0.0.1", ""},
		{"the same name and address", "web", "10.0.0.1", "web.example.org", "10.0.0.1", ""},
	} {
		inv := fleet(agent("001", c.agent, c.agentAt, "active"))
		for _, wazuhFirst := range []bool{true, false} {
			b := newBench(t)
			b.wazuh = fleet()
			if wazuhFirst {
				b.wazuh = inv
			}
			got := b.take(host("nessus", c.name, c.at, "", "CVE-2026-7"))
			b.meet(inv)
			if joined := b.set.all[0].Host == "001@"+c.agent; joined != (c.want == "") || wazuhFirst && got.Host != b.set.all[0].Host {
				t.Errorf("%s, Wazuh first %v: it is %s", c.what, wazuhFirst, b.set.all[0].Host)
			}
			list := b.set.Doubles(inv)
			if c.want == "" {
				if len(list) > 0 || !b.set.all[0].Agreed {
					t.Errorf("%s: %+v", c.what, list)
				}
				continue
			}
			if len(list) != 1 || list[0].Why != c.want || list[0].Other != "001@"+c.agent || list[0].Joined {
				t.Fatalf("%s: %+v", c.what, list)
			}
			apart := *b
			b.join(0, list[0].Other)
			b.meet(inv)
			b.take(host("nessus", c.name, c.at, "", "CVE-2026-7"))
			if b.doubles() != "" || b.set.all[0].Host != "001@"+c.agent {
				t.Errorf("%s: a person joined it, and %s is asked, %s", c.what, b.doubles(), b.set.all[0].Host)
			}
			change := apart.set.Change()
			if err := change.Separate(change.now[0], apart.handed()); err != nil {
				t.Fatal(err)
			}
			apart.save(change)
			apart.meet(inv)
			if apart.doubles() != "" || apart.set.all[0].Host == "001@"+c.agent {
				t.Errorf("%s: a person said that they are two, and %s is asked, %s", c.what, apart.doubles(), apart.set.all[0].Host)
			}
		}
	}
}

// A host that is known without a domain as well has one all the same, once a report says which. The same name in another
// domain is another host then, also when the report has no address that could contradict.
func TestAnotherDomainBesideANameWithout(t *testing.T) {
	for _, c := range []struct{ what, name, at, want, asked string }{
		{"another domain, no address", "web.b.example", "", "host:web.b.example", ""},
		{"another domain, the same address", "web.b.example", "10.0.0.1", "host:web.b.example", "host:web.b.example=001@web name [web.b.example]/[web web.a.example] joined false"},
		{"the same domain", "WEB.a.example.", "", "001@web", ""},
		{"no domain", "web", "", "001@web", ""},
	} {
		b := newBench(t, agent("001", "web", "10.0.0.1", "active"))
		if got := b.take(host("nessus", "web.a.example", "10.0.0.1", "")); got.Host != "001@web" {
			t.Fatal("the first report:", got.Host)
		}
		if got := b.take(host("trivy", c.name, c.at, "")); got.Host != c.want || b.doubles() != c.asked {
			t.Errorf("%s: it is %s, and %q is asked", c.what, got.Host, b.doubles())
		}
		b.meet(b.wazuh)
		if got := b.set.all[1].Host; got != c.want || b.doubles() != c.asked {
			t.Errorf("%s, after a read of Wazuh: it is %s, and %q is asked", c.what, got, b.doubles())
		}
	}
}

// Wazuh is read after the reports: what the first of them says about a host counts for the next one in the same pass.
func TestTwoReportsMeetOneAgent(t *testing.T) {
	for _, c := range []struct{ what, agentAt, name, at, asked string }{
		{"another domain", "10.0.0.1", "web.b.example", "", ""},
		{"another address", "", "web", "10.0.0.2", "host:web=001@web address [10.0.0.2]/[10.0.0.1] joined false"},
	} {
		b := newBench(t)
		b.take(host("nessus", "web.a.example", "10.0.0.1", ""))
		b.take(host("trivy", c.name, c.at, ""))
		for range 2 {
			b.meet(fleet(agent("001", "web", c.agentAt, "active")))
			if one, two := b.set.all[0].Host, b.set.all[1].Host; one != "001@web" || two != "host:"+c.name || b.doubles() != c.asked {
				t.Errorf("%s: they are %s and %s, and %q is asked", c.what, one, two, b.doubles())
			}
		}
	}
}

// Joined once, an address that changes is no contradiction: a notebook gets a new one nearly every day.
func TestAnAddressThatChangesLater(t *testing.T) {
	b := newBench(t)
	b.wazuh = fleet(agent("001", "nb", "10.0.0.1", "active"))
	scan := func(at string) { b.take(host("nessus", "nb.example.org", at, "uuid", "CVE-2026-7")) }
	scan("10.0.0.5")
	if b.doubles() == "" || b.set.all[0].Host == "001@nb" {
		t.Fatal("joined at once:", b.set.all[0].Host)
	}
	b.meet(fleet(agent("001", "nb", "10.0.0.5", "active"))) // the agent says so too
	for i := range 5 {
		scan(fmt.Sprint("10.0.1.", i))
		b.meet(fleet(agent("001", "nb", fmt.Sprint("10.0.2.", i), "active")))
		if len(b.set.all) != 1 || b.set.all[0].Host != "001@nb" || b.doubles() != "" {
			t.Fatal(i, len(b.set.all), b.set.all[0].Host, b.doubles())
		}
	}
}

// An earlier version has joined some that contradict. They stay joined with their decisions, and a person is asked. Those
// that agree at the first read are never asked about, also when their address changes later.
func TestJoinsOfAnEarlierVersion(t *testing.T) {
	b := newBench(t)
	b.wazuh = fleet(agent("001", "web", "10.0.0.1", "active"), agent("002", "db", "10.0.0.2", "active"))
	b.take(host("nessus", "web", "10.0.0.9", "", "CVE-2026-7"))
	b.take(host("nessus", "db", "10.0.0.2", "", "CVE-2026-7"))
	b.join(0, "001@web")
	for _, a := range b.set.all {
		a.Agreed = false // it does not know this
	}
	b.meet(b.wazuh)
	asked := "001@web=001@web address [10.0.0.9]/[10.0.0.1] joined true"
	if b.doubles() != asked || b.set.all[0].Host != "001@web" {
		t.Fatal(b.doubles())
	}
	b.meet(fleet(agent("001", "web", "10.0.0.1", "active"), agent("002", "db", "10.0.0.77", "active")))
	if b.doubles() != asked {
		t.Error("later:", b.doubles())
	}
	apart := *b
	b.join(0, "001@web") // they are the same
	if b.doubles() != "" || b.set.all[0].Host != "001@web" {
		t.Error("said to be the same:", b.doubles())
	}
	c := apart.set.Change()
	if err := c.Separate(c.now[0], apart.handed()); err != nil {
		t.Fatal(err)
	}
	apart.save(c)
	apart.meet(apart.wazuh)
	if apart.doubles() != "" || apart.set.all[0].Host == "001@web" {
		t.Error("said to be two:", apart.doubles(), apart.set.all[0].Host)
	}
}

// A made-up site: how many of its hosts a person has to look at. Wazuh knows all by their name without a domain, as is
// usual, and a network scanner by the name with it.
func TestHowManyAreAskedAbout(t *testing.T) {
	const servers, cards, notebooks, renamed = 1000, 60, 400, 40 // 1,500
	r := rand.New(rand.NewPCG(1, 2))
	var hosts []triage.Host
	at := func(net, i int) string { return fmt.Sprintf("10.%d.%d.%d", net, i/250, i%250+1) }
	leases := r.Perm(4 * notebooks)
	add := func(name, address string) {
		hosts = append(hosts, agent(fmt.Sprintf("%04d", len(hosts)+1), name, address, "active"))
	}
	for i := range servers {
		add(fmt.Sprint("srv", i), at(1, i))
	}
	for i := range cards { // the agent names the other card
		add(fmt.Sprint("multi", i), at(2, i))
	}
	for i := range notebooks {
		add(fmt.Sprint("nb", i), at(4, leases[i]))
	}
	for i := range renamed { // the DNS has another name for the address
		add(fmt.Sprint("old", i), at(5, i))
	}
	b := newBench(t)
	b.wazuh = fleet(hosts...)
	c, h := b.set.Change(), b.handed()
	take := func(name, address string) {
		x := host("nessus", name+".example.org", address, "", "CVE-2026-7")
		if _, err := c.Take(&x, h); err != nil {
			t.Fatal(err)
		}
	}
	for i := range servers {
		take(fmt.Sprint("srv", i), at(1, i))
	}
	for i := range cards {
		take(fmt.Sprint("multi", i), at(3, i))
	}
	for i := range notebooks { // one in ten has another address since the scan
		lease := leases[i]
		if i%10 == 0 {
			lease = leases[notebooks+i]
		}
		take(fmt.Sprint("nb", i), at(4, lease))
	}
	for i := range renamed {
		take(fmt.Sprint("new", i), at(5, i))
	}
	b.save(c)
	b.meet(b.wazuh)
	began := time.Now()
	list := b.set.Doubles(b.wazuh)
	took := time.Since(began)
	count := func(what string) int {
		return len(slices.DeleteFunc(slices.Clone(list), func(x Double) bool { return !strings.HasPrefix(x.OtherName, what) }))
	}
	t.Logf("%d hosts: %d are asked about (%d with two network cards, %d notebooks, %d with another name), worked out in %s", len(hosts), len(list), count("multi"), count("nb"), count("old"), took)
	if len(list) != cards+notebooks/10+renamed || count("srv") != 0 {
		t.Error(len(list), count("srv"))
	}
}

// Two that only reports know: the one that was there first keeps its page, and all reports about the other one move.
func TestTwoThatOnlyReportsKnow(t *testing.T) {
	b := newBench(t)
	b.take(host("nessus", "web.example.org", "10.0.0.1", "", "CVE-2026-7"))
	b.take(host("greenbone", "web", "10.0.0.2", "", "CVE-2026-8"))
	list := b.set.Doubles(nil)
	if len(list) != 1 || list[0].Host != "host:web" || list[0].Other != "host:web.example.org" || fmt.Sprint(list[0].Assets) != fmt.Sprint([]string{b.set.all[1].ID}) {
		t.Fatalf("%+v", list)
	}
	b.join(1, list[0].Other)
	if b.doubles() != "" || has(b, "host:web.example.org") != "7 8" {
		t.Error(b.doubles(), has(b, "host:web.example.org"))
	}
}
