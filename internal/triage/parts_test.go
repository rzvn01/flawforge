package triage

import (
	"slices"
	"testing"
	"time"
)

func at2(id, name, ip string) Host {
	return Host{ID: id, Name: name, OS: "Ubuntu 22.04", Group: "Linux", Agent: &Agent{Status: "active", IP: ip, LastSeen: now.Format(time.RFC3339), Groups: []string{}}}
}

func partOf(t *testing.T, at time.Time, hosts []Host, records ...[]string) *Inventory {
	t.Helper()
	b := NewBuilder()
	for i := range hosts {
		if err := b.AddHost(&hosts[i]); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range records { // host, CVE, package, version, condition
		n := slices.IndexFunc(hosts, func(h Host) bool { return h.ID == r[0] })
		add(t, b, hosts[n], Record{CVE: r[1], Severity: "High", Score: score(7), Package: r[2], Version: r[3], Condition: r[4], Seen: at.Add(-9 * day)})
	}
	inv := b.Finish(at)
	inv.Agents = new(int)
	*inv.Agents = len(hosts)
	inv.Watch = &Watch{Full: at.Unix(), Agents: map[string]*Reading{}}
	return inv
}

func TestTheServerOfAnID(t *testing.T) {
	key := KeyOf("Branch office")
	for id, want := range map[string]string{"001@pc": "", key + ".001@pc": key, "image:registry.example.org/a": "", "host:abc": "", "12345678@pc.example.org": "", "001@abcd.example": "", "": "", key + ".": ""} {
		if got := ServerOf(id); got != want && id != key+"." {
			t.Errorf("%s: %q, expected %q", id, got, want)
		}
	}
	if id := OnServer(key, "001@pc"); OwnID(id) != "001@pc" || AgentID(id) != key+".001" || OwnID("001@pc") != "001@pc" || !IsManager(key+".000") || IsManager(key+".001") {
		t.Error("the IDs do not fit together")
	}
}

func TestCombine(t *testing.T) {
	key := KeyOf("second")
	on := func(id string) string { return OnServer(key, id) }
	first := partOf(t, now, []Host{at2("001@a", "a", "10.0.0.1"), at2("002@both", "both", "10.0.0.2"), at2("003@kiosk", "kiosk", "10.0.0.3")},
		[]string{"001@a", "CVE-1", "p", "1", "Package less than 2"}, []string{"002@both", "CVE-1", "p", "1", "Package less than 2"}, []string{"002@both", "CVE-2", "q", "1", "Package less than 2"})
	if Combine([]Part{{Inv: first}}) != first {
		t.Error("one server is not as it is")
	}
	second := partOf(t, now.Add(-time.Hour), []Host{at2(on("001@z"), "z", "10.0.0.1"), at2(on("009@BOTH"), "BOTH", "10.0.0.2"), at2(on("003@kiosk"), "kiosk", "10.0.0.4")},
		[]string{on("001@z"), "CVE-1", "p", "1.5", "Package less than 2"}, []string{on("009@BOTH"), "CVE-1", "other", "1", "Package less than 7"}, []string{on("009@BOTH"), "CVE-3", "r", "1", ""})
	count := first.Count() + second.Count()
	all := Combine([]Part{{Inv: first}, {Key: key, Name: "Second", Inv: second}})
	if all.Count() != count-1 || len(all.Hosts) != 5 || *all.Agents != 5 || all.Records != 6 {
		t.Fatalf("%d findings on %d hosts, %d agents, %d records", all.Count(), len(all.Hosts), *all.Agents, all.Records)
	}
	if all.Host(on("009@BOTH")) >= 0 || all.Host(on("003@kiosk")) < 0 || all.Host(on("001@z")) < 0 {
		t.Error("the wrong hosts are one")
	}
	n := all.Host("002@both")
	i := all.CVE("CVE-1")
	if names := all.NamesAt(i, all.Finding(i, n)); !slices.Equal(names, []string{"other", "p"}) {
		t.Errorf("the packages of both: %v", names)
	}
	if !all.Reports("CVE-1", "p", "1.5") || !all.Reports("CVE-1", "p", "1") {
		t.Error("what one server reports is not known for all")
	}
	// Only when both have looked again, something is gone.
	if at := all.ReadAt(&all.Hosts[n]); !at.Equal(time.Unix(now.Add(-time.Hour).Unix(), 0)) {
		t.Errorf("read at %v", at)
	}
	if at := all.ReadAt(&all.Hosts[all.Host("001@a")]); !at.Equal(time.Unix(now.Unix(), 0)) {
		t.Errorf("the first was read at %v", at)
	}
	// A change on one server that nobody has read yet holds the host up, whatever the other one says.
	both := &all.Hosts[n]
	if all.Behind(both) || all.partly(both) {
		t.Error("it is behind")
	}
	second.Watch.Agents[on("009")] = &Reading{Data: Mark{N: 1}, Look: Mark{N: 2}, Added: true, At: second.Watch.Full}
	if !all.Behind(both) || !all.partly(both) || all.Behind(&all.Hosts[all.Host("001@a")]) {
		t.Error("the change on one server does not count for its host alone")
	}
	delete(second.Watch.Agents, on("009"))
	if list := all.AgentsOf("002"); !slices.Equal(list, []string{"002", on("009")}) {
		t.Errorf("the agents of the machine: %v", list)
	}
	// The parts are as they were, also after reports came to it and something was kept.
	joined := Join(all, &Reports{Scanners: []string{Wazuh, "Trivy"}, Flaws: []Flaw{{CVE: "CVE-8", Pkg: "x", Installed: "1", Fixed: "2"}}, Places: []Place{{Host{ID: "001@a", Name: "a", OS: "Ubuntu 22.04"}, []Sheet{{2, "Ubuntu 22.04", []Hit{{0, 3 << 7, 1}}}}}}})
	if p := joined.Bare().Server(key); p == nil || p.Inv != second || joined.Base().FirstPart() != first {
		t.Error("the parts are lost with reports")
	}
	if first.Count() != 3 || second.Count() != 3 || first.Host("002@both") < 0 || second.Host(on("009@BOTH")) < 0 {
		t.Error("a part has changed")
	}

	// A machine that is known to be one stays so with another address, and is two again when it has another name.
	moved := partOf(t, now, []Host{at2(on("001@z"), "z", "10.0.0.1"), at2(on("009@BOTH"), "BOTH", "10.9.9.9")}, []string{on("009@BOTH"), "CVE-3", "r", "1", ""})
	next := Combine(all.With(Part{Key: key, Inv: moved}))
	if next.Host(on("009@BOTH")) >= 0 || len(Renamed(all, next)) != 0 {
		t.Error("another address made two of it")
	}
	if fresh := Combine([]Part{{Inv: first}, {Key: key, Inv: moved}}); fresh.Host(on("009@BOTH")) < 0 {
		t.Error("two addresses are one machine")
	}
	// Without its agent at the first server it goes on under the other ID.
	left := partOf(t, now, []Host{at2("001@a", "a", "10.0.0.1")}, []string{"001@a", "CVE-1", "p", "1", "Package less than 2"})
	last := Combine(next.With(Part{Inv: left}))
	renamed := Renamed(next, last)
	if len(renamed) != 1 || renamed["002@both"] != on("009@BOTH") {
		t.Fatalf("renamed: %v", renamed)
	}
	follow := next.Follow(last, renamed)
	if follow.Host("002@both") >= 0 || follow.Count() != next.Count() {
		t.Error("the inventory of before does not follow")
	}
	if gone, _, _ := Changes(follow, last, Options{}); len(gone) != 2 {
		t.Errorf("what only the first server had is forgotten: %+v", gone)
	}
}

// Each server has a list of agents of its own. Of a machine on two of them, the age of the status that is shown counts.
func TestTheStatusIsAsOldAsTheListItComesFrom(t *testing.T) {
	key := KeyOf("second")
	long := now.Add(-20 * day).Unix()
	seen := func(h Host, status AgentStatus, ago time.Duration) Host {
		h.Agent.Status, h.Agent.LastSeen = status, now.Add(-ago).Format(time.RFC3339)
		return h
	}
	for _, c := range []struct {
		first, second Host
		want          int64
	}{
		{seen(at2("002@both", "both", "10.0.0.2"), "active", 0), seen(at2(OnServer(key, "009@both"), "both", "10.0.0.2"), "active", 20*day), now.Unix()},
		{seen(at2("002@both", "both", "10.0.0.2"), "disconnected", 9*day), seen(at2(OnServer(key, "009@both"), "both", "10.0.0.2"), "active", 20*day), long},
	} {
		first := partOf(t, now, []Host{at2("001@a", "a", "10.0.0.1"), c.first})
		second := partOf(t, now, []Host{c.second, at2(OnServer(key, "001@z"), "z", "10.0.0.3")})
		first.Watch.Listed, second.Watch.Listed = now.Unix(), long
		all := Combine([]Part{{Inv: first}, {Key: key, Name: "Second", Inv: second}})
		if len(all.Hosts) != 3 {
			t.Fatalf("%d hosts", len(all.Hosts))
		}
		for id, want := range map[string]int64{"002@both": c.want, "001@a": now.Unix(), OnServer(key, "001@z"): long} {
			if at := all.StatusAt(&all.Hosts[all.Host(id)]); at.Unix() != want {
				t.Errorf("%s: %v, expected %v", id, at, time.Unix(want, 0))
			}
		}
	}
}

// Two machines with the same name and no certain sign that they are one stay two, whatever is missing.
func TestNotOneMachine(t *testing.T) {
	key := KeyOf("second")
	a := at2("001@pc", "pc", "10.0.0.1")
	for what, change := range map[string]func(*Host){
		"another address": func(h *Host) { h.Agent.IP = "10.0.0.2" }, "no address": func(h *Host) { h.Agent.IP = "" }, "this computer": func(h *Host) { h.Agent.IP = "127.0.0.1" }, "any": func(h *Host) { h.Agent.IP = "any" },
		"another system": func(h *Host) { h.OS = "Microsoft Windows 11 Pro 10.0.26100" }, "removed": func(h *Host) { h.Agent.Status = "removed" }, "never there": func(h *Host) { h.Agent.Status = "never_connected" }, "no agent": func(h *Host) { h.Agent = nil },
	} {
		b := at2(OnServer(key, "001@pc"), "pc", "10.0.0.1")
		change(&b)
		first := a
		if what == "this computer" {
			first.Agent = &Agent{Status: "active", IP: "127.0.0.1"}
		}
		all := Combine([]Part{{Inv: partOf(t, now, []Host{first})}, {Key: key, Inv: partOf(t, now, []Host{b})}})
		if len(all.Hosts) != 2 {
			t.Errorf("%s: they are one", what)
		}
	}
	twice := partOf(t, now, []Host{a, at2("002@pc", "pc", "10.0.0.1")})
	if all := Combine([]Part{{Inv: twice}, {Key: key, Inv: partOf(t, now, []Host{at2(OnServer(key, "001@pc"), "pc", "10.0.0.1")})}}); len(all.Hosts) != 3 {
		t.Error("one of two hosts with the same name was chosen")
	}
}
