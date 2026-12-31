package triage

import (
	"bytes"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

// known is a finding as somebody without any cleverness would keep it.
type known struct {
	code, seen uint16
	by         uint8
}

func table(inv *Inventory) map[string]known {
	out := map[string]known{}
	for i := range inv.CVEs {
		for p := inv.First[i]; p < inv.First[i+1]; p++ {
			out[inv.CVEs[i].ID+" "+inv.Hosts[inv.On[p]].ID] = known{inv.Code[p], inv.Seen[p], inv.Of(int(p))}
		}
	}
	return out
}

func randomWazuh(r *rand.Rand) *Inventory {
	b := NewBuilder()
	for h := range 1 + r.IntN(12) {
		host := &Host{ID: fmt.Sprintf("%03d@h%d", h, h), Name: fmt.Sprint("h", h), OS: "Ubuntu 22.04", Group: "Linux"}
		b.AddHost(host)
		for range r.IntN(20) {
			score := float64(r.IntN(100)) / 10
			b.Add(host, &Record{CVE: fmt.Sprint("CVE-1-", r.IntN(30)), Severity: Levels[r.IntN(5)], Score: &score, Package: fmt.Sprint("p", r.IntN(3)), Condition: []string{"", "Package less than 2." + fmt.Sprint(r.IntN(9)), "Package less than or equal to 3"}[r.IntN(3)],
				Seen: time.Unix(int64(20000+r.IntN(400))*86400, 0), Evaluating: r.IntN(4) == 0})
		}
	}
	return b.Finish(time.Unix(20500*86400, 0))
}

// Joined with any reports, every finding has the highest severity, the earliest day and all of its scanners; and the
// part of Wazuh comes out again exactly as it was.
func TestJoinIsLikeATable(t *testing.T) {
	for seed := range uint64(400) {
		r := rand.New(rand.NewPCG(seed, 1))
		var base *Inventory
		want := map[string]known{}
		if seed%5 > 0 {
			base = randomWazuh(r)
			want = table(base)
		}
		var before []byte
		if base != nil {
			before = encoded(base)
		}
		in := &Reports{Scanners: []string{Wazuh, "A", "B", "C"}}
		for i := range 50 {
			in.Flaws = append(in.Flaws, Flaw{CVE: fmt.Sprint("CVE-1-", i%35), Pkg: fmt.Sprint("p", i%4), Fixed: []string{"", "2.1", "1.5, 3.2"}[i%3]})
		}
		for h := range r.IntN(16) {
			id := fmt.Sprintf("%03d@h%d", h, h) // some are hosts of Wazuh
			p := Place{Host: Host{ID: id, Name: fmt.Sprint("h", h)}}
			for s := range 3 {
				if r.IntN(2) == 0 {
					continue
				}
				sheet := Sheet{Bit: 2 << s, Family: "x"}
				for range r.IntN(15) {
					hit := Hit{uint32(r.IntN(50)), uint16(r.IntN(5)*128 + r.IntN(102)), uint16(20000 + r.IntN(400))}
					sheet.Hits = append(sheet.Hits, hit)
					key := in.Flaws[hit.Flaw].CVE + " " + id
					k, ok := want[key]
					if !ok {
						k.seen = hit.Seen
					}
					want[key] = known{max(k.code, hit.Code), min(k.seen, hit.Seen), k.by | sheet.Bit}
				}
				p.Sheets = append(p.Sheets, sheet)
			}
			in.Places = append(in.Places, p)
		}
		inv := Join(base, in)
		if got := table(inv); !maps.Equal(got, want) {
			t.Fatalf("seed %d: got %v, want %v", seed, got, want)
		}
		if len(inv.On) != int(inv.First[len(inv.CVEs)]) || len(inv.First) != len(inv.CVEs)+1 {
			t.Fatalf("seed %d: the positions do not fit", seed)
		}
		for i := range inv.CVEs {
			if inv.CVE(inv.CVEs[i].ID) != i {
				t.Fatalf("seed %d: %s is not found", seed, inv.CVEs[i].ID)
			}
			if !slices.IsSortedFunc(inv.CVEs[i].Conditions, func(a, b Condition) int {
				return bytes.Compare([]byte(a.Pkg+"\x00"+a.Family), []byte(b.Pkg+"\x00"+b.Family))
			}) {
				t.Fatalf("seed %d: conditions are not in order", seed)
			}
		}
		if base == nil {
			if len(in.Places) > 0 && inv.Base() != nil {
				t.Fatalf("seed %d: Wazuh appeared from nowhere", seed)
			}
			continue
		}
		if !bytes.Equal(encoded(inv.Base()), before) || !bytes.Equal(encoded(base), before) {
			t.Fatalf("seed %d: the inventory of Wazuh changed", seed)
		}
		for i := range base.CVEs {
			for n := range base.Hosts {
				p := base.Finding(i, n)
				if day, yes := inv.WazuhHas(base.CVEs[i].ID, base.Hosts[n].ID); yes != (p >= 0) || yes && day > int(base.Seen[p]) {
					t.Fatalf("seed %d: WazuhHas is wrong", seed)
				}
			}
		}
	}
}

func TestFixText(t *testing.T) {
	for _, x := range [][3]string{{"", "", ""}, {"", "1.2.3", "1.2.3"}, {"", "1.2.3, 2.0.1", "2.0.1"}, {"", "v0.17.0", "0.17.0"}, {"", "1.10 || 1.9", "1.10"}, {"1", "will not fix", ""}, {"1:3.0.2-0ubuntu1.1", "1:3.0.2-0ubuntu1.18", "1:3.0.2-0ubuntu1.18"},
		{"3.0.2", "3.0.9, 3.1.1", "3.0.9"}, {"3.1.0", "3.0.9, 3.1.1", "3.1.1"}, {"v3.0.2", "v3.1.1, v3.0.9", "3.0.9"}, {"3.2", "3.0.9, 3.1.1", "3.1.1"}, {"1.0", "1.2 / 2.0", "1.2"}} {
		got := ""
		if fix := FixedIn(FixText(x[0], x[1], AnyOrder)); fix != nil {
			got = fix.Version
		}
		if got != x[2] {
			t.Errorf("%q: %q", x, got)
		}
	}
}

// Who says what about a package stays known: an update that Trivy asks for says nothing about a finding of Wazuh.
func TestConditionsKnowTheirScanner(t *testing.T) {
	b := NewBuilder()
	h := &Host{ID: "1@a", Name: "a", OS: "Ubuntu 22.04"}
	for cve, text := range map[string]string{"CVE-1": "Package less than 3.0.2-18", "CVE-2": "Package default status"} {
		b.Add(h, &Record{CVE: cve, Severity: "High", Package: "openssl", Condition: text})
	}
	place := Place{Host: Host{ID: "1@a", Name: "a", OS: "Ubuntu 22.04"}}
	flaws := []Flaw{{"CVE-1", "openssl", "3.0.2", "3.0.9", 0}, {"CVE-1", "libssl3", "3.0.2", "3.0.9, 3.1.1", 0}, {"CVE-1", "libssl3", "3.1.0", "3.0.9, 3.1.1", 0}, {"CVE-2", "openssl", "3.0.2", "3.0.9", 0}, {"CVE-3", "tar", "1", "", 0}}
	for i := range flaws {
		place.Sheets = append(place.Sheets, Sheet{Bit: 2 << (i % 2), Family: "Ubuntu 22.04", Hits: []Hit{{Flaw: uint32(i), Code: 400}}})
	}
	inv := Join(b.Finish(time.Now()), &Reports{Scanners: []string{Wazuh, "A", "B"}, Flaws: flaws, Places: []Place{place}})
	for cve, want := range map[string]string{
		"CVE-1": "[{libssl3 Ubuntu 22.04 Package less than 3.1.1 6  } {openssl Ubuntu 22.04 Package less than 3.0.2-18 3  }]",
		"CVE-2": "[{openssl Ubuntu 22.04 Package less than 3.0.9 5  }]", "CVE-3": "[{tar Ubuntu 22.04  2  }]"} {
		if got := fmt.Sprint(inv.CVEs[inv.CVE(cve)].Conditions); got != want {
			t.Errorf("%s: %s", cve, got)
		}
	}
	if c := inv.Base().CVEs[0].Conditions; len(c) != 1 || c[0].By != 0 {
		t.Error("the inventory of Wazuh changed", c)
	}
}

// A decision for a group, an operating system or an old ID stays in force when another scanner describes the host.
func TestDecisionsFollowTheHost(t *testing.T) {
	h := &Host{ID: "001@web", Name: "web", Group: "Web servers", OS: "Ubuntu 22.04", Also: &Known{Names: []string{"web.example.org"}, Groups: []string{"Linux"}, OSes: []string{"Linux 5.15"}}}
	for _, c := range [][2]string{{"group", "Web servers"}, {"group", "Linux"}, {"os", "Ubuntu 22.04"}, {"os", "Linux 5.15"}, {"host", "001@web"}} {
		if !Matches(h, c[0], c[1]) {
			t.Error(c)
		}
	}
	if Matches(h, "group", "Windows") || TeamOf([]TeamRule{{"windows", "a"}, {"web.example.*", "b"}}, h) != "b" || TeamOf([]TeamRule{{"linux", "c"}}, h) != "c" {
		t.Error("wrong rule")
	}
	// What a report says about a host of Wazuh brings it under no rule.
	known := *h
	known.By = ByWazuh
	facts := []FactRule{{Match: "web.example.*", Critical: true, Control: "a firewall"}, {Match: "linux", Window: "Sunday"}}
	if team := TeamOf([]TeamRule{{"web.example.*", "b"}, {"linux", "c"}, {"web servers", "d"}}, &known); team != "d" || !FactsOf(facts, &known).Empty() || FactsOf(facts, h).Empty() {
		t.Error("a report brought a host under a rule", team)
	}
	inv := Join(nil, &Reports{Scanners: []string{Wazuh, "A"}, Places: []Place{{Host: *h}}, Former: map[string]string{"host:web": "001@web"}})
	before := []Event{{ID: "a", Scope: "host", Value: "host:web", Hosts: []string{"x", "host:web"}}, {ID: "b", Scope: "group", Value: "host:web", Hosts: []string{"x"}}}
	after := inv.Translate(before)
	if after.At(0).Value != "001@web" || after.At(0).Hosts[1] != "001@web" || before[0].Hosts[1] != "host:web" || after.At(1).Value != "host:web" {
		t.Error(after, before)
	}
}

// A finding of which one scanner or one record has no severity is marked, so that a decision up to a severity leaves it open.
func TestHalfRated(t *testing.T) {
	const rated, unrated = 400, 1
	for _, c := range []struct {
		what   string
		wazuh  []Level // the severity that Wazuh has, or none when it does not report it
		report []uint16
		half   bool
	}{
		{"both rate it", []Level{"High"}, []uint16{rated}, false},
		{"only Wazuh rates it", []Level{"High"}, []uint16{unrated}, true},
		{"only the report rates it", []Level{""}, []uint16{rated}, true},
		{"nobody rates it", []Level{""}, []uint16{unrated}, false},
		{"one record of the report has no severity", []Level{"High"}, []uint16{rated, unrated}, true},
		{"Wazuh has none, and the report has one in one record", []Level{""}, []uint16{rated, unrated}, true},
		{"the report alone rates it", nil, []uint16{rated}, false},
		{"the report alone has no severity", nil, []uint16{unrated}, false},
		{"the report alone, and one record has none", nil, []uint16{rated, unrated}, true},
		{"the same the other way round", nil, []uint16{unrated, rated}, true},
	} {
		b := NewBuilder()
		host := Host{ID: "1@a", Name: "a"}
		// Another host comes first, so that the position of the finding is not the first one.
		add(t, b, Host{ID: "0@z", Name: "z"}, Record{CVE: "CVE-1", Severity: "High", Package: "openssl"})
		if err := b.AddHost(&host); err != nil {
			t.Fatal(err)
		}
		for _, severity := range c.wazuh {
			b.Add(&host, &Record{CVE: "CVE-1", Severity: severity, Package: "openssl"})
		}
		place := Place{Host: host}
		var flaws []Flaw
		for i, code := range c.report {
			flaws = append(flaws, Flaw{CVE: "CVE-1", Pkg: []string{"openssl", "libssl3"}[i]})
			place.Sheets = append(place.Sheets, Sheet{Bit: 2, Family: "Ubuntu 22.04", Hits: []Hit{{Flaw: uint32(i), Code: code}}})
		}
		inv := Join(b.Finish(time.Now()), &Reports{Scanners: []string{Wazuh, "A"}, Flaws: flaws, Places: []Place{place}})
		if got := inv.Half(inv.Finding(inv.CVE("CVE-1"), inv.Host("1@a"))); got != c.half {
			t.Errorf("%s: %v", c.what, got)
		}
	}
}
