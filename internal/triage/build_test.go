package triage

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"runtime"
	"slices"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

const day = 24 * time.Hour

func score(v float64) *float64 { return &v }

func add(t *testing.T, b *Builder, h Host, r Record) {
	t.Helper()
	if err := b.Add(&h, &r); err != nil {
		t.Fatal(err)
	}
}

func TestRecordsOfOneFinding(t *testing.T) {
	b := NewBuilder()
	pc, server := Host{ID: "1", Name: "pc", OS: "Ubuntu 22.04.5 LTS"}, Host{ID: "2", Name: "server", OS: "Red Hat Enterprise Linux 9.4"}
	add(t, b, pc, Record{CVE: "X", Severity: "Medium", Score: score(6.5), Package: "curl", Condition: "Package less than 7.81", Seen: now.Add(-10 * day)})
	add(t, b, server, Record{CVE: "X", Severity: "High", Score: score(7), Package: "curl", Condition: "Package less than 7.76"})
	add(t, b, pc, Record{CVE: "Y", Severity: "strange"})
	add(t, b, pc, Record{CVE: "X", Severity: "High", Score: score(7.04), Package: "libcurl", Condition: "Package less than or equal to 8", Seen: now.Add(-40 * day), Evaluating: true})
	add(t, b, pc, Record{CVE: "X", Severity: "Low", Score: score(1), Package: "curl", Condition: "Package less than 1", Seen: now})
	inv := b.Finish(now)

	today := uint16(now.Unix() / 86400)
	if want := []uint16{3*128 + 71, 3*128 + 71, 0}; !slices.Equal(inv.Code, want) {
		t.Errorf("codes %v, expected %v: the highest wins", inv.Code, want)
	}
	if want := []uint16{today - 40, today, today}; !slices.Equal(inv.Seen, want) {
		t.Errorf("days %v, expected %v: the earliest wins, and today without one", inv.Seen, want)
	}
	if !slices.Equal(inv.First, []uint32{0, 2, 3}) || !slices.Equal(inv.On, []uint32{0, 1, 0}) || inv.Records != 5 {
		t.Errorf("findings %v on %v, %d records", inv.First, inv.On, inv.Records)
	}
	x, y := inv.CVEs[inv.CVE("X")], inv.CVEs[inv.CVE("Y")]
	if !x.Multiple || x.Evaluating != 1 || y.Multiple || y.Pkg != "Unknown package" {
		t.Errorf("CVEs %+v and %+v", x, y)
	}
	want := []Condition{
		{Words: &Words{Pkg: "curl", Family: "Red Hat Enterprise Linux 9", Text: "Package less than 7.76", Noted: notedAll}},
		{Words: &Words{Pkg: "curl", Family: "Ubuntu 22.04", Text: "Package less than 7.81", Others: "Package less than 1", Noted: notedAll}},
		{Words: &Words{Pkg: "libcurl", Family: "Ubuntu 22.04", Text: "Package less than or equal to 8", Noted: notedAll}},
	}
	if !slices.EqualFunc(x.Conditions, want, Condition.Equal) {
		t.Errorf("conditions %v", x.Conditions)
	}
	if f := x.Fixes["Ubuntu 22.04"]; len(x.Fixes) != 2 || *f != (Fix{"7.81", true}) {
		t.Errorf("fixes %v", x.Fixes)
	}

	back, err := Decode(encoded(inv))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back, inv) {
		t.Errorf("read back %+v, expected %+v", back, inv)
	}
}

func TestIncompleteRecords(t *testing.T) {
	b := NewBuilder()
	add(t, b, Host{ID: "1", Name: "pc"}, Record{CVE: "X"})
	for _, x := range []struct {
		h Host
		r Record
	}{{Host{Name: "pc"}, Record{CVE: "X"}}, {Host{ID: "2"}, Record{CVE: "X"}}, {Host{ID: "1", Name: "pc"}, Record{}}, {Host{ID: "1", Name: "other"}, Record{CVE: "X"}}} {
		if b.Add(&x.h, &x.r) == nil {
			t.Errorf("%+v %+v was accepted", x.h, x.r)
		}
	}
	if inv := b.Finish(now); inv.Count() != 1 || len(inv.Hosts) != 1 {
		t.Errorf("%d findings on %d hosts", inv.Count(), len(inv.Hosts))
	}
}

func TestOSFamily(t *testing.T) {
	for os, want := range map[string]string{
		"Microsoft Windows 10 Pro 10.0.19044":    "Microsoft Windows 10",
		"Red Hat Enterprise Linux 9.4 (Plow)":    "Red Hat Enterprise Linux 9",
		"Ubuntu 20.04.6 LTS":                     "Ubuntu 20.04",
		"Microsoft Windows Server 2019 Standard": "Microsoft Windows Server 2019",
		"Arch Linux":                             "Arch Linux",
		"SUSE Linux Enterprise Server 15.5":      "SUSE Linux Enterprise Server 15.5",
		"SUSE Linux Enterprise Server 15 SP5":    "SUSE Linux Enterprise Server 15.5",
		"SUSE Linux Enterprise Server 15":        "SUSE Linux Enterprise Server 15",
		"SLES 15.6":                              "SLES 15.6",
		"openSUSE Leap 15.5":                     "openSUSE Leap 15.5",
		"openSUSE Tumbleweed 20261220":           "openSUSE Tumbleweed 20261220",
		"Alpine Linux 3.19.1":                    "Alpine Linux 3.19",
		"Debian GNU/Linux 12.8 (bookworm)":       "Debian GNU/Linux 12",
		"":                                       "Unknown",
	} {
		if got := OSFamily(os); got != want {
			t.Errorf("%q is %q, expected %q", os, got, want)
		}
	}
}

// BenchmarkBuild builds an inventory of the size of a large fleet: 6.6 million records in random order for 2.6 million
// findings. MB-peak is the heap at its largest including garbage, MB-kept what the finished inventory holds.
func BenchmarkBuild(b *testing.B) {
	const hosts, cves, findings, records = 1150, 38000, 2_600_000, 6_600_000
	fleet := make([]Host, hosts)
	for n := range fleet {
		fleet[n] = Host{ID: fmt.Sprintf("%03d@host-%d", n, n), Name: fmt.Sprintf("host-%d", n), Group: "Group", OS: []string{"Microsoft Windows 10 Pro 10.0.19045", "Ubuntu 22.04.5 LTS"}[n%2]}
	}
	ids, conditions := make([]string, cves), make([]string, cves)
	for i := range ids {
		ids[i], conditions[i] = fmt.Sprintf("CVE-2026-%d", i), fmt.Sprintf("Package less than %d.%d", i%300, i%7)
	}
	packages := make([]string, 60)
	for i := range packages {
		packages[i] = fmt.Sprintf("package-%d", i)
	}
	heap := func() float64 {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return float64(m.HeapAlloc) / 1e6
	}
	for b.Loop() {
		runtime.GC()
		base := heap()
		peak := base
		r := rand.New(rand.NewPCG(1, 2))
		// Every finding is one of findings numbers, spread over all CVEs and hosts.
		const step = 7_368_787 // no common divisor with the number of pairs
		build := NewBuilder()
		for k := range records {
			f := k
			if k >= findings {
				f = r.IntN(findings)
			}
			pair := f * step % (hosts * cves)
			i := pair % cves
			v := float64(i%100) / 10
			err := build.Add(&fleet[pair/cves], &Record{CVE: ids[i], Severity: "High", Score: &v, Package: packages[(i+k%3)%60], Condition: conditions[i], Seen: now.Add(-time.Duration(k%400) * day)})
			if err != nil {
				b.Fatal(err)
			}
			if k%100_000 == 0 {
				peak = max(peak, heap())
			}
		}
		used := heap()
		start := time.Now()
		inv := build.Finish(now)
		b.ReportMetric(float64(time.Since(start).Milliseconds()), "ms-finish")
		peak = max(peak, used, heap())
		runtime.GC()
		b.ReportMetric(peak-base, "MB-peak")
		b.ReportMetric(heap()-base, "MB-kept")
		if inv.Count() != findings || inv.Records != records {
			b.Fatal(inv.Count(), inv.Records)
		}
		start = time.Now()
		data := encoded(inv)
		b.ReportMetric(float64(time.Since(start).Milliseconds()), "ms-encode")
		b.ReportMetric(float64(len(data))/1e6, "MB-snapshot")
		start = time.Now()
		CarrySeen(inv, inv, nil)
		Changes(inv, inv, Options{})
		b.ReportMetric(float64(time.Since(start).Milliseconds()), "ms-compare")
	}
}

// A clock that was wrong when the scanner wrote a record must not put the deadline off for years.
func TestAFirstDayInTheFutureIsToday(t *testing.T) {
	b := NewBuilder()
	add(t, b, Host{ID: "1", Name: "pc"}, Record{CVE: "X", Severity: "Critical", Seen: now.AddDate(3, 0, 0)})
	add(t, b, Host{ID: "1", Name: "pc"}, Record{CVE: "Y", Severity: "Critical", Seen: now})
	if inv := b.Finish(now); inv.Seen[0] != inv.Seen[1] {
		t.Errorf("first seen %d days from now", int(inv.Seen[0])-int(inv.Seen[1]))
	}
}

// encoded is Encode for what can always be written.
func encoded(inv *Inventory) []byte {
	data, err := Encode(inv)
	if err != nil {
		panic(err)
	}
	return data
}
