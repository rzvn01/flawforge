package scan

import (
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A program can have any name. One that the indexer would refuse as a pattern must not take the answers about the other
// hosts away: it is left out, and what comes from it stays open.
func TestAnOddNameOnOneHost(t *testing.T) {
	for what, odd := range map[string]string{"control characters": "tool 1a" + strings.Repeat("\x01", 14), "a long name": strings.Repeat("a1", 400), "both": "1a\x01\x01\x01" + strings.Repeat("a", 260)} {
		l := listen(t, 1, Pace{Confirm: 24 * time.Hour})
		l.Memory, l.x.Fits = &memory{}, true
		for id, name := range map[string]string{"001": odd, "002": "p2", "003": "p3"} {
			r := l.record(id, 1)
			r.Package = name
			l.x.Write(r, false)
			for k := range 20 {
				l.x.SetProgram(id, fmt.Sprint("p", k), "1")
			}
		}
		l.x.SetProgram("003", "p3", "") // its list is without what is reported, and that must be found
		var inv *triage.Inventory
		for range 4 * 12 {
			inv = l.round(t, inv)
		}
		// This is what the name did before.
		_, err := l.Installed(t.Context(), []string{"001", "002"}, []string{visibleName(odd), "p2"})
		if refused := new(StatusError); !errors.As(err, &refused) || refused.Code != http.StatusBadRequest {
			t.Fatalf("%s: the indexer takes the name: %v", what, err)
		}
		if !l.lists["003"].AbsentSure || l.lists["001"].Absent != "" {
			t.Errorf("%s: %+v", what, l.lists)
		}
		// Both findings are gone, and nobody has the programs any more.
		var gone []triage.Pending
		for id, name := range map[string]string{"001": visibleName(odd), "002": "p2"} {
			l.x.SetProgram(id, "p2", "")
			gone = append(gone, triage.Pending{Change: triage.Change{CVE: "CVE-1", Host: HostID(id, "h"+id)}, Programs: []triage.Program{{Name: name, Condition: "Package less than 2", Versions: "1"}}})
		}
		got := map[string]triage.Verdict{}
		triage.StillThere(func(yield func(*triage.Pending) bool) {
			for i := range gone {
				if !yield(&gone[i]) {
					return
				}
			}
		}, inv, Asker(t.Context(), l), func(p *triage.Pending, v triage.Verdict, _ triage.Left) { got[triage.AgentID(p.Host)] = v })
		if got["002"] == triage.Unasked || got["002"] == triage.NoList || got["001"] == triage.Gone || got["001"] == triage.Updated {
			t.Errorf("%s: verdicts %v", what, got)
		}
	}
}

// Every name that is asked for makes a pattern that the indexer takes, on Windows too.
func TestPatternsThatTheIndexerTakes(t *testing.T) {
	random := rand.New(rand.NewSource(5))
	asked := 0
	for range 5000 {
		pieces := [][]string{{"1", "a"}, {"1", "a", "\uFFFD"}, {"#", "ab", "b", "\uFFFD"}, {"1", "a", "b"}, {"1", "aaaaaaaa", "\uFFFD"}}[random.Intn(5)]
		most, name := 1+random.Intn(300), ""
		for len(name) < most {
			name += pieces[random.Intn(len(pieces))]
		}
		if triage.OddName(name) {
			continue
		}
		asked++
		for _, pattern := range append(widePatterns(name), patternOf(name)) {
			if wazuhtest.TooMuch(pattern) {
				t.Fatalf("%q", name)
			}
		}
	}
	if asked < 500 {
		t.Error("only", asked, "names")
	}
}

// Usual names are all asked for, and in the same order as before.
func TestUsualNamesAreAskedFor(t *testing.T) {
	random := rand.New(rand.NewSource(6))
	usual := []string{"Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33135", "linux-image-6.1.0-0.deb11.13-cloud-amd64", "Python 3.11.4 (64-bit)", "curl", "7-Zip 24.08 (x64)", "libssl3t64", "Übersicht 2", "Java(TM) SE Development Kit 17.0.1 (64-bit)", "tool\uFFFDname", "C#", "bash"}
	for range 200 {
		b := triage.NewBuilder()
		for i := range random.Intn(12) {
			id := fmt.Sprint("00", 1+random.Intn(3))
			if err := b.Add(&triage.Host{ID: id + "@h" + id, Name: "h" + id, OS: "Ubuntu 22.04"}, &triage.Record{CVE: fmt.Sprint("CVE-", i), Package: usual[random.Intn(len(usual))]}); err != nil {
				t.Fatal(err)
			}
		}
		inv := b.Finish(testNow)
		want := inv.ReportedPrograms()
		got, _ := reported(inv)
		for _, id := range []string{"001", "002", "003"} {
			if !slices.Equal(got[id], want[id]) {
				t.Fatalf("%s: got %q, want %q", id, got[id], want[id])
			}
		}
	}
}
