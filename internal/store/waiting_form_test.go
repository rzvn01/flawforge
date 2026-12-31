package store

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Findings that wait are stored one by one, in the same form as every other list, and equal lists of programs are in memory
// once.
func TestStoredWaiting(t *testing.T) {
	s, err := OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var all []triage.Pending
	for i := range 300 {
		p := triage.Pending{Change: triage.Change{CVE: fmt.Sprint("CVE-", i%3), Host: fmt.Sprint("h", i), Name: "a <b> & \"c\"", Day: "2026-12-01", Severity: 3, Days: i}, Since: time.Unix(1_800_000_000, 0).UTC(), Family: "Debian 12", Looked: []int{1, 2}}
		if i%5 > 0 {
			p.Programs = []triage.Program{{Name: "p", Condition: "Package less than 2", Others: "x", Versions: "1\n1.1"}, {Name: fmt.Sprint("q", i%3), Versions: "3", More: true}}
		}
		all = append(all, p)
	}
	form := func(list []triage.Pending) string {
		text, err := json.Marshal(list)
		if err != nil {
			t.Fatal(err)
		}
		return string(text)
	}
	want := form(all)
	if err := s.AddPending(t.Context(), all); err != nil {
		t.Fatal(err)
	}
	rows, err := s.Pending(t.Context())
	if err != nil || len(rows) != len(all) || !rows[0].Since.Equal(all[0].Since) {
		t.Fatal(len(rows), err)
	}
	lists := func(list []triage.Pending) int {
		seen := map[*triage.Program]bool{}
		for i := range list {
			if len(list[i].Programs) > 0 {
				seen[&list[i].Programs[0]] = true
			}
		}
		return len(seen)
	}
	if n := lists(rows); n != 3 {
		t.Error(n, "lists of programs in memory")
	}
	for _, list := range [][]triage.Pending{all, nil, {}} {
		if err := s.SavePending(t.Context(), "one by one", list); err != nil {
			t.Fatal(err)
		}
		if err := s.SaveBlob(t.Context(), "as a list", list); err != nil {
			t.Fatal(err)
		}
		var all []triage.Pending
		if _, err := s.LoadBlob(t.Context(), "one by one", &all); err != nil || len(list) > 0 && form(all) != want || len(all) != len(list) {
			t.Error("written one by one, it is another list:", len(all), err)
		}
		now, err := s.LoadPending(t.Context(), "as a list")
		if err != nil || len(list) > 0 && (form(now) != want || lists(now) != 3) || len(now) != len(list) {
			t.Error("read one by one, it is another list:", len(now), err)
		}
	}
	if now, err := s.LoadPending(t.Context(), "nothing"); now != nil || err != nil {
		t.Error(now, err)
	}
	triage.Slim(rows)
	if n := lists(rows); n != 3 {
		t.Error(n, "lists of programs in memory without what only the proof needs")
	}
	for i := range rows {
		for _, p := range rows[i].Programs {
			if p.Versions+p.Others != "" || p.Name == "p" && p.Condition == "" {
				t.Fatalf("%+v", p)
			}
		}
	}
	if form(all) != want {
		t.Error("the findings themselves have changed")
	}
}
