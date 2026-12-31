package app

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/url"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Builds of Windows have the same name on the page, and without a fix they can have the same numbers, too. The plan says the
// same each time, whatever the order in which the records came.
func TestThePlanHasOneOrder(t *testing.T) {
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	type found struct {
		host *triage.Host
		r    triage.Record
	}
	var all []found
	for n := range 8 {
		os := fmt.Sprintf("Microsoft Windows 10 Pro 10.0.19045.%d", 5000+n)
		h := &triage.Host{ID: fmt.Sprintf("00%d@pc%d", n, n), Name: fmt.Sprint("pc", n), OS: os}
		all = append(all, found{h, triage.Record{CVE: fmt.Sprint("CVE-2027-", n), Severity: "High", Package: os, Seen: now}})
		all = append(all, found{h, triage.Record{CVE: fmt.Sprint("CVE-2026-", n), Severity: "High", Package: fmt.Sprint("tool ", n), Seen: now}})
	}
	r, first, twins := rand.New(rand.NewPCG(1, 1)), "", 0
	for range 200 {
		r.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
		b := triage.NewBuilder()
		for i := range all {
			if err := b.Add(all[i].host, &all[i].r); err != nil {
				t.Fatal(err)
			}
		}
		s := config.Standard()
		plan, err := NewWorld(b.Finish(now), nil, &s, nil, nil, 7, 7, func() time.Time { return now }).Plan(url.Values{})
		if err != nil {
			t.Fatal(err)
		}
		list := plan.NoFix.Packages
		for i := range list[1:] {
			if list[i].Name == list[i+1].Name {
				twins++
			}
		}
		text, _ := json.Marshal(plan)
		if first == "" {
			first = string(text)
		} else if first != string(text) {
			t.Fatalf("another order:\n%s\n%s", first, text)
		}
	}
	if twins == 0 {
		t.Error("no two rows have the same name")
	}
}
