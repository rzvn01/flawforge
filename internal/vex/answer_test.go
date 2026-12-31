package vex

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// fleet has one open vulnerability on that many hosts, each with the package p in version 1-1.
func fleet(hosts int) (*app.World, Versions) {
	var settings config.Settings
	settings.SLA.Days = map[triage.Level]int{"Critical": 15, "High": 30, "Medium": 90, "Low": 180, "Unknown": 180}
	var all []triage.Host
	var found []triage.Finding
	on := map[string][]Package{}
	for i := range hosts {
		id := fmt.Sprintf("%05d", i)
		all = append(all, triage.Host{ID: id, Name: "host-" + id, OS: "Debian 12", Group: "Linux"})
		found = append(found, triage.Finding{Host: i, Level: 3, Score: 75})
		on[id] = []Package{{Name: "p", Version: "1-1"}}
	}
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	w := app.NewWorld(triage.Make(all, map[string][]triage.Finding{"CVE-2026-1": found}), nil, &settings, nil, nil, 7, 7, func() time.Time { return now })
	return w, func(string) (map[string][]Package, bool, error) { return on, true, nil }
}

// A small file can name one vulnerability in each of its statements, and one long product again and again. The answer has a
// limit as a whole, and says what is not in it.
func TestTheWholeAnswerHasALimit(t *testing.T) {
	defer func(hosts, names int) { mostNamed, mostNames = hosts, names }(mostNamed, mostNames)
	mostNamed, mostNames = 1000, 20_000
	w, versions := fleet(300)
	statement := func(purl string) string {
		return `{"vulnerability":{"name":"CVE-2026-1"},"status":"fixed","products":[{"@id":"pkg:deb/debian/p@1-1"},{"@id":"` + purl + `"}]}`
	}
	list := make([]string, 200)
	for i := range list {
		list[i] = statement("pkg:deb/debian/" + strings.Repeat("x", 900) + "@2-1")
	}
	out, err := Fit(w, open(strings.Join(list, ",")), "vendor.json", versions)
	if err != nil {
		t.Fatal(err)
	}
	hosts, left, names, more := 0, 0, 0, 0
	for _, s := range out.Statements {
		hosts, more = hosts+len(s.Hosts), more+s.More
		for _, x := range s.Left {
			if !strings.HasPrefix(x.Why, "One answer names up to 1000 hosts") {
				t.Fatal(x.Why)
			}
			left += x.Count
		}
		for _, x := range append(s.Products, s.Fixed...) {
			names += len(x)
		}
	}
	if hosts != 1000 || hosts+left != 200*300 {
		t.Errorf("%d hosts and %d left out", hosts, left)
	}
	if names > 20_000 || names < 15_000 || more == 0 {
		t.Errorf("%d bytes of names, %d products only counted", names, more)
	}
	if text, _ := json.Marshal(out); len(text) > 150_000 {
		t.Errorf("the answer has %d bytes", len(text))
	}
	// A usual file is answered as a whole.
	mostNamed, mostNames = 50_000, 2<<20
	out, err = Fit(w, open(statement("pkg:deb/debian/q@2-1")), "vendor.json", versions)
	if err != nil || len(out.Statements[0].Hosts) != 300 || len(out.Statements[0].Products) != 2 || len(out.Statements[0].Fixed) != 2 || len(out.Statements[0].Left) != 0 {
		t.Errorf("%v %+v", err, out)
	}
}
