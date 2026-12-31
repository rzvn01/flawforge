package app

import (
	"fmt"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// However many decisions about however many hosts there are, the page of a CVE stays small and says how many it leaves out.
func TestHistoryOfManyHosts(t *testing.T) {
	hosts := make([]string, 5000)
	list := []triage.Host{}
	for i := range hosts {
		hosts[i] = fmt.Sprintf("host:%04d", i)
		list = append(list, triage.Host{ID: hosts[i], Name: hosts[i]})
	}
	w := &World{Inv: triage.Make(list, nil), Now: time.Now}
	var events []triage.Event
	for i := range 700 {
		events = append(events, triage.Event{ID: fmt.Sprint(i), CVE: "CVE-2026-1", Scope: "selection", Hosts: hosts})
	}
	w.Events = triage.HistoryOf(events)
	got, names := w.history("CVE-2026-1"), 0
	for _, r := range got {
		names += len(r.Names) + len(r.HostNames)
		if r.Covered != 5000 {
			t.Fatal(r.Covered)
		}
	}
	if len(got) != 700 || len(got[0].Names) != mostHostNames || names > 2*mostAllNames {
		t.Error(len(got), len(got[0].Names), names)
	}
}
