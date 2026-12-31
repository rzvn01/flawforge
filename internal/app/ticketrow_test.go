package app

import (
	"testing"

	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// The list of all tickets is in memory at once. The hosts of a ticket can be thousands, and must not be.
func TestRowsOfTicketsKeepNoHosts(t *testing.T) {
	w := &World{Inv: &triage.Inventory{}}
	if row := w.Ticket(store.Ticket{CVE: "CVE-1", Hosts: []string{"a", "b"}}); row.Count != 2 || row.Ticket.Hosts != nil || row.Hosts != nil {
		t.Errorf("%+v", row)
	}
}

// The same package can have an update for hosts and another one for images. The row says which one the ticket is for, also
// when none of its hosts is there any more.
func TestATicketForAnUpdateSaysItsKind(t *testing.T) {
	w := &World{Inv: &triage.Inventory{}}
	for id, want := range map[string]string{"001@web": "host", "host:web": "host", "image:shop:1": "image", "app:shop": "app"} {
		if row := w.Ticket(store.Ticket{Update: "openssl", CVEs: []string{"CVE-1"}, Hosts: []string{id}, On: [][]int{{0}}}); row.Kind != want || row.Left != 0 {
			t.Errorf("%s: %q, %d left", id, row.Kind, row.Left)
		}
	}
	if row := w.Ticket(store.Ticket{CVE: "CVE-1", Hosts: []string{"image:shop:1"}}); row.Kind != "" {
		t.Errorf("a ticket for a CVE can have hosts and images, and says %q", row.Kind)
	}
}
