package app

import (
	"net/url"
	"testing"

	"github.com/rzvn01/flawforge/internal/store"
)

// A ticket for an update is about many CVEs, and each of them finds it.
func TestATicketForAnUpdateIsFoundByItsCVEs(t *testing.T) {
	all := []TicketRow{{Ticket: store.Ticket{ID: "1", Number: "A-1", CVE: "CVE-2026-1"}, about: nil}, {Ticket: store.Ticket{ID: "2", Number: "A-2", Pkg: "firefox"}, about: []string{"CVE-2026-7", "CVE-2026-8"}}}
	for q, want := range map[string]string{"cve-2026-8": "2", "CVE-2026-1": "1", "firefox": "2", "cve-2026-9": ""} {
		got := ""
		for _, x := range filterTickets(url.Values{"q": {q}}, all) {
			got += x.ID
		}
		if got != want {
			t.Errorf("%s finds %q, not %q", q, got, want)
		}
	}
}
