package app

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A host that never had findings and that no other scanner looked at is not a clean one, in a file either.
func TestNoDataIsNotZero(t *testing.T) {
	b := triage.NewBuilder()
	b.AddHost(&triage.Host{ID: "1@silent", Name: "silent"})
	b.AddHost(&triage.Host{ID: "2@clean", Name: "clean", HadFindings: true})
	b.AddHost(&triage.Host{ID: "3@scanned", Name: "scanned"})
	inv := triage.Join(b.Finish(time.Now()), &triage.Reports{Scanners: []string{triage.Wazuh, "Trivy"}, Places: []triage.Place{{Host: triage.Host{ID: "3@scanned", Name: "scanned", By: 3}, Sheets: []triage.Sheet{{Bit: 2}}}}})
	s := config.Standard()
	sheet, err := NewWorld(inv, nil, &s, nil, nil, 7, 7, time.Now).Table(url.Values{"kind": {"assets"}}, &User{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, row := range sheet[1:] {
		got[row[0]] = strings.Join(row[10:14], "|")
	}
	if len(got) != 3 || got["silent"] != "no data|||" || got["clean"] != "0|0|0|0" || got["scanned"] != "0|0|0|0" {
		t.Error(sheet[0][10:14], got)
	}
}
