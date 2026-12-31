package scan

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/triage"
)

// The programs of Windows are found under their other names, and no question has more patterns than an indexer takes. One
// that is refused says nothing about any host.
func TestQuestionsAboutProgramsOfWindows(t *testing.T) {
	for clauses, refused := range map[int]bool{mostPatterns + 1: false, 10: true} {
		l := listen(t, 1, Pace{})
		l.x.MostClauses = clauses
		const os = "Microsoft Windows 10 Pro 10.0.19045.1"
		l.x.SetAgent(wazuhtest.Agent{ID: "001", Name: "pc", OS: os, Status: "active"})
		r := l.record("001", 1)
		r.OS = os
		l.x.Write(r, false)
		var asked, want []string
		for i := range 180 {
			name := fmt.Sprintf("Tool %s", strings.Repeat("x", i%26+1)+strings.Repeat("y", i/26))
			asked = append(asked, name)
			switch i % 4 {
			case 0:
				name = strings.ToUpper(name)
			case 1:
				name += " (x64)"
			case 2:
				name += " Viewer" // another program
			}
			l.x.SetProgram("001", name, "1")
			if i%4 != 2 {
				want = append(want, name)
			}
		}
		asked = append(asked, "Runtime 2015 (x86) - 14.0.1")
		l.x.SetProgram("001", "Runtime 2015-2019 (x64) - 14.28.2", "14.28.2")
		want = append(want, "Runtime 2015-2019 (x64) - 14.28.2")
		inv := l.round(t, nil)
		l.knowSystems(inv)
		lists, err := l.Installed(t.Context(), []string{"001"}, asked)
		if refused {
			if err == nil {
				t.Error("the question is refused, and nobody says so")
			}
			if lists := Asker(t.Context(), l.Wazuh)([]string{"001"}, asked); lists == nil || len(lists) > 0 {
				t.Errorf("a refused question is not nothing: %d", len(lists))
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for name := range lists["001"] {
			if name != triage.PartOfList {
				got = append(got, name)
			}
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%d programs, want %d", len(got), len(want))
		}
	}
}
