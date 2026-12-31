package server

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
)

// One host has findings of a version that is gone, and one has none for a version that has some on all others. The pages,
// the filters and the file say it, and nothing opens or closes because of it.
func TestFindingsThatDoNotFitTheListOfPrograms(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := newUpgraded(t)
		defer u.db.Close()
		u.scanner.(*scan.Wazuh).Memory = &programMemory{s: u.Server}
		const os = "Ubuntu 22.04.5 LTS"
		for n := range 8 {
			id := fmt.Sprintf("70%d", n)
			u.x.SetAgent(wazuhtest.Agent{ID: id, Name: "pc-" + id, OS: os, Status: "active"})
			u.x.SetProgram(id, "curl", "1")
			if n < 7 {
				r := u.record(id, 1)
				r.Name, r.OS, r.Package, r.Version = "pc-"+id, os, "curl", "1"
				u.x.Write(r, false)
			}
		}
		u.x.SetProgram("706", "curl", "3")
		me := &person{t: t}
		filtered := func(agent string) (names string) {
			for _, h := range me.v1(u.Server, "GET /hosts?agent="+agent, nil, 200)["items"].([]any) {
				names += h.(map[string]any)["name"].(string) + " "
			}
			return
		}
		for range 5 {
			ok(t, u.round())
		}
		equal(t, "on the first day", filtered("not-judged")+filtered("findings-old"), "")
		figures := func() []any {
			s := me.v1(u.Server, "GET /summary", nil, 200)
			return []any{s["pending"], s["total"]}
		}
		before := fmt.Sprint(figures())
		for range 2 * 96 {
			ok(t, u.round())
		}
		equal(t, "looks clean", filtered("not-judged"), "pc-707 ")
		equal(t, "old version", filtered("findings-old"), "pc-706 ")
		equal(t, "the figures", fmt.Sprint(figures()), before)
		equal(t, "fixed", u.fixed(), 0)
		agents := me.v1(u.Server, "GET /summary", nil, 200)["agents"].(map[string]any)
		equal(t, "counted", []any{agents["notJudged"], agents["reportedOld"]}, "[1 1]")
		for _, h := range me.v1(u.Server, "GET /hosts?agent=not-judged", nil, 200)["items"].([]any) {
			equal(t, "the example", h.(map[string]any)["notJudged"], "map[name:curl of:6 programs:1 version:1 with:6]")
		}
		table, err := u.fresh().Table(url.Values{"kind": {"assets"}}, &app.User{Admin: true})
		ok(t, err)
		if !strings.Contains(fmt.Sprint(table), "1, such as curl 1") {
			t.Error("the file does not say it")
		}
	})
}
