package server

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
)

// A part of the index is away for long. The first failure can happen on any day; from the second one on the page says so,
// and since when. Decisions go on until the data is old. After a good look, nothing is said any more.
func TestLooksThatFail(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := newUpgraded(t)
		defer u.db.Close()
		admin := &person{t: t}
		ok(t, u.round())
		row := func() map[string]any {
			return admin.v1(u.Server, "GET /connections", nil, 200)["items"].([]any)[0].(map[string]any)
		}
		failing := func() int {
			return len(admin.v1(u.Server, "GET /sync", nil, 200)["failing"].([]any))
		}
		equal(t, "good", []any{row()["state"], failing()}, "[ok 0]")
		u.x.Absent = func(string) (int, int) { return 0, 1 }
		for n := range 4 {
			if u.round() == nil {
				t.Fatal("it was read")
			}
			u.checkAge()
			x, want := row(), "ok"
			if n > 0 {
				want = "problem"
				text := fmt.Sprint(x["problem"])
				if !strings.HasPrefix(text, fmt.Sprintf("The last %d looks at Wazuh failed. A part of the index did not answer.", n+1)) || !strings.Contains(fmt.Sprint(x["do"]), "decisions go on") || x["since"] == nil {
					t.Error(x)
				}
			}
			equal(t, fmt.Sprint("after ", n+1), []any{x["state"], failing(), admin.v1(u.Server, "GET /summary", nil, 200)["stale"]}, fmt.Sprintf("[%s %d false]", want, min(n, 1)))
		}
		u.x.Absent = nil
		ok(t, u.round())
		equal(t, "good again", []any{row()["state"], row()["problem"], failing()}, "[ok <nil> 0]")
	})
}

// The lists of programs were there and cannot be read any more. Then nothing of Wazuh can count as fixed, so the page says
// it, with the reason.
func TestListsThatCannotBeReadAnyMore(t *testing.T) {
	for what, c := range map[string]struct {
		lose, back func(x *wazuhtest.Server)
		want       string
		looks      int // until the page says it
	}{
		"records of nobody among them": {func(x *wazuhtest.Server) { x.ProgramsOfNobody = 3 }, func(x *wazuhtest.Server) { x.ProgramsOfNobody = 0 }, "Wazuh has records without the ID of an agent", 1},
		"a shard is away": {func(x *wazuhtest.Server) {
			x.Absent = func(kind string) (int, int) {
				if kind == "count" || kind == "programs" {
					return 0, 1
				}
				return 0, 0
			}
		}, func(x *wazuhtest.Server) { x.Absent = nil }, "A part of the index did not answer.", 2},
		"the right is taken away": {func(x *wazuhtest.Server) {
			x.Before = func(kind string) int {
				if kind == "count" || kind == "programs" {
					return 403
				}
				return 0
			}
		}, func(x *wazuhtest.Server) { x.Before = nil }, "The index is not there, or the user may not read it", 2},
	} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				u := newUpgraded(t)
				defer u.db.Close()
				u.scanner.(*scan.Wazuh).Memory = &programMemory{s: u.Server}
				u.x.SetProgram("001", "openssl", "1")
				admin := &person{t: t}
				said := func() string {
					row := admin.v1(u.Server, "GET /connections", nil, 200)["items"].([]any)[0].(map[string]any)
					sum := admin.v1(u.Server, "GET /summary", nil, 200)
					if fmt.Sprint(row["noLists"], row["listsWhy"]) != fmt.Sprint(sum["noLists"], sum["listsWhy"]) {
						t.Error("the pages say different things:", row, sum["listsWhy"])
					}
					return fmt.Sprint(row["noLists"], " ", row["listsWhy"])
				}
				hours := func(n int) {
					for range 4 * n {
						ok(t, u.round())
					}
				}
				hours(3)
				if got := said(); got != "<nil> <nil>" {
					t.Fatal("setup:", got)
				}
				c.lose(u.x)
				for range 4 * 1 {
					_ = u.round()
				}
				if got := said(); (got != "<nil> <nil>") != (c.looks == 1) {
					t.Error("after the first failure:", got)
				}
				hours(2)
				if got := said(); !strings.HasPrefix(got, "true ") || !strings.Contains(got, c.want) {
					t.Errorf("it says %q", got)
				}
				c.back(u.x)
				hours(2)
				if got := said(); got != "<nil> <nil>" {
					t.Error("they are back:", got)
				}
			})
		})
	}
}
