package store

import (
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/triage"
)

// A store over a frozen one starts where that is, keeps what is added for itself, and has an end.
func TestStoreOverAFrozenOne(t *testing.T) {
	ctx := t.Context()
	s := demo(t)
	ok(t, s.Append(ctx, []triage.Event{{ID: "a"}}, 0, ""))
	ok(t, s.AddChanges(ctx, Fixed, "2026-12-01", []triage.Change{{CVE: "CVE-1", Host: "h"}}))
	ok(t, s.RecordTeams(ctx, "2026-12-01", []TeamCount{{Team: "t", Open: 5}}))
	frozen := must(s.Frozen(ctx))(t)
	defer frozen.Close()
	if frozen.Append(ctx, []triage.Event{{ID: "x"}}, 1, "") == nil || frozen.AddComment(ctx, Comment{ID: "x"}) == nil {
		t.Error("a frozen store can be changed")
	}
	blank := must(Blank(ctx))(t)
	one, two := blank.Over(frozen, 64<<10), blank.Over(frozen, 64<<10)
	defer one.Close()
	defer two.Close()
	ok(t, one.Append(ctx, []triage.Event{{ID: "b"}}, 1, ""))
	ok(t, one.AddComment(ctx, Comment{ID: "c", CVE: "CVE-1"}))
	equal(t, "own decisions", len(one.Events()), 2)
	for _, other := range []*Store{two, frozen} {
		equal(t, "decisions of the others", len(other.Events()), 1)
		equal(t, "comments of the others", len(must(other.Comments(ctx, "CVE-1"))(t)), 0)
	}
	equal(t, "history", len(must(one.ChangesOfCVE(ctx, "CVE-1", 9))(t)), 1)
	equal(t, "trend", len(must(one.TeamTrend(ctx, "t", "2026-01-01"))(t)), 1)
	var err error
	for err == nil {
		err = one.AddComment(ctx, Comment{ID: "c" + string(rune(len(must(one.Comments(ctx, "CVE-2"))(t)))), CVE: "CVE-2", Text: strings.Repeat("x", 2000)})
	}
	if !Full(err) {
		t.Error(err)
	}
	if n := len(must(one.Comments(ctx, "CVE-2"))(t)); n < 10 || n > 40 {
		t.Errorf("%d comments fit", n)
	}
	ok(t, two.AddComment(ctx, Comment{ID: "c", CVE: "CVE-1"}))
}
