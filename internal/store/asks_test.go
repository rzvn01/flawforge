package store

import (
	"fmt"
	"sync"
	"testing"
)

// Requests for an exception, on both kinds of database: one person has at most twenty without an answer, also when many
// come at the same moment, an answer makes room, a second answer is refused, and each step has its line in the audit trail.
func TestAsks(t *testing.T) {
	on := func(t *testing.T, s *Store) {
		ctx := t.Context()
		n := 0
		add := func(actor string) bool {
			n++
			id := fmt.Sprint("ask-", n)
			added, err := s.AddAsk(ctx, Ask{ID: id, At: fmt.Sprintf("2026-12-25T10:00:%02d.000Z", n%60), Actor: actor, CVE: fmt.Sprint("CVE-", n), Hosts: []AskHost{{"a", "a"}}, Reason: "why", Until: "2027-01-31"},
				&Record{ID: "r-" + id, Kind: ExceptionAsked, At: "2026-12-25T10:00:00.000Z", Actor: actor})
			ok(t, err)
			return added
		}
		for range MostAsks {
			if !add("tom") {
				t.Fatal("no room for one of the first twenty")
			}
		}
		if add("tom") {
			t.Error("a request more than there is room for")
		}
		if !add("tom tom") || !add("01 tom") {
			t.Error("the places of one person are taken by another one")
		}
		equal(t, "without an answer", len(must(s.AsksOf(ctx, "tom"))(t)), MostAsks)
		equal(t, "for people who decide", len(must(s.Asks(ctx))(t)), MostAsks+2)
		equal(t, "lines in the audit trail", len(must(s.Records(ctx))(t)), MostAsks+2)

		first := must(s.Ask(ctx, "ask-1"))(t)
		first.Answered, first.By, first.Refused = "2026-12-25T11:00:00.000Z", "ana", "no"
		answer := func() bool {
			n++
			done, err := s.AnswerAsk(ctx, *first, &Record{ID: fmt.Sprint("answer-", n), Kind: ExceptionRefused, At: first.Answered, Actor: "ana"})
			ok(t, err)
			return done
		}
		if !answer() {
			t.Error("the answer is not saved")
		}
		if answer() {
			t.Error("a second answer")
		}
		equal(t, "one answer in the audit trail", len(must(s.Records(ctx))(t)), MostAsks+3)
		equal(t, "the answer", must(s.Ask(ctx, "ask-1"))(t).Refused, "no")
		if must(s.Ask(ctx, "nothing"))(t) != nil {
			t.Error("a request that is not there")
		}
		all := must(s.AsksOf(ctx, "tom"))(t)
		equal(t, "those with an answer come last", all[len(all)-1].ID, "ask-1")

		// One place is free now, and five requests at the same moment get it once.
		var wait sync.WaitGroup
		var mu sync.Mutex
		got := 0
		for i := range 5 {
			wait.Go(func() {
				id := fmt.Sprint("late-", i)
				added, err := s.AddAsk(ctx, Ask{ID: id, At: "2026-12-25T12:00:00.000Z", Actor: "tom", CVE: id}, &Record{ID: "r-" + id, Kind: ExceptionAsked, At: "2026-12-25T12:00:00.000Z", Actor: "tom"})
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					t.Error(err)
				} else if added {
					got++
				}
			})
		}
		wait.Wait()
		equal(t, "took the free place", got, 1)
		open := 0
		for _, a := range must(s.AsksOf(ctx, "tom"))(t) {
			if a.Answered == "" {
				open++
			}
		}
		equal(t, "without an answer in the end", open, MostAsks)
		equal(t, "a line only for what was saved", len(must(s.Records(ctx))(t)), MostAsks+4)
	}
	t.Run("SQLite", func(t *testing.T) { on(t, demo(t)) })
	t.Run("PostgreSQL", func(t *testing.T) {
		a, _ := two(t)
		on(t, a)
	})
}
