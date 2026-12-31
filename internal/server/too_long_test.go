package server

import (
	"errors"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/assets"
	parser "github.com/rzvn01/flawforge/internal/report"
)

// A change that takes too long is given up as a whole, the others get their turn, and it can be handed in again.
func TestAReportThatTakesTooLong(t *testing.T) {
	s, me := withoutWazuh(t, nil), &person{t: t}
	list := func() []parser.Report {
		return []parser.Report{imageReport("web:1", "d", time.Now(), "CVE-1"), imageReport("db:1", "d", time.Now(), "CVE-2")}
	}
	// over waits until the time is over, however late a busy computer notices.
	over := func(h *assets.Handed) error {
		for h.Ended() == nil {
			time.Sleep(time.Millisecond)
		}
		return h.Ended()
	}
	for what, work := range map[string]func(c *assets.Change, h *assets.Handed) error{
		"while it is read": func(c *assets.Change, h *assets.Handed) error {
			return over(h)
		},
		"while it is compared": func(c *assets.Change, h *assets.Handed) error {
			for _, r := range list() {
				if _, err := c.Take(&r, h); err != nil {
					return err
				}
			}
			over(h)
			return nil
		},
	} {
		s.longest = 10 * time.Millisecond
		if err := s.changeReports(t.Context(), handedBy{who: "script"}, work); !errors.Is(err, errTooLong) {
			t.Error(what, err)
		}
		equal(t, what, len(s.reports.Load().All()), 0)
	}
	s.longest = -time.Second // over before it begins: a very short time can end unnoticed, because a timer has to ring first
	if _, err := s.takeReports(t.Context(), list(), handedBy{who: "script"}); !errors.Is(err, errTooLong) {
		t.Error(err)
	}
	s.longest = reportMost
	_, err := s.takeReports(t.Context(), list(), handedBy{who: "script"})
	ok(t, err)
	equal(t, "all of it", len(s.reports.Load().All()), 2)
	equal(t, "open", me.v1(s, "GET /summary", nil, 200)["total"], 2)
}

// The round of a connection fails then, and loses nothing.
func TestAFetchedReportThatTakesTooLong(t *testing.T) {
	on, of := withToys(t, "toy-images", 1, "East")
	s, east := on[0], of["East"]
	at := time.Now().Add(-time.Hour)
	east.units["old"] = &toyUnit{1, "a", "a", []parser.Report{imageReport("old:1", "d1", at, "CVE-9")}}
	good := fetchNow(t, s, "East").Good
	east.units["web"] = &toyUnit{1, "b", "b", []parser.Report{imageReport("web:1", "d2", at, "CVE-1")}}
	s.longest = time.Nanosecond
	if got := fetchNow(t, s, "East"); got.Failures != 1 || !got.Good.Equal(good) {
		t.Errorf("%+v", got)
	}
	equal(t, "what was there", len(s.reports.Load().All()), 1)
	s.longest = reportMost
	if got := fetchNow(t, s, "East"); got.Failures != 0 {
		t.Errorf("%+v", got)
	}
	equal(t, "the next round", s.openOn("web:1"), "[CVE-1]")
}
