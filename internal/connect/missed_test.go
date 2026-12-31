package connect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// source gives one image for each unit, and fails for some of them.
type source struct {
	Connector
	units []string
	fails map[string]error
	asked []string
}

func (s *source) List(context.Context, string) (*Listing, error) {
	out := &Listing{}
	for _, key := range s.units {
		out.Units = append(out.Units, Unit{Key: key, Name: "report " + key, Version: "1"})
	}
	return out, nil
}

func (s *source) Get(_ context.Context, u *Unit) ([]report.Report, error) {
	s.asked = append(s.asked, u.Key)
	if err := s.fails[u.Key]; err != nil {
		return nil, err
	}
	return []report.Report{{Scanner: harborKind.Scanner, Scanned: time.Now().Add(-time.Hour), Asset: report.Asset{Kind: "image", Name: "registry.example.org/" + u.Key + ":1"}}}, nil
}

// Reports that fail each time do not keep the ones behind them away, whatever is wrong with them.
func TestReportsThatAlwaysFail(t *testing.T) {
	slow := Explain(context.DeadlineExceeded, "source")
	for what, err := range map[string]error{
		"too slow": slow, "broke off": Explain(io.ErrUnexpectedEOF, "source"), "too large": &Problem{Text: "An answer of the source is larger than FlawForge reads."},
		"not allowed": &Problem{Text: "The account may not read this (403).", Err: &StatusError{403}}, "bad request": &Problem{Text: "The source answered with status 400.", Err: &StatusError{400}}, "broken": &Problem{Text: "The source has a problem of its own (500).", Err: &StatusError{500}},
	} {
		t.Run(what, func(t *testing.T) {
			s := &source{fails: map[string]error{}}
			for n := range 12 {
				s.units = append(s.units, fmt.Sprintf("u%02d", n))
			}
			for n := range 5 { // more than count as a source that cannot be read
				s.fails[s.units[n]] = err
			}
			r := newRounds(harborKind, s)
			read := func() (n int) {
				for _, k := range r.book.Units {
					if len(k.Covers) > 0 {
						n++
					}
				}
				return n
			}
			_, first := r.round(t)
			if first == nil || read() != 0 { // three in a row at the beginning can be the source
				t.Fatal("the first round:", first, read())
			}
			result, second := r.round(t)
			if second != nil || read() != 7 {
				t.Fatalf("the second round: %v, %d read, asked for %v", second, read(), s.asked)
			}
			if result.BadCount < 3 || !strings.Contains(result.Bad[0], inWords(err)) {
				t.Error("nothing says which ones:", result.Bad)
			}
			// It stays like this, and each of the five gets its turn.
			s.asked = nil
			for range 5 {
				r.now = r.now.Add(time.Hour)
				if result, err := r.round(t); err != nil || result.BadCount != 5 {
					t.Errorf("a later round: %v, %v", err, result.Bad)
				}
			}
			for _, u := range s.units {
				if n := len(slices.DeleteFunc(slices.Clone(s.asked), func(x string) bool { return x != u })); (s.fails[u] == nil) != (n == 0) || n > 5 {
					t.Errorf("%s was asked for %d times", u, n)
				}
			}
			// A new report is read first, although five wait.
			s.asked, s.units = nil, append(s.units, "new")
			if _, err := r.round(t); err != nil || s.asked[0] != "new" || read() != 8 {
				t.Errorf("a new report: %v, %v", err, s.asked)
			}
			// They are well again, and one is not listed any more.
			s.fails, s.units = nil, s.units[1:]
			if result, err := r.round(t); err != nil || result.BadCount != 0 || read() != 12 || len(r.book.Missed) != 0 {
				t.Errorf("all is well: %v, %v, %d read, %v", err, result.Bad, read(), r.book.Missed)
			}
		})
	}
}

// A source that gives no report at all, or lets nobody in, is called what it is.
func TestASourceThatFailsAsAWhole(t *testing.T) {
	refused := &Problem{Text: "The user name, password or token was refused (401).", Wait: true, Err: &StatusError{401}}
	away := Explain(&net.OpError{Op: "dial", Err: errors.New("no route")}, "source")
	for what, c := range map[string]struct {
		err  error
		asks int // in a round
	}{"refused": {refused, 1}, "away": {away, 1}, "busy": {&Problem{Text: "too many", Err: &StatusError{429}}, 1}, "slow": {Explain(context.DeadlineExceeded, "source"), 3}} {
		s := &source{fails: map[string]error{}, units: []string{"a", "b", "c", "d"}}
		for _, u := range s.units {
			s.fails[u] = c.err
		}
		r := newRounds(harborKind, s)
		for n := range 4 {
			s.asked = nil
			if _, err := r.round(t); err == nil || !strings.Contains(err.Error(), inWords(c.err)) {
				t.Errorf("%s, round %d: %v", what, n, err)
			}
			if len(s.asked) > c.asks+1 {
				t.Errorf("%s, round %d: asked for %v", what, n, s.asked)
			}
		}
		s.fails = nil
		if result, err := r.round(t); err != nil || result.New != 4 {
			t.Errorf("%s, well again: %v, %d", what, err, result.New)
		}
	}
}
