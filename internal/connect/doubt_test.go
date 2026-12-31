package connect

import (
	"fmt"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/testrace"
)

func TestUnfiltered(t *testing.T) {
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	at := func(hours float64) time.Time { return day.Add(time.Duration(hours * float64(time.Hour))) }
	low, high := report.Severity(1), report.Severity(3)
	b := &Book{}
	newBook(b)
	for sort, hours := range map[string][]float64{"low": {0, 10, 20, 100, 200}, "high": {70}, "unknown": {50, 52}} {
		for _, h := range hours {
			b.seen("A", sort).add(at(h), "")
		}
	}
	b.seen("A", "low").Lost = []Loss{{at(12), "other"}, {at(15), "own"}}
	for _, c := range []struct {
		what string
		sort report.Sorts
		hour float64
		want bool
	}{
		{"one before and one after", low, 5, true},
		{"the same moment", low, 20, true},
		{"another image lost the same in between", low, 15, false},
		{"too far apart", low, 50, false},
		{"none after", low, 201, false},
		{"none before", low, -1, false},
		{"a lower severity shows it too", high, 5, true},
		{"a higher one does not", low, 60, false},
		{"an unknown one shows nothing about others", high, 51, false},
		{"nothing about it", report.WithoutFix, 5, false},
	} {
		if got := b.unfiltered("A", "", c.sort, at(c.hour), map[string]bool{"own": true}); got != c.want {
			t.Error(c.what, got)
		}
	}
	if b.unfiltered("B", "", low, at(5), nil) {
		t.Error("another connection shows nothing")
	}
	// What is kept of many scans.
	s := &Seen{}
	for i := range 5000 {
		s.add(at(float64(i)/6), "")
	}
	s.forget(at(5000.0 / 6))
	if n := len(s.Times); n > 1500 || n < 500 || !s.last().Equal(at(4999.0/6)) {
		t.Error(n, s.last())
	}
	s.forget(at(1e5))
	if len(s.Times) != 1 {
		t.Error("the last one stays:", s.Times)
	}
}

// Whoever can write the reports of one namespace cannot say for the others that nothing was left out.
func TestAnotherNamespaceIsNoProof(t *testing.T) {
	at := func(hour int) time.Time {
		return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(hour) * time.Hour)
	}
	low := report.Severity(1)
	for _, c := range []struct {
		what   string
		scopes []string // each has a scan before and one after
		want   bool
	}{
		{"nobody", nil, false}, {"its own", []string{"shop"}, true}, {"one other", []string{"lab"}, false}, {"two others", []string{"lab", "web"}, true},
	} {
		b := &Book{Seen: map[string]map[string]*Seen{}}
		for _, scope := range c.scopes {
			b.seen("A", "low").add(at(1), scope)
			b.seen("A", "low").add(at(3), scope)
		}
		if got := b.unfiltered("A", "shop", low, at(2), nil); got != c.want {
			t.Errorf("%s: %v", c.what, got)
		}
		for _, s := range b.Seen["A"] {
			if s.forget(at(3)); len(s.Scopes) != len(c.scopes) {
				t.Error(c.what, s.Scopes)
			}
			if s.forget(at(5000)); len(s.Scopes) != 0 {
				t.Error("old ones stay:", s.Scopes)
			}
		}
	}
}

// Thousands of builds of one image that have lost the same are asked about once for each time.
func TestManyBuildsOfAnImage(t *testing.T) {
	at, seen, p := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), map[string]*Seen{}, &plan{}
	lost := &Seen{Times: []time.Time{at}, Scopes: map[string][]time.Time{"": {at}}}
	for k := range 5000 {
		build := fmt.Sprint("sha256:", k)
		lost.Lost = append(lost.Lost, Loss{At: at, Build: build})
		p.parts = append(p.parts, piece{&Known{Line: "A"}, &Cover{Build: build, Scanned: at}})
	}
	for _, name := range (report.Severities | report.WithoutFix).Names() {
		seen[name] = lost
	}
	r, began := &Round{Book: &Book{Seen: map[string]map[string]*Seen{"A": seen}}}, time.Now()
	if got := r.sureOf("A", p); got != report.Severities|report.WithoutFix {
		t.Error("they are all of this image:", got)
	}
	lost.Lost = append(lost.Lost, Loss{At: at, Build: "another"})
	if got := r.sureOf("A", p); got != 0 {
		t.Error("another image has lost it too:", got)
	}
	if took := time.Since(began); took > testrace.Time(time.Minute) {
		t.Error("it takes", took)
	}
}
