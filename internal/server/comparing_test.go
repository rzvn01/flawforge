package server

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// Many comparisons at once must not take all connections to the database.
func TestFewComparisonsAtOnce(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "reader", "ben": "reader"})
	in := func(who string) bool { return s.comparing.enter(t.Context(), "local:"+who, time.Second) }
	ask := func(who, at string) string {
		early, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		w := by[who].do(s, by[who].request("GET", at, "", nil).WithContext(early))
		return http.StatusText(w.Code)
	}
	const one, other = "/api/v1/comparison?period=30", "/api/v1/exports/comparison.csv?period=quarter"
	if !in("ana") {
		t.Fatal("no place")
	}
	equal(t, "a second one of the same person", ask("ana", one), "Service Unavailable")
	equal(t, "another person", ask("ben", one), "OK")
	if !in("cleo") {
		t.Fatal("no place for a second person")
	}
	equal(t, "a third person", ask("ben", other), "Service Unavailable")
	equal(t, "an answer that is there needs no place", ask("ben", one), "OK")
	s.comparing.leave("local:cleo")
	equal(t, "after one left", ask("ben", other), "OK")
	s.comparing.leave("local:ana")

	defer func(d time.Duration) { comparisonTime = d }(comparisonTime)
	comparisonTime = -1
	got := by["ana"].v1(s, "GET /comparison?period=month", nil, 503)
	equal(t, "too long", got["detail"], "This comparison takes too long, so it was stopped. Choose a shorter time.")
}
