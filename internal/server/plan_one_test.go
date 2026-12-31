package server

import (
	"net/http"
	"testing"
)

// The plan answers with one update when it is asked for one, by its key or not at all.
func TestOneUpdateOverHTTP(t *testing.T) {
	s, by := withPeople(t, map[string]string{"reader": "reader"})
	me := by["reader"]
	keys := func(query string) (out []any) {
		for _, x := range me.v1(s, "GET /plan?"+query, nil, 200)["steps"].([]any) {
			out = append(out, x.(map[string]any)["key"])
		}
		return out
	}
	equal(t, "by its key", keys("kind=host&update=openssl"), []any{"openssl"})
	equal(t, "a part of the key is another name", len(keys("update=open")), 0)
	equal(t, "for another kind", len(keys("kind=image&update=openssl")), 0)
	me.v1(s, "GET /plan?updates=openssl", nil, http.StatusBadRequest)
}
