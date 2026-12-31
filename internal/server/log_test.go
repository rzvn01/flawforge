package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/rzvn01/flawforge/internal/store"
)

// Waiting does not bring a missing entry of the history back, and the database is there: the true reason comes at once.
func TestAGapIsNotADatabaseThatIsAway(t *testing.T) {
	tries := 0
	_, err := retry(t.Context(), "PostgreSQL", func() (int, error) {
		tries++
		return 0, fmt.Errorf("opening: %w", &store.Error{Status: 503, Text: "The decision history has a gap"})
	})
	if tries != 1 || err == nil || !strings.Contains(err.Error(), "has a gap") {
		t.Error(tries, err)
	}
}

// People look for the reason in the log, and the sentence of PostgreSQL does not say whose disk is full.
func TestAFullDiskIsNamed(t *testing.T) {
	for code, named := range map[string]bool{"53100": true, "53200": false, "42501": false} {
		said := fmt.Sprint(failure(fmt.Errorf("saving: %w", &pgconn.PgError{Code: code, Message: "could not extend file: No space left on device"}))...)
		if strings.Contains(said, "The disk of PostgreSQL is full") != named || !strings.Contains(said, code) {
			t.Errorf("%s: %s", code, said)
		}
	}
}
