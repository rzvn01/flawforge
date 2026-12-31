package store

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// A replica starts while another one is in the middle of its work. It does not wait for a table in which nothing is missing,
// and when an index is missing in two of them, it never holds one and waits for the other: PostgreSQL would end the work of
// one of the two.
func TestAReplicaStartsBesideAnotherAtWork(t *testing.T) {
	a, b := two(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	names := must(texts(ctx, a, "SELECT tablename FROM pg_tables WHERE schemaname=current_schema() ORDER BY tablename"))(t)
	if len(names) < 20 {
		t.Fatal("tables:", names)
	}
	ok(t, a.within(ctx, func(in *Store) error {
		for _, name := range names {
			if err := in.exec(ctx, "LOCK TABLE "+name+" IN ROW EXCLUSIVE MODE"); err != nil { // as for writing
				return err
			}
		}
		soon, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		if err := b.createTables(soon); err != nil {
			return fmt.Errorf("a start with nothing to add waits: %w", err)
		}
		return nil
	}))

	for _, statement := range []string{"DROP INDEX triage_changes_host", "DROP INDEX triage_left_host"} {
		ok(t, a.exec(ctx, statement))
	}
	for _, order := range [][2]string{{"triage_left", "triage_changes"}, {"triage_changes", "triage_left"}} {
		started := make(chan error, 1)
		ok(t, a.within(ctx, func(in *Store) error {
			if err := in.exec(ctx, "LOCK TABLE "+order[0]+" IN ROW EXCLUSIVE MODE"); err != nil {
				return err
			}
			go func() { started <- b.createTables(ctx) }()
			time.Sleep(time.Second)
			return in.exec(ctx, "LOCK TABLE "+order[1]+" IN ROW EXCLUSIVE MODE")
		}))
		ok(t, <-started)
	}
	equal(t, "indexes", len(must(texts(ctx, a, "SELECT indexname FROM pg_indexes WHERE schemaname=current_schema() AND indexname IN ('triage_changes_host','triage_left_host')"))(t)), 2)
}
