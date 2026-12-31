package server

import (
	"errors"
	"fmt"
	"testing"
	"testing/synctest"

	"github.com/jackc/pgx/v5/pgconn"
)

// Replicas that start together can stand in each other's way. PostgreSQL undoes the work of one of them, which does it again.
// Any other problem ends the start at once.
func TestAStepThatMeetsAnotherReplica(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		deadlock, other := fmt.Errorf("saving: %w", &pgconn.PgError{Code: "40P01"}), errors.New("something else")
		for _, c := range []struct {
			what   string
			errs   []error // of the first tries; the last one stays
			tries  int
			failed error
		}{
			{"nothing", []error{nil}, 1, nil},
			{"two collisions", []error{deadlock, deadlock, nil}, 3, nil},
			{"for ever", []error{deadlock}, mostCollisions, deadlock},
			{"another problem", []error{other}, 1, other},
			{"another problem later", []error{deadlock, other}, 2, other},
		} {
			tries := 0
			err := collided(t.Context(), "Reports", func() error {
				tries++
				return c.errs[min(tries, len(c.errs))-1]
			})
			if tries != c.tries || !errors.Is(err, c.failed) {
				t.Errorf("%s: %d tries, %v", c.what, tries, err)
			}
		}
	})
}
