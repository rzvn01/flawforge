package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestAway(t *testing.T) {
	_, refused := OpenPostgres(t.Context(), "postgres://u:p@127.0.0.1:1/d?sslmode=disable&connect_timeout=2", nil)
	for err, want := range map[error]bool{
		refused: true,
		errors.Join(ErrSilent, context.DeadlineExceeded): true,
		fmt.Errorf("read: %w", io.ErrUnexpectedEOF):      true,
		&pgconn.PgError{Code: "57P01"}:                   true,
		&pgconn.PgError{Code: "25006"}:                   true,
		&pgconn.PgError{Code: "23505"}:                   false,
		errors.New("no such column"):                     false,
	} {
		if Away(err) != want {
			t.Errorf("%v: %t", err, !want)
		}
	}
}
