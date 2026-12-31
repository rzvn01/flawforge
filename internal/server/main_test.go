package server

import (
	"os"
	"testing"

	"github.com/rzvn01/flawforge/internal/store/pgtest"
)

func TestMain(m *testing.M) {
	code := m.Run()
	pgtest.Drop()
	os.Exit(code)
}
