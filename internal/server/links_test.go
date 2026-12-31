package server

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/connect"
)

// Sync by an analyst must not send a refused password again and again.
func TestSyncLeavesARefusedPasswordAlone(t *testing.T) {
	on, of := withToys(t, "toy-images", 1, "East")
	s, east := on[0], of["East"]
	east.broken = &connect.Problem{Text: "The token was refused (401).", Wait: true}
	fetchNow(t, s, "East")
	l := s.link("East")
	l.last.Load().Ended = time.Now().Add(-time.Hour)
	equal(t, "there is a connection", s.pressLinks(), true)
	equal(t, "asked", l.pressed.Load(), false)
	l.last.Load().Waits = false
	s.pressLinks()
	equal(t, "another problem", l.pressed.Load(), true)
}
