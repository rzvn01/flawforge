package server

import (
	"os"
	"runtime/debug"
	"sync"

	"github.com/rzvn01/flawforge/internal/triage"
)

// While an inventory is read or loaded, the old one and the new one are both in memory. The garbage collector would let
// as much again pile up before it cleans, so it cleans earlier during that time. Afterwards the pages have the usual
// setting again, and what was freed goes back to the system. GOGC goes first.

const (
	leanPercent  = 25
	usualPercent = 100
)

var lean struct {
	sync.Mutex
	users int
}

// beLean returns a function that ends it. It can be called more than once.
func beLean() (done func()) {
	if os.Getenv("GOGC") != "" {
		return func() {}
	}
	lean.Lock()
	defer lean.Unlock()
	if lean.users++; lean.users == 1 {
		debug.SetGCPercent(leanPercent)
	}
	return sync.OnceFunc(func() {
		lean.Lock()
		lean.users--
		last := lean.users == 0
		if last {
			debug.SetGCPercent(usualPercent)
		}
		lean.Unlock()
		if last {
			go debug.FreeOSMemory()
		}
	})
}

// beLean lasts until the end of this turn of the loop. Most turns find nothing to do and never call it.
func (s *Server) beLean() {
	if s.looping && s.lean == nil {
		s.lean = beLean()
	}
}

func (s *Server) endLean() {
	if s.looping = false; s.lean != nil {
		s.lean()
		s.lean = nil
	}
}

// inUse is what is known about the hosts of Wazuh now, without the findings, or nil.
func (s *Server) inUse() *triage.Inventory {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inventory == nil {
		return nil
	}
	return s.inventory.Inventory.Bare()
}
