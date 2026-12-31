package triage

import "slices"

// NoFix is the reason a scanner gives for a flaw that no version fixes.
type NoFix uint8

// The later ones say more about whether there will ever be a fix. When packages differ, the last one counts, because a
// finding stays as long as one of them has no fix.
const (
	Unexplained   NoFix = iota // the scanner names no version and says nothing else
	NotYet                     // the maker knows about the flaw, and there is no fixed version
	Investigating              // nobody knows yet whether the package has the flaw
	Deferred                   // it is put off to a later time
	Unsupported                // the package or its system gets no fixes any more
	WillNotFix                 // the maker has decided against a fix
)

// NoFixes are their words in addresses, in the API and in the database.
var NoFixes = []string{"unexplained", "not-yet", "under-investigation", "deferred", "end-of-support", "will-not-fix"}

func (y NoFix) String() string { return NoFixes[y] }

// NoFixOf reads a word. Anything else explains nothing.
func NoFixOf(word string) NoFix { return NoFix(max(0, slices.Index(NoFixes, word))) }
