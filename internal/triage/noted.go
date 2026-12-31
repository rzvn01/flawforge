package triage

import (
	"slices"
	"strings"
	"sync"
)

// The versions with which a CVE was reported are a second barrier: when the one that is installed is among them, nothing
// counts as repaired, whatever the comparison says. There can be hundreds of them, and not all are kept. What the limit
// explains can go: a version below the limit of its own branch never counts as repaired. What is missing beyond that is
// noted, so that nobody takes a list for more than it is.

// Noted tells what a list of versions lacks. It is stored, also with the findings that wait.
type Noted uint8

const (
	notedBefore   Noted = iota // by an earlier version, which left out a list that was too long and did not say so
	notedAll                   // nothing, apart from versions that are below a limit of their own branch
	notedBranches              // versions that only the limit of another branch explains, such as 129.0 and "less than 130.0"
	notedSome                  // versions that no limit explains
	notedUnsaid                // an earlier version did not say it, and the list is too short to have been cut
	notedNever                 // nobody knows: an earlier version may have cut the list, and it went on from there
)

// and is the mark of what two lists lack together. That something is missing is more than that nobody said it.
func (n Noted) and(o Noted) Noted {
	if low, high := min(n, o), max(n, o); high != notedUnsaid || low <= notedAll || low == high {
		return high
	}
	return notedNever
}

// mark is what the list in an inventory lacks. An earlier version kept all versions until its list was full, and set no mark.
func (c *Words) mark() Noted {
	switch {
	case c.Noted != notedBefore:
		return c.Noted
	case leftOut(c.Versions, c.Noted) || len(c.Versions) > mostVersions-100:
		return notedNever
	}
	return notedAll
}

// marksSince is the first scan.notes of a version that sets marks.
const marksSince = 2

// markOf is the mark of a list in a snapshot. A replica that does not know marks can have gone on with the inventory of one
// that does. It loses them, and what the last full read took stays. So a list without a mark can be cut then. What cuts
// a list fills it up to the half or leaves nothing of it, so a short one was not.
func markOf(m *moreText, watch *Watch) Noted {
	if m.Noted == notedUnsaid || m.Noted == notedBefore && watch != nil && watch.Notes >= marksSince {
		if leftOut(m.Versions, notedBefore) || len(m.Versions) >= mostVersions/4 {
			return notedNever
		}
		return notedUnsaid
	}
	return (&Words{Versions: m.Versions, Noted: m.Noted}).mark()
}

// explains tells whether the texts say themselves that a version has the flaw. When its own branch says so, that stays so
// whatever is said about other branches later: see compare.
func explains(version string, texts []string, o Order) (some, own bool) {
	mine := numbers(plainVersion(version))
	for _, text := range texts {
		if against(version, text, o) != flawed {
			continue
		}
		some = true
		if bound := FixedIn(text); bound != nil {
			if limit := numbers(plainVersion(bound.Version)); len(mine) > 1 && len(limit) > 1 && mine[0] == limit[0] && mine[1] == limit[1] {
				return true, true
			}
		}
	}
	return some, false
}

// kindsOf sorts the versions of a list by what is lost without them.
type kindsOf struct {
	unexplained, branches []string
	plain                 []string // that count as flawed; a few stay as examples, see state
}

func (c *Words) kinds() (out kindsOf) {
	texts, order := c.texts(), OrderOf(c.Family)
	for _, v := range linesOf(c.Versions) {
		some, own := explains(v, texts, order)
		switch {
		case !some:
			out.unexplained = append(out.unexplained, v)
			continue
		case !own:
			out.branches = append(out.branches, v)
		}
		if compare(v, texts, order) == flawed {
			out.plain = append(out.plain, v)
		}
	}
	return out
}

// within returns as much as fits into so many bytes, and what the result lacks. Fill adds as many as possible of those that
// are not needed: in the inventory, others that need them can come later.
func (k *kindsOf) within(room int, noted Noted, fill bool) (string, Noted) {
	var list []string
	size := 0
	add := func(v string) bool {
		if slices.Contains(list, v) {
			return true
		}
		if size+len(v)+1 > room {
			return false
		}
		list, size = append(list, v), size+len(v)+1
		return true
	}
	for i, v := range k.unexplained {
		if !add(v) {
			noted = noted.and(notedSome)
			break
		}
		if i < len(k.plain) { // so many of the others that the comparison keeps its good name, or loses it
			add(k.plain[i])
		}
	}
	for i := 0; i < len(k.plain) && i < 2; i++ { // two, because a single one looks like that of the host
		add(k.plain[i])
	}
	for _, v := range k.branches {
		if !add(v) {
			noted = noted.and(notedBranches)
			break
		}
	}
	for _, v := range k.plain {
		if !fill || !add(v) {
			break
		}
	}
	slices.Sort(list)
	return strings.Join(list, "\n"), noted
}

// sawVersion adds a version that was installed where the CVE is reported.
func (c *Words) sawVersion(v string) (changed bool) {
	if v == "" || hasLine(c.Versions, v) {
		return false
	}
	before := *c
	if len(c.Versions)+len(v) >= mostVersions {
		some, own := explains(v, c.texts(), OrderOf(c.Family))
		if own {
			return false
		}
		kinds := c.kinds()
		c.Versions, c.Noted = kinds.within(mostVersions/2, c.mark(), true)
		if len(c.Versions)+len(v) >= mostVersions || some && len(kinds.branches) > 0 && c.Noted == notedBranches {
			missing := notedSome
			if some {
				missing = notedBranches
			}
			c.Noted = c.Noted.and(missing)
			return *c != before
		}
	}
	list := append(linesOf(c.Versions), v)
	slices.Sort(list)
	c.Versions = strings.Join(list, "\n")
	return *c != before
}

// leftOut tells whether an earlier version left out versions of a list. Test versions wrote a line for them and no mark.
func leftOut(versions string, noted Noted) bool {
	return noted == notedBefore && (versions == "" || hasLine(versions, "…"))
}

// cutLists remembers how long lists were cut. Thousands of findings can go at once, with the same words.
var cutLists = struct {
	sync.Mutex
	of map[*Words]*kindsOf
}{of: map[*Words]*kindsOf{}}

// versionsFor returns the versions that are stored with one finding, in so many bytes. Kept is that of its host.
func (c *Words) versionsFor(room int, kept bool) (string, Noted) {
	noted := c.mark()
	if kept {
		noted = noted.and(c.Kept)
	}
	if noted >= notedUnsaid {
		return "", notedBefore
	}
	if len(c.Versions) <= room {
		return c.Versions, noted
	}
	cutLists.Lock()
	defer cutLists.Unlock()
	k := cutLists.of[c]
	if k == nil {
		if len(cutLists.of) >= 1000 {
			clear(cutLists.of)
		}
		found := c.kinds()
		k = &found
		cutLists.of[c] = k
	}
	return k.within(room, noted, false)
}

// canBeAmong tells whether a version that counts as repaired can be one with which the CVE was reported, although the list
// of them does not have it.
func (program *Program) canBeAmong(version string, texts []string, o Order) bool {
	switch program.Noted {
	case notedAll:
		return program.Versions == "" // the records had none, so nobody knows that of this host
	case notedBranches:
		some, _ := explains(version, texts, o)
		return some
	case notedSome:
		return true
	}
	if !leftOut(program.Versions, program.Noted) {
		return false // an earlier version stored a list as a whole or not at all
	}
	// It left the list out. A package manager has one way to count, so what is above every limit is no version with the
	// flaw. Programs of Windows can count in ways of their own. And what is said today is not enough when nothing was said
	// about this host: its version could have been the one that is wrong now.
	if o == Numbers || o == AnyOrder || len(texts) == 0 || program.Condition == "" {
		return true
	}
	return slices.ContainsFunc(texts, func(text string) bool { return against(version, text, o) != fixed })
}
