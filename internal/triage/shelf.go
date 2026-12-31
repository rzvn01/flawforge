package triage

import (
	"fmt"
	"hash/maphash"
	"slices"
)

// A large site has millions of conditions, and most of them say the same as others: an update fixes many CVEs at once, and
// one read says nearly the same as the one before. So their words exist once, also while an old and a new inventory are
// both in memory.

// Words are the texts of a condition. Several conditions share them, so nobody may change them: change a copy.
type Words struct {
	Pkg, Family, Text string

	// Lists of lines, so that conditions can be compared.
	Others   string // what is said about other branches of the package. Text has the highest version
	Versions string // that were installed where the CVE is reported
	System   bool   // the scanner says that this is the system itself, whatever its name
	Noted    Noted  // what is missing in Versions
	Kept     Noted  // the same for hosts that the last complete read did not replace, see Host.Kept
	NoFix    NoFix  // why there is no fixed version. Only reports say it; the words of Wazuh are in Text
}

// Equal tells whether two conditions say the same.
func (c Condition) Equal(o Condition) bool {
	return c.By == o.By && (c.Words == o.Words || *c.Words == *o.Words)
}

func (c Condition) String() string {
	return fmt.Sprintf("{%s %s %s %d %s %s}", c.Pkg, c.Family, c.Text, c.By, c.Others, c.Versions)
}

// shelf has the words of an inventory that is being made.
type shelf struct {
	interner
	seed  maphash.Seed
	words map[uint64]*Words // by a sum of the texts. When two have the same sum, one of them is not shared
	most  int               // when to forget those that are not used any more
	old   map[string]*CVE   // of the inventory before
}

func newShelf(old *Inventory) *shelf {
	s := &shelf{interner: interner{}, seed: maphash.MakeSeed(), words: map[uint64]*Words{}, most: 1 << 16}
	if old = old.Bare(); old != nil {
		s.old = make(map[string]*CVE, len(old.CVEs))
		for i := range old.CVEs {
			s.old[old.CVEs[i].ID] = &old.CVEs[i]
		}
	}
	return s
}

// share returns the copy of these words that everybody uses, preferably that of the inventory before.
func (s *shelf) share(cve string, w Words) *Words {
	sum := maphash.Comparable(s.seed, w)
	kept := s.words[sum]
	if kept != nil && *kept == w {
		return kept
	}
	if old := s.old[cve]; old != nil {
		if at := slices.IndexFunc(old.Conditions, func(k Condition) bool { return *k.Words == w }); at >= 0 {
			return old.Conditions[at].Words
		}
	}
	own := &Words{s.keep(w.Pkg), s.keep(w.Family), s.keep(w.Text), s.keep(w.Others), s.keep(w.Versions), w.System, w.Noted, w.Kept, w.NoFix}
	if kept == nil {
		s.words[sum] = own
	}
	return own
}

// tidy forgets the words that no CVE has any more: a condition gets others with every version that is found.
func (s *shelf) tidy(list []CVE) {
	if len(s.words) < s.most {
		return
	}
	s.interner, s.words = interner{}, map[uint64]*Words{}
	for i := range list {
		for _, c := range list[i].Conditions {
			s.words[maphash.Comparable(s.seed, *c.Words)] = c.Words
			for _, text := range []string{c.Pkg, c.Family, c.Text, c.Others, c.Versions} {
				s.keep(text)
			}
		}
	}
	s.most = max(1<<16, 2*len(s.words))
}

// complete works out the rest of a CVE once its conditions are there. When nothing has changed, it has those of the
// inventory before.
func (s *shelf) complete(c *CVE) {
	sortConditions(c.Conditions)
	if old := s.old[c.ID]; old != nil && old.Pkg == c.Pkg && len(c.Conditions) > 0 && slices.EqualFunc(c.Conditions, old.Conditions, Condition.Equal) {
		c.Conditions, c.Fixes = old.Conditions, old.Fixes
		return
	}
	if len(c.Conditions) > 0 {
		c.Conditions = tight(c.Conditions)
	}
	c.Fixes = fixes(c.Pkg, c.Conditions)
}
