package app

import "github.com/rzvn01/flawforge/internal/store"

// LackingReports are the stored reports that could not be read at the two ends of a period.
type LackingReports struct {
	Then int `json:"then"`
	Now  int `json:"now"`
}

func unreadable(then, now *store.Standing) *LackingReports {
	u := &LackingReports{}
	if then != nil {
		u.Then = then.Unreadable
	}
	if now != nil {
		u.Now = now.Unreadable
	}
	if *u == (LackingReports{}) {
		return nil
	}
	return u
}

// text comes before the figures, so that nobody takes what is missing for a repair.
func (u *LackingReports) text() string {
	switch {
	case u.Now > u.Then:
		return several(u.Now, "stored report") + " could not be read at the end of this time. The figures lack the findings of such reports, so fewer findings can come from that and do not prove repairs."
	case u.Then > u.Now:
		return several(u.Then, "stored report") + " could not be read at the start of this time. The figures of that day lack the findings of such reports, so more findings can come from that."
	}
	return several(u.Now, "stored report") + " could not be read, neither at the start nor at the end of this time. The figures lack the findings of such reports."
}
