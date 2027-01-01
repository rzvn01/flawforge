package app

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// recordGrace is shorter than the time that a stopping server has.
const recordGrace = 15 * time.Second

// Recorded counts what a new read changed.
type Recorded struct {
	Gone     int // missing now; they count as fixed after some time
	Fixed    int
	Returned int // back before they counted as fixed
	Reopened int
	Appeared int
	Waiting  int // gone for long enough and asked about, but nothing proves a repair: the program is still there, or nobody can tell
	// Gone although the program is still there, but on so many hosts and for so long that Wazuh must have taken it back.
	Withdrawn int
	Updated   int // gone with a new version of which nobody can tell whether it has the flaw
	Held      int // gone before, on hosts that are held now: nothing is judged there for now
}

// Any tells whether there was a change at all.
func (r Recorded) Any() bool {
	r.Waiting, r.Held = 0, 0
	return r != Recorded{}
}

// CountUnnamed notes in the next read of Wazuh whether the site ever had records without a package, before anything is
// judged or stored. A finding that waits since an earlier version can be the last that knows of one.
func CountUnnamed(ctx context.Context, db *store.Store, prev, next *triage.Inventory) error {
	next.CountUnnamed(prev)
	if prev != nil && prev.Unnamed != nil || next.Unnamed == nil || *next.Unnamed > 0 {
		return nil
	}
	waiting, err := db.Pending(ctx)
	if err != nil {
		return err
	}
	some := 0
	for i := range waiting {
		if waiting[i].SaysUnnamed() {
			some++
		}
	}
	next.Unnamed = &some
	return nil
}

// Record compares the inventory in use with the next one and records what was fixed and what came back. It runs before
// the next one is stored: when the program ends in between, the comparison is made again and records nothing twice.
// A fix is only confirmed when the program with the flaw is not installed any more.
func (w *World) Record(ctx context.Context, db *store.Store, next *triage.Inventory, confirmAfter time.Duration, installed triage.Installed) (r Recorded, err error) {
	return w.RecordWazuh(ctx, db, w.Inv, next, confirmAfter, installed, nil, func(cve, host string) bool { return false })
}

// RecordWazuh does the same for two reads of Wazuh, of which prev is part of the inventory in use. A finding that the
// report of another scanner has too, as reported tells, is neither fixed nor new.
func (w *World) RecordWazuh(ctx context.Context, db *store.Store, prev, next *triage.Inventory, confirmAfter time.Duration, installed triage.Installed, verdicts *triage.Verdicts, reported func(cve, host string) bool) (r Recorded, err error) {
	stopping := ctx
	ctx, stop := context.WithCancel(context.WithoutCancel(stopping))
	defer stop()
	defer context.AfterFunc(stopping, func() { time.AfterFunc(recordGrace, stop) })()
	now := w.Now()
	gone, appeared, again := triage.Changes(prev, next, w.rules)
	already, err := w.pending(ctx, db)
	if err != nil {
		return r, err
	}
	fresh := w.firstSeen(prev, appeared, again, already)
	missing := missingSince(prev, next, gone, already)
	unseen, err := w.lostUnseen(ctx, db, prev, next, reported)
	if err != nil {
		return r, err
	}
	missing = append(missing, unseen...)
	for i := range missing {
		missing[i].Noted = now
	}
	if err = db.AddPending(ctx, missing); err != nil {
		return r, err
	}
	pending := already
	if len(missing) > 0 {
		if pending, err = w.pending(ctx, db); err != nil {
			return r, err
		}
	}
	if pending, err = w.followNames(ctx, db, prev, next, pending, now); err != nil {
		return r, err
	}
	returned, confirmed := triage.Settle(pending, next, confirmAfter)
	// One that is back only in the next inventory goes on waiting until that is the one in use. If the program ends
	// before, and the finding goes again, nobody else would know of the fix. The same for a higher severity.
	returned = slices.DeleteFunc(returned, func(p triage.Pending) bool {
		i, n := prev.CVE(p.CVE), prev.Host(p.Host)
		return i < 0 || n < 0 || prev.Finding(i, n) < 0 || prev.Outranked(&p)
	})
	// Its host can leave before that. The finding was back, so it goes with the host like all others there. If it stayed, a report
	// about the machine would get the first day from it, months later.
	has := next.Has()
	for _, p := range pending {
		if i, n := prev.CVE(p.CVE), prev.Host(p.Host); i >= 0 && n >= 0 && prev.Finding(i, n) >= 0 && !has(p.Host) && !prev.Outranked(&p) {
			returned = append(returned, p)
		}
	}
	Noted(prev, next, confirmed)
	quiet := w.weigh(confirmed)
	// Nobody has asked about those that are gone since this read.
	early := triage.Early(slices.DeleteFunc(slices.Clone(pending), func(p triage.Pending) bool { return p.Noted.Equal(now) }), next, confirmAfter)
	for i := range early {
		early[i].Only(next)
	}
	w.weigh(early)
	ready := len(confirmed)
	confirmed, updated, seen := w.confirm(confirmed, early, next, installed, confirmAfter, verdicts, db.Awake(ctx))
	soon := map[[2]string]bool{}
	for i := range early {
		soon[[2]string{early[i].CVE, early[i].Host}] = true
	}
	for i := range confirmed {
		if soon[[2]string{confirmed[i].CVE, confirmed[i].Host}] {
			ready++
		}
	}
	seen, withdrawn := takenBack(seen, pending, next, quiet)
	if err = db.AddPending(ctx, seen); err != nil {
		return r, err
	}
	// These leave without being fixed, and the history says why.
	// What waited can be more severe than what another package of the host is reported with now. When its own package is
	// repaired, the CVE is still open there, and only the higher severity ends.
	open := func(cve, host string) bool {
		i, n := next.CVE(cve), next.Host(host)
		return i >= 0 && n >= 0 && next.Finding(i, n) >= 0
	}
	// That other package can be only in the next inventory. If the program ends before that is in use, nothing would show
	// the CVE. So this one goes on waiting for a read too, like those that are back.
	newer := func(p triage.Pending) bool {
		i, n := prev.CVE(p.CVE), prev.Host(p.Host)
		return open(p.CVE, p.Host) && (i < 0 || n < 0 || prev.Finding(i, n) < 0)
	}
	confirmed, updated, withdrawn = slices.DeleteFunc(confirmed, newer), slices.DeleteFunc(updated, newer), slices.DeleteFunc(withdrawn, newer)
	day := next.Updated.UTC().Format(time.DateOnly)
	var left []triage.Change
	for _, p := range slices.Concat(updated, withdrawn) {
		if w.among.has(p.CVE, p.Host) || open(p.CVE, p.Host) { // the history says nothing while another server or package has it
			continue
		}
		p.Host = w.among.shown(p.Host)
		p.Days, p.OnTime = max(0, int(next.Updated.Unix()/86400)-p.First()), 0
		p.Pkg = p.Known()
		left = append(left, p.Change)
	}
	if err = db.LeaveUnproven(ctx, day, left, slices.Concat(updated, withdrawn)); err != nil {
		return r, err
	}
	firstDays := map[[2]string]int{}
	for i := range confirmed {
		confirmed[i].Pkg = confirmed[i].Known()
		// It was open until now. How long the repair took ends when it went, unless its program was found after that.
		p := &confirmed[i]
		first, today := p.First(), int(next.Updated.Unix()/86400)
		firstDays[[2]string{p.CVE, p.Host}] = first
		if p.Day = max(p.Day, day); !p.Kept.IsZero() {
			p.Days, p.OnTime = max(0, today-first), 0
			_, exploited := w.Exploited[p.CVE]
			if p.Days <= w.rules.AllowedFor(p.CVE, p.Host, p.Severity, exploited) {
				p.OnTime = 1
			}
		}
	}
	// Wazuh is certain about these now, the others go on waiting. While another scanner reports one, the next report of
	// that scanner decides.
	settled, waiting := slices.Concat(returned, confirmed), ready-len(confirmed)-len(updated)-len(withdrawn)
	confirmed = slices.DeleteFunc(confirmed, func(p triage.Pending) bool { return w.reported(reported, p.CVE, p.Host) || open(p.CVE, p.Host) })
	others := func(c triage.Change) bool { return w.reported(reported, c.CVE, c.Host) }
	appeared, again, fresh = slices.DeleteFunc(appeared, others), slices.DeleteFunc(again, others), slices.DeleteFunc(fresh, others)
	fixed := confirmed
	if w.among != nil {
		fixed = slices.Clone(confirmed)
		for i := range fixed {
			fixed[i].Host = w.among.shown(fixed[i].Host)
		}
		for _, list := range [][]triage.Change{appeared, again, fresh} {
			for i := range list {
				list[i].Host = w.among.shown(list[i].Host)
			}
		}
	}
	if err = db.Settle(ctx, triage.ByDay(fixed), settled); err != nil {
		return r, err
	}
	// The list can have been wrong for more than a day.
	removed := slices.DeleteFunc(slices.Clone(confirmed), func(p triage.Pending) bool { return len(p.Proof.Removed()) == 0 })
	for i := range removed { // the history has the days until it went, and here the first day counts
		p := &removed[i]
		if day, err := time.Parse(time.DateOnly, p.Day); err == nil {
			p.Days = int(day.Unix()/86400) - firstDays[[2]string{p.CVE, p.Host}]
		}
		p.FixedOn = w.among.shown(p.Host)
	}
	if err = db.AddRemoved(ctx, removed); err != nil {
		return r, err
	}
	// Before what came back is in the history: one that only came back is known there by then.
	if err = db.AddNew(ctx, day, fresh); err != nil {
		return r, err
	}
	// Only what was fixed once can be reopened.
	back, err := db.FixedBefore(ctx, slices.Concat(appeared, again))
	if err != nil {
		return r, err
	}
	for i := range back {
		back[i].By = triage.Wazuh
	}
	// The day of the read and not of the clock, like the other changes.
	if err = db.AddChanges(ctx, store.Reopened, next.Updated.UTC().Format(time.DateOnly), back); err != nil {
		return r, err
	}
	return Recorded{len(gone), len(confirmed), len(returned), len(back), len(appeared), waiting, len(withdrawn), len(updated), onHeld(pending, returned, next)}, nil
}

// firstSeen returns the findings that appeared and do not just come back after a while. What the first scan of a host brings
// is not new: it was there before.
func (w *World) firstSeen(prev *triage.Inventory, appeared, again []triage.Change, waiting []triage.Pending) []triage.Change {
	if !w.ListNew {
		return nil
	}
	back := make(map[[2]string]bool, len(waiting))
	for i := range waiting {
		back[[2]string{waiting[i].CVE, waiting[i].Host}] = true
	}
	return slices.DeleteFunc(slices.Concat(appeared, slices.DeleteFunc(slices.Clone(again), func(c triage.Change) bool {
		n := prev.Host(c.Host)
		return n < 0 || !prev.Hosts[n].HadFindings
	})), func(c triage.Change) bool { return back[[2]string{c.CVE, c.Host}] })
}

// onHeld counts the findings that wait on hosts that are held.
func onHeld(pending, returned []triage.Pending, next *triage.Inventory) (count int) {
	back := make(map[[2]string]bool, len(returned))
	for i := range returned {
		back[[2]string{returned[i].CVE, returned[i].Host}] = true
	}
	for i := range pending {
		p := &pending[i]
		if n := next.Host(p.Host); n >= 0 && next.Hosts[n].HeldSince != "" && !back[[2]string{p.CVE, p.Host}] {
			count++
		}
	}
	return count
}

// lostUnseen finds what came back and went again before anybody could use the inventory that had it: the program stopped
// between recording that and storing the inventory. Wazuh has seen it, so it is open until something proves its repair.
func (w *World) lostUnseen(ctx context.Context, db *store.Store, prev, next *triage.Inventory, reported func(cve, host string) bool) (out []triage.Pending, err error) {
	rows, err := db.SeenAgainSince(ctx, next.Updated.UTC().AddDate(0, 0, -2).Format(time.DateOnly))
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	has := func(inv *triage.Inventory, c *triage.Change) bool {
		i, n := inv.CVE(c.CVE), inv.Host(c.Host)
		return i >= 0 && n >= 0 && inv.Finding(i, n) >= 0
	}
	var packages map[string]string
	for _, c := range rows {
		if w.among != nil {
			if c.Host = w.among.Own(c.Host); c.Host == "" || w.among.waits(c.CVE, c.Host) {
				continue
			}
		}
		n := next.Host(c.Host)
		if n < 0 || w.among.has(c.CVE, c.Host) || has(prev, &c) || has(next, &c) || w.reported(reported, c.CVE, c.Host) {
			continue
		}
		h := &next.Hosts[n]
		p := triage.Pending{Change: c, Since: next.ReadAt(h), Noted: w.Now(), Family: triage.OSFamily(h.OS), Programs: next.ProgramsOf(c.CVE, h)}
		if int(c.Rated>>7) == c.Severity {
			p.Code = c.Rated // the score that was read then, or the pages would show the severity alone
		}
		if p.Programs == nil {
			p.Programs = prev.ProgramsOf(c.CVE, h)
		}
		if p.Programs == nil && c.Pkg != "" {
			p.Programs = []triage.Program{{Name: c.Pkg}}
		}
		if p.Programs == nil {
			if packages == nil {
				if packages, err = db.Packages(ctx); err != nil {
					return nil, err
				}
			}
			if pkg := packages[c.CVE]; pkg != "" {
				p.Programs = []triage.Program{{Name: pkg, Borrowed: true}} // of some host that had the CVE
			}
		}
		if c.Pkg != "" {
			p.Packages = []string{c.Pkg} // the history names it
		}
		// The inventory that had it is lost, so nobody knows whether it was here from other packages too.
		if n := len(p.Programs); n > 0 {
			p.Programs[n-1].More = true
		}
		out = append(out, p)
	}
	return out, nil
}

// missingSince returns what is gone since the read before, and the higher severity of a finding when its package is gone and
// another one still has the CVE. Waiting are the findings that were gone before.
func missingSince(prev, next *triage.Inventory, gone []triage.Change, waiting []triage.Pending) []triage.Pending {
	out := lost(prev, next, gone)
	lowered := lost(prev, next, triage.Lowered(prev, next))
	for i := range lowered {
		lowered[i].Only(next)
	}
	if out = append(out, lowered...); len(out) == 0 {
		return nil
	}
	at := make(map[[2]string]int, len(out))
	for i := range out {
		at[[2]string{out[i].CVE, out[i].Host}] = i
	}
	for i := range waiting {
		p := &waiting[i]
		if k, ok := at[[2]string{p.CVE, p.Host}]; ok && prev.Outranked(p) {
			out[k].Joined(p)
		}
	}
	return out
}

// lost are findings that Wazuh does not have any more, with the programs they came from. Only prev knows those: the
// inventory in use also has what other scanners say about packages, under names that Wazuh does not use.
func lost(prev, next *triage.Inventory, gone []triage.Change) []triage.Pending {
	out := make([]triage.Pending, len(gone))
	// After a day of updates there are hundreds of thousands. Most hosts with the same system have the same programs for a
	// CVE, so equal lists are in memory once. Nobody may write into them. All changes of a CVE are together.
	cve, known, besides := "", map[string][][]triage.Program{}, map[string][]triage.Program{}
	for i, c := range gone {
		n := prev.Host(c.Host)
		h := &prev.Hosts[n]
		if c.CVE != cve {
			cve = c.CVE
			clear(known)
			clear(besides)
		}
		programs := prev.ProgramsOf(cve, h)
		if at := slices.IndexFunc(known[h.OS], func(list []triage.Program) bool { return slices.Equal(list, programs) }); at >= 0 {
			programs = known[h.OS][at]
		} else {
			known[h.OS] = append(known[h.OS], programs)
		}
		at := prev.Finding(prev.CVE(cve), n)
		names := prev.NamesAt(prev.CVE(cve), at)
		key := h.OS + "\n" + strings.Join(names, "\n")
		others, ok := besides[key]
		if !ok {
			others = prev.Besides(cve, h)
			besides[key] = others
		}
		since := next.Updated
		if m := next.Host(c.Host); m >= 0 {
			since = next.ReadAt(&next.Hosts[m])
		}
		out[i] = triage.Pending{Change: c, Code: prev.Code[at], Packages: names, Since: since, Held: h.HeldSince != "", Family: triage.OSFamily(h.OS), Programs: programs, Besides: others}
	}
	return out
}

// Noted completes findings that an earlier version has stored.
func Noted(prev, next *triage.Inventory, fixes []triage.Pending) {
	for i := range fixes {
		p := &fixes[i]
		p.Only(next)
		if triage.WithoutPackage(p.Packages) {
			p.Programs = triage.NoProgram() // those of other hosts prove nothing
			continue
		}
		if p.Sure {
			shown(p, p.Program, p.Version)
		}
		old := p.Family == "" && len(p.Packages) == 0 // it did not note whether the finding had a package at all
		if n := len(p.Programs); n > 0 && len(p.Packages) == 0 && !p.Shown && !p.Programs[n-1].Guess {
			// These are the programs of its neighbours. Its own record may have named none, so they prove nothing here.
			p.Programs = slices.Clone(p.Programs)
			p.Programs[n-1].Guess = true
		}
		if len(p.Programs) > 0 && !old {
			continue
		}
		h := &next.Hosts[next.Host(p.Host)]
		from := prev
		if prev.CVE(p.CVE) < 0 {
			from = next
		}
		nothing := len(p.Programs) == 0 && len(p.Packages) == 0
		p.Programs = from.Renewed(p.CVE, h, p.Programs)
		if n := len(p.Programs); old && n > 0 {
			// Without any note, it can have come from a program that the CVE is in on no host any more.
			p.Programs[n-1].Guess, p.Programs[n-1].More = true, p.Programs[n-1].More || nothing
		}
	}
}

// AskPrograms asks for the programs that RecordWazuh will need and returns their answers. Asking can take minutes, and
// nobody can hand in a report while RecordWazuh runs. The answers stay right meanwhile: reports change nothing in Wazuh,
// they can only settle a fix that waits or change its day. A fix that nobody has asked about waits for the next round.
//
// It works out the verdicts too, so that RecordWazuh finds them among those that are remembered.
func (w *World) AskPrograms(ctx context.Context, db *store.Store, prev, next *triage.Inventory, confirmAfter time.Duration, installed triage.Installed, verdicts *triage.Verdicts) (triage.Installed, error) {
	if installed == nil {
		return nil, nil
	}
	pending, err := w.pending(ctx, db)
	if err != nil {
		return nil, err
	}
	if confirmAfter <= 0 { // then even those that are gone since this read
		gone, _, _ := triage.Changes(prev, next, w.rules)
		fresh := missingSince(prev, next, gone, pending)
		again := map[[2]string]bool{}
		for i := range fresh {
			again[[2]string{fresh[i].CVE, fresh[i].Host}] = true
		}
		pending = append(slices.DeleteFunc(pending, func(p triage.Pending) bool { return again[[2]string{p.CVE, p.Host}] }), fresh...)
	}
	_, due := triage.Settle(pending, next, confirmAfter)
	Noted(prev, next, due)
	early := triage.Early(pending, next, confirmAfter)
	w.weigh(due)
	for i := range early {
		early[i].Only(next)
	}
	w.weigh(early)
	answers, asked := map[string]map[string][]string{}, map[string]bool{}
	w.confirm(due, early, next, func(agents, names []string) map[string]map[string][]string {
		for _, name := range names {
			asked[name] = true
		}
		answers = installed(agents, names)
		return answers
	}, confirmAfter, verdicts, nil)
	return func(_, names []string) map[string]map[string][]string {
		if slices.ContainsFunc(names, func(name string) bool { return !asked[name] }) {
			return map[string]map[string][]string{} // a program without an answer would look removed
		}
		return answers
	}, nil
}

// weigh notes which findings are too important to leave without a proof.
func (w *World) weigh(list []triage.Pending) *triage.Quiet {
	quiet := &triage.Quiet{Exploited: triage.KnownExploited(w.guarded())}
	if w.Settings != nil {
		quiet.Days = w.Settings.QuietDays
	}
	for i := range list {
		p := &list[i]
		p.Grave = quiet.Never(p.CVE, max(p.Severity, int(p.Code>>7)))
	}
	return quiet
}

const (
	// askedFor is how long a host may have no list of programs before its findings are shown as open.
	askedFor = 3 * 24 * time.Hour
	// Fixes that wait are forgotten when their hosts have been gone for a year. These hosts are not.
	waitsSince = 30 * 24 * time.Hour
)

// shown notes that the list of a host has a program of the finding in a version that surely has the flaw.
func shown(p *triage.Pending, name, version string) {
	p.Shown = p.Shown || version != "" && version != "unknown" && slices.ContainsFunc(p.Programs, func(x triage.Program) bool { return x.Name == name })
}

// soonSure is how long a finding is not shown yet although its time to confirm is over, because its removed program will
// have been missing for long enough in a moment.
const soonSure = 12 * time.Hour

// said returns when somebody last said about a finding that it is fixed or gone. It is worked out when it is needed.
func (w *World) said() func(p *triage.Pending) time.Time {
	last := sync.OnceValue(func() map[[2]string]time.Time {
		out := map[[2]string]time.Time{}
		for _, e := range w.Sum.Active {
			if e.State != "Fixed" && e.State != triage.Checked {
				continue
			}
			at, err := time.Parse(time.RFC3339, cmp.Or(e.FixedAt, e.At))
			if err != nil {
				continue
			}
			for _, host := range e.Hosts {
				if key := [2]string{e.CVE, host}; at.After(out[key]) {
					out[key] = at
				}
			}
		}
		return out
	})
	return func(p *triage.Pending) time.Time { return last()[[2]string{p.CVE, w.among.shown(p.Host)}] }
}

// cut tells whether the list of programs of a host has surely lost a part. One that is only not certain yet has not.
func (w *World) cut(next *triage.Inventory, host string) bool {
	for i, inv := range []*triage.Inventory{next, w.Inv} {
		if i > 0 {
			host = w.among.shown(host)
		}
		if n := inv.Host(host); n >= 0 && inv.ListInPart(&inv.Hosts[n]) {
			return true
		}
	}
	return false
}

// confirm asks whether the programs behind the fixes are still there. It returns the fixes that are certain, and those
// that wait with something new. When the program is there, or nobody can tell, the finding is open again.
// A newer version that is seen is certain at once, a missing program only when it has been missing for some time. Early are
// those that are not due yet: for them that time begins, and nothing else counts but a newer version.
//
// Verdicts are those that are remembered, or nil. Awake is called again and again, unless it is nil.
func (w *World) confirm(fixes, early []triage.Pending, next *triage.Inventory, installed triage.Installed, confirmAfter time.Duration, verdicts *triage.Verdicts, awake func()) (sure, updated, seen []triage.Pending) {
	now := w.Now()
	signs := triage.SignsOf(next, now)
	again := max(waitsSince/2, confirmAfter+triage.HoldFor) // it stays due, or nobody would look at it for weeks
	all := func(yield func(*triage.Pending) bool) {
		for _, list := range [][]triage.Pending{fixes, early} {
			for i := range list {
				if !yield(&list[i]) {
					return
				}
			}
		}
	}
	said, done := w.said(), 0
	triage.StillThereAs(all, next, installed, verdicts, func(p *triage.Pending, v triage.Verdict, left triage.Left) {
		if awake != nil {
			awake()
		}
		before := *p
		done++
		var missing []string
		if v == triage.Gone || v == triage.Updated {
			missing = left.Missing
		}
		away := len(missing) > 0
		wait := away && !signs.Removed(p, missing, now)
		if wait {
			v, left = triage.InPart, triage.Left{Reason: triage.WhyAway}
		} else if left.Reason == triage.WhySignedIn {
			signs.Removed(p, left.Missing, now) // it notes since when, for people; no time makes it a proof
		} else if !away && v != triage.InPart && v != triage.Unasked && v != triage.NoList {
			p.Away, p.AwaySeen, p.AwayOf = 0, 0, "" // it is there
		}
		if v == triage.There {
			shown(p, left.Name, left.Version)
		}
		switch {
		case v == triage.There:
			p.SideBySide = "" // that version is back
		case left.SideBySide != "":
			p.SideBySide = left.SideBySide
		}
		switch {
		case v == triage.There:
			if p.Flawed = nameAndVersion(left.Name, left.Version); p.Flawed != before.Flawed || !p.FlawedAt.After(said(p)) {
				p.FlawedAt = now
			}
		case v == triage.Unasked, v == triage.NoList, left.Failed(), left.Reason == triage.WhySignedIn, v == triage.InPart && (left.Reason == triage.WhyWazuh5 || left.Reason == triage.WhyPart && w.cut(next, p.Host)):
			// Nobody has looked, the list has surely lost a part, or it is one that proves nothing by what is missing. What was seen last holds.
		default:
			// Sure is of an earlier version when the finding is not due, see Loss.SeenSince.
			p.Flawed, p.FlawedAt, p.Sure = "", time.Time{}, false
		}
		if done > len(fixes) && (v != triage.Gone || away) { // not due
			if v == triage.There || v == triage.Unsure || v == triage.Updated {
				if p.Present = nameAndVersion(left.Name, left.Version); p.Program == "" || left.Version == "" || left.Name == p.Program && left.Version == p.Version {
					p.Present = ""
				}
			}
			if p.Present != before.Present || p.Flawed != before.Flawed || p.Sure != before.Sure || !p.FlawedAt.Equal(before.FlawedAt) || p.Shown != before.Shown || p.Away != before.Away || p.AwaySeen != before.AwaySeen || p.AwayOf != before.AwayOf || p.SideBySide != before.SideBySide {
				seen = append(seen, *p)
			}
			return
		}
		switch v {
		case triage.Gone:
			p.Why, p.Proof = "", left.Proof
			sure = append(sure, *p)
			return
		case triage.Updated:
			p.Why, p.Proof = cmp.Or(left.Reason, triage.WhyNewVersion), left.Proof
			updated = append(updated, *p)
			return
		case triage.There, triage.Unsure:
			p.Program, p.Version, p.Present, p.Sure, p.Runs, p.Limit = left.Name, left.Version, "", v == triage.There, left.Runs, left.Limit
			p.Why, p.Proof = left.Reason, left.Proof
			p.Looked = triage.Looked(p.Looked, next.Updated)
			if p.Kept.IsZero() {
				p.Kept = now
			}
		case triage.InPart: // it can last for days, and until then the finding is on no other page
			p.Program, p.Version, p.Present, p.Sure, p.Runs, p.Why, p.Proof = "", "", "", false, false, left.Reason, nil
			if p.Kept.IsZero() && (!wait || now.Sub(p.Since) > confirmAfter+soonSure) {
				p.Kept = now
			}
		case triage.Unasked:
			if p.Kept.IsZero() && now.Sub(p.Since) > askedFor {
				p.Kept = now
			}
		case triage.NoList, triage.System:
			// That Wazuh does not report it any more is no proof, however long it lasts.
			if p.Kept.IsZero() {
				p.Kept = now
			}
		}
		if !p.Kept.IsZero() && now.Sub(p.Since) > again+waitsSince/2 {
			if p.Noted.IsZero() {
				p.Noted = p.Since
			}
			p.Since = now.Add(-again)
		}
		if p.Version != before.Version || p.Present != before.Present || p.Program != before.Program || p.Sure != before.Sure || p.Limit != before.Limit || p.Runs != before.Runs || p.Why != before.Why || !p.Kept.Equal(before.Kept) || len(p.Looked) == 0 != (len(before.Looked) == 0) || len(p.Looked) > 0 && p.Looked[len(p.Looked)-1] != before.Looked[len(before.Looked)-1] || !p.Since.Equal(before.Since) || p.AwaySeen != before.AwaySeen || p.AwayOf != before.AwayOf || p.SideBySide != before.SideBySide || p.Shown != before.Shown || p.Flawed != before.Flawed || !p.FlawedAt.Equal(before.FlawedAt) {
			seen = append(seen, *p)
		}
	})
	return sure, updated, seen
}

// takenBack finds what Wazuh lost on several hosts long ago, reports on none for this version of the program, and has
// found again on none. Then it was wrong before, or its data about the CVE has changed. That is no fix, and it leaves only
// by the same rule as what the reports of other scanners do not have any more.
func takenBack(seen, pending []triage.Pending, next *triage.Inventory, quiet *triage.Quiet) (left, withdrawn []triage.Pending) {
	type about struct{ cve, program, version string }
	hosts := map[about]map[string]bool{}
	key := func(p *triage.Pending) about { return about{p.CVE, p.Program, p.Version} }
	latest := map[[2]string]*triage.Pending{}
	for i := range seen {
		latest[[2]string{seen[i].CVE, seen[i].Host}] = &seen[i]
	}
	last := func(p *triage.Pending) *triage.Pending { return cmp.Or(latest[[2]string{p.CVE, p.Host}], p) }
	looked := func(p *triage.Pending) []int { return last(p).Looked }
	for i := range pending {
		p := &pending[i]
		if p.Program == "" || p.Runs || p.Kept.IsZero() || !quiet.Over(p.CVE, max(p.Severity, int(p.Code>>7)), looked(p)) || next.Reports(p.CVE, p.Program, p.Version) {
			continue
		}
		os := "" // of a host that is not in the list of agents now, and can come back
		if n := next.Host(p.Host); n >= 0 {
			os = next.Hosts[n].OS
		}
		if p.Silent(os) || last(p).Sure {
			continue // nobody reports it any more, whether it is repaired or not; and a version that surely has the flaw is still there
		}
		if hosts[key(p)] == nil {
			hosts[key(p)] = map[string]bool{}
		}
		hosts[key(p)][p.Host] = true
	}
	gone := map[store.Pair]bool{}
	for i := range pending {
		if p := &pending[i]; hosts[key(p)][p.Host] && len(hosts[key(p)]) >= 3 {
			w := *p
			days := looked(p)
			w.Why = triage.WhyQuiet
			w.Proof = &triage.Proof{By: triage.Wazuh, At: next.Updated, Scans: len(days), Since: time.Unix(int64(slices.Min(days))*86400, 0).UTC()}
			withdrawn = append(withdrawn, w)
			gone[store.Pair{CVE: p.CVE, Host: p.Host}] = true
		}
	}
	left = slices.DeleteFunc(seen, func(p triage.Pending) bool { return gone[store.Pair{CVE: p.CVE, Host: p.Host}] })
	return left, withdrawn
}

// Rechecked is what the rule of today says about fixes that were recorded before.
type Rechecked struct {
	At      string           // when it began, see store.CheckTime
	All     []triage.Change  // what was checked
	Wait    int              // so many could not be, because the list of programs of their host cannot be believed yet
	Waiting []triage.Pending // these
	Back    []triage.Pending // their programs are still there, so they wait again
	// There is a new version, and nobody can tell whether it repairs the flaw. They keep their word in the history: they
	// left by the rule of their day, and nothing says that they are open.
	Updated []triage.Pending
	// The same for kernels on hosts that do not say which one runs. A new one would never get the word "fixed" there.
	Kernels         []triage.Pending
	Sure            []triage.Pending // the proven ones, with what was seen
	Unsure          []triage.Pending // of Unknown: only hosts with another system say which package it can be
	Proven, Unknown int              // Unknown: nobody can judge them any more
	// All of Unknown: those on hosts that are still there, and the others.
	Unchecked, Homeless []triage.Pending
}

// GiveUp opens the fixes whose host has had no list for too long that can be believed: nobody has ever seen a repair. They wait
// again, like every finding without a proof, and are fixed as soon as there is one.
func (r *Rechecked) GiveUp() {
	r.Back = append(r.Back, r.Waiting...)
	waited := make(map[[2]string]bool, len(r.Waiting))
	for i := range r.Waiting {
		waited[[2]string{r.Waiting[i].CVE, r.Waiting[i].Host}] = true
	}
	r.Unchecked = slices.DeleteFunc(r.Unchecked, func(x triage.Pending) bool { return waited[[2]string{x.CVE, x.Host}] })
	r.Unknown, r.Wait, r.Waiting = r.Unknown-r.Wait, 0, nil
}

// LoseTheWord takes the word from kernels of which nobody can tell whether they run: they are "no longer reported", as they
// would be today. Critical ones and those that are exploited are open again. Back has these and the ones that are wrong.
// All is for the stricter way, which does the same with every fix that nobody can prove. When its host is gone, nobody
// could ever close it, so it is not open again.
func (r *Rechecked) LoseTheWord(all bool) (back, lost []triage.Pending) {
	back = slices.Clone(r.Back)
	for _, p := range r.Kernels {
		if p.Grave {
			back = append(back, p)
		} else {
			lost = append(lost, p)
		}
	}
	if !all {
		return back, lost
	}
	for _, p := range slices.Concat(r.Unchecked, r.Updated) {
		if p.Grave {
			p.Why, p.Proof = "", nil
			back = append(back, p)
		} else {
			lost = append(lost, p)
		}
	}
	return back, append(lost, r.Homeless...)
}

// Unproven looks at fixes that were recorded before a fix needed a proof.
func (w *World) Unproven(ctx context.Context, db *store.Store, next *triage.Inventory, since time.Time, installed triage.Installed) (*Rechecked, error) {
	out, quiet := &Rechecked{At: store.CheckTime()}, &triage.Quiet{Exploited: triage.KnownExploited(w.guarded())}
	unchecked := func(p triage.Pending) {
		p.Why, p.Kept, p.Grave = triage.WhyBefore, w.Now(), quiet.Never(p.CVE, p.Severity)
		if n := next.Host(p.Host); n >= 0 && triage.KernelNotSeen(p.Pkg, &next.Hosts[n]) {
			if p.Programs == nil { // so that it can be looked for
				p.Programs = []triage.Program{{Name: p.Pkg}}
			}
			out.Kernels = append(out.Kernels, p)
			return
		}
		out.Unchecked, out.Unknown = append(out.Unchecked, p), out.Unknown+1
	}
	fixes, err := db.UnprovenSince(ctx, since.UTC().Format(time.DateOnly))
	if err != nil {
		return nil, err
	}
	var rows []triage.Pending
	for _, c := range fixes {
		n := next.Host(c.Host)
		if n < 0 || next.Hosts[n].Agent == nil {
			c.Why = triage.WhyBefore // the host is gone, or Wazuh does not know it
			out.Homeless, out.Unknown = append(out.Homeless, triage.Pending{Change: c}), out.Unknown+1
			continue
		}
		if i := next.CVE(c.CVE); i >= 0 && next.Finding(i, n) >= 0 {
			continue // it is open anyway, and counts as reopened
		}
		p := triage.Pending{Change: c, Programs: next.ProgramsOf(c.CVE, &next.Hosts[n])}
		if p.Since, err = time.Parse(time.DateOnly, c.Day); err != nil || p.Programs == nil {
			unchecked(p) // no host has the CVE any more, so nothing says which program it was
			continue
		}
		rows = append(rows, p)
	}
	asked, wait := false, map[[2]string]bool{}
	var lists map[string]map[string][]string
	triage.StillThere(slices.Values(pointers(rows)), next, func(agents, names []string) map[string]map[string][]string {
		lists = installed(agents, names)
		asked = asked || len(lists) > 0
		return lists
	}, func(p *triage.Pending, v triage.Verdict, left triage.Left) {
		switch v {
		case triage.There, triage.Unsure:
			// The names are those of all hosts with this system, such as one for each language. One of them is there and repaired, and
			// that the others are missing says nothing on Windows: probably this host never had them. Nor does it say anything
			// that a list of versions was cut.
			if left.Reason == triage.WhySignedIn && left.Repaired || v == triage.Unsure && p.AboveLimits(next, lists) {
				unchecked(*p)
				return
			}
			// Which package had it here was not noted, and hosts with another system have others. That says nothing against
			// the fix, and nothing for it.
			if v == triage.Unsure && !slices.ContainsFunc(p.Programs, func(x triage.Program) bool { return !x.Borrowed }) {
				out.Unsure = append(out.Unsure, *p)
				unchecked(*p)
				return
			}
			p.Program, p.Version, p.Sure, p.Kept, p.Runs, p.Limit = left.Name, left.Version, v == triage.There, w.Now(), left.Runs, left.Limit
			out.Back = append(out.Back, *p)
		case triage.Gone:
			p.Proof = left.Proof
			out.Sure, out.Proven = append(out.Sure, *p), out.Proven+1
		case triage.Updated:
			p.Program, p.Version, p.Proof, p.Why = left.Name, left.Version, left.Proof, left.Reason
			p.Kept, p.Grave = w.Now(), quiet.Never(p.CVE, p.Severity)
			if left.Reason == triage.WhyKernelSeen {
				out.Kernels = append(out.Kernels, *p)
				return
			}
			out.Updated = append(out.Updated, *p)
		case triage.Unasked, triage.InPart:
			wait[[2]string{p.CVE, p.Host}] = true
			out.Waiting = append(out.Waiting, *p)
			p.Why, p.Kept, p.Grave = triage.WhyBefore, w.Now(), quiet.Never(p.CVE, p.Severity)
			out.Unchecked, out.Unknown = append(out.Unchecked, *p), out.Unknown+1
		default:
			unchecked(*p)
		}
	})
	out.Wait = len(wait)
	out.All = slices.DeleteFunc(fixes, func(c triage.Change) bool { return wait[[2]string{c.CVE, c.Host}] })
	if len(rows) > 0 && !asked && slices.ContainsFunc(rows, func(p triage.Pending) bool {
		return slices.ContainsFunc(p.Programs, func(x triage.Program) bool { return !x.System })
	}) {
		return nil, errNotAsked
	}
	return out, nil
}

// errNotAsked means that Wazuh did not say what is installed. It is asked again with the next read.
var errNotAsked = errors.New("the programs behind earlier fixes could not be read")

func pointers[T any](list []T) []*T {
	out := make([]*T, len(list))
	for i := range list {
		out[i] = &list[i]
	}
	return out
}

// TeamCounts are today's figures per team for the trend, in the order in which the teams appear.
func (w *World) TeamCounts() (out []store.TeamCount) {
	at := map[string]int{}
	for _, h := range w.Sum.Hosts {
		team := w.teams[h.N]
		if team == "" {
			team = noTeam
		}
		i, ok := at[team]
		if !ok {
			i = len(out)
			at[team] = i
			out = append(out, store.TeamCount{Team: team})
		}
		out[i].Open += h.Open
		out[i].Overdue += h.Overdue
	}
	return out
}
