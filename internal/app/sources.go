package app

import (
	"math/bits"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// kindOf names what a row of the inventory is.
func kindOf(h *triage.Host) string {
	if h.Kind == "" {
		return "host"
	}
	return h.Kind
}

// kindOfID is the kind of something that may be gone: only what reports say has such an ID, see package assets.
func kindOfID(id string) string {
	for _, kind := range assetKinds[1:] {
		if strings.HasPrefix(id, kind+":") {
			return kind
		}
	}
	return assetKinds[0]
}

// kindsText counts for a sentence: "3 hosts and 40 images".
func kindsText(kinds map[string]int) string {
	var parts []string
	for _, kind := range assetKinds {
		if kinds[kind] > 0 {
			parts = append(parts, several(kinds[kind], kind))
		}
	}
	if len(parts) == 0 {
		return several(0, assetKinds[0])
	}
	return listed(parts)
}

func listed(parts []string) string {
	last := len(parts) - 1
	if last <= 0 {
		return strings.Join(parts, "")
	}
	return strings.Join(parts[:last], ", ") + " and " + parts[last]
}

// onlyKind is the kind of all of them, or nothing when there are several.
func onlyKind(kinds map[string]int) string {
	found := ""
	for kind, n := range kinds {
		if n > 0 && found != "" {
			return ""
		} else if n > 0 {
			found = kind
		}
	}
	return found
}

// looks counts the findings that came with the first report of a scanner about a host in a period.
type looks struct {
	w         *World
	first, on [][8]int // per host and scanner, the day of the first report in the period, and whether one counted
	out       FirstLooks
}

func (w *World) firstLooks(p *ReportPeriod) *looks {
	if !w.Inv.Joined() {
		return nil
	}
	l := &looks{w: w, first: make([][8]int, len(w.Inv.Hosts)), on: make([][8]int, len(w.Inv.Hosts))}
	for n := range w.Inv.Hosts {
		for _, r := range value(w.Inv.Hosts[n].Also).Reports {
			if day := int(r.Since.Unix() / 86400); day >= p.first && day <= p.last {
				l.first[n][bits.TrailingZeros8(w.Inv.Bit(r.Scanner))] = day
			}
		}
	}
	return l
}

// count looks at a new finding on a host that was there before.
func (l *looks) count(p int) {
	by, n := l.w.Inv.Of(p), l.w.Inv.On[p]
	for left := by; left != 0; left &= left - 1 {
		// Another scanner has it from an earlier time, or this one found it later.
		if int(l.w.Inv.Seen[p]) > l.first[n][bits.TrailingZeros8(left)] {
			return
		}
	}
	l.out.Findings++
	if l.w.Inv.Code[p]>>7 == criticalLevel {
		l.out.Critical++
	}
	for left := by; left != 0; left &= left - 1 {
		l.on[n][bits.TrailingZeros8(left)] = 1
	}
}

func (l *looks) result() FirstLooks {
	if l == nil {
		return FirstLooks{Scanners: []string{}, Kinds: map[string]int{}}
	}
	who := uint8(0)
	l.out.Kinds = map[string]int{}
	for n := range l.on {
		some := false
		for k, yes := range l.on[n] {
			if yes > 0 {
				who |= 1 << k
				some = true
			}
		}
		if some {
			l.out.Kinds[kindOf(&l.w.Inv.Hosts[n])]++
		}
	}
	l.out.Scanners = l.w.Inv.Names(who)
	return l.out
}

// usedIn says where an image runs, as far as a scanner knows.
func usedIn(h *triage.Host) (out []string) {
	for _, r := range value(h.Also).Reports {
		for _, used := range r.Used {
			if !slices.Contains(out, used) {
				out = append(out, used)
			}
		}
	}
	return out
}

// IsOld tells whether a report is so old that nobody seems to hand in new ones.
func (w *World) IsOld(scanned time.Time) bool {
	return w.ReportDays > 0 && w.age(scanned) >= w.ReportDays
}

func (w *World) age(t time.Time) int { return daysBetween(t, w.Now()) }

func daysBetween(from, to time.Time) int { return int(to.Sub(from).Hours() / 24) }

// oldReports names the scanners that have not reported a host for a long time.
func (w *World) oldReports(h *triage.Host) *string {
	if h.Also == nil {
		return nil
	}
	var names []string
	most := 0
	for _, r := range h.Also.Reports {
		if w.IsOld(r.Scanned) {
			names, most = append(names, r.Scanner), max(most, w.age(r.Scanned))
		}
	}
	if names == nil {
		for _, r := range h.Also.Reports {
			text := ""
			switch {
			case r.Partial != "":
				text = "The last report of " + r.Scanner + " is not complete: " + strings.TrimSuffix(r.Partial, ".") + ". What it does not list any more is kept"
			case r.NoSignIn != "" && r.Kept > 0:
				text = r.NoSignIn + " in the last scan. Findings that only a scan with sign-in has seen are kept (" + strconv.Itoa(r.Kept) + ")"
			default:
				continue
			}
			return &text
		}
		return nil
	}
	text := "No report of " + strings.Join(names, " and ") + " for " + strconv.Itoa(most) + " days; findings may be out of date"
	return &text
}

// Scanners are the names of all that something in the inventory comes from.
func (w *World) Scanners() []string {
	bits := uint8(0)
	for n := range w.Inv.Hosts {
		bits |= w.Inv.Hosts[n].SeenBy()
	}
	return w.Inv.Names(bits)
}

// SeenBy returns the bits of the scanners that report a CVE, 0 for an unknown one.
func (w *World) SeenBy(cve string) (bits uint8) {
	i := w.Inv.CVE(cve)
	if i < 0 {
		return 0
	}
	for p := w.Inv.First[i]; p < w.Inv.First[i+1]; p++ {
		bits |= w.Inv.Of(int(p))
	}
	return bits
}

// SourceFigure says what comes from one scanner.
type SourceFigure struct {
	Scanner               string
	Assets, Findings, Old int
	Last                  time.Time // of its reports
}

// SourceFigures counts what every scanner knows. Wazuh comes first, also when nothing comes from it.
func (w *World) SourceFigures() []SourceFigure {
	names := w.Inv.Scanners
	if names == nil {
		names = []string{triage.Wazuh}
	}
	out := make([]SourceFigure, len(names))
	for i, name := range names {
		out[i].Scanner = name
	}
	for n := range w.Inv.Hosts {
		h := &w.Inv.Hosts[n]
		for i := range out {
			if h.SeenBy()&(1<<i) != 0 {
				out[i].Assets++
			}
		}
		if h.SeenBy()&triage.ByWazuh != 0 && w.wazuhOutOfDate(h) != nil {
			out[0].Old++
		}
		for _, r := range value(h.Also).Reports {
			f := &out[slices.Index(names, r.Scanner)]
			if w.IsOld(r.Scanned) {
				f.Old++
			}
			if r.Scanned.After(f.Last) {
				f.Last = r.Scanned
			}
		}
	}
	for p := range w.Inv.On {
		by := w.Inv.Of(p)
		for i := range out {
			if by&(1<<i) != 0 {
				out[i].Findings++
			}
		}
	}
	return out
}

// oldSources says of which scanners something is out of date in a part of the fleet, how much and since when.
func (w *World) oldSources(s *scope) (out []string) {
	type source struct {
		all, old map[string]int
		days     int
	}
	by := map[string]*source{}
	unread, since := map[string]int{}, time.Time{} // hosts whose agent has no current status, and since when for all of them
	note := func(scanner, kind string, old bool, days int) {
		x := by[scanner]
		if x == nil {
			x = &source{all: map[string]int{}, old: map[string]int{}}
			by[scanner] = x
		}
		if x.all[kind]++; old {
			x.old[kind]++
			x.days = max(x.days, days)
		}
	}
	for n := range w.Inv.Hosts {
		h := &w.Inv.Hosts[n]
		if !s.holds(n) {
			continue
		}
		if h.Agent != nil && h.SeenBy()&triage.ByWazuh != 0 {
			if read, old := w.statusRead(h); old {
				if unread[kindOf(h)]++; read.After(since) {
					since = read
				}
			} else if t, err := time.Parse(time.RFC3339, h.Agent.LastSeen); err == nil {
				days := daysBetween(t, read)
				note(triage.Wazuh, kindOf(h), days >= w.StaleDays, days)
			}
		}
		for _, r := range value(h.Also).Reports {
			note(r.Scanner, kindOf(h), w.IsOld(r.Scanned), w.age(r.Scanned))
		}
	}
	for _, name := range sortedKeys(by) {
		x := by[name]
		if x.days == 0 {
			continue
		}
		old := 0
		for _, n := range x.old {
			old += n
		}
		have := " have"
		if old == 1 {
			have = " has"
		}
		some := kindsText(x.old) + " of " + kindsText(x.all)
		if only := onlyKind(x.all); only != "" {
			some = thousands(old) + " of " + several(x.all[only], only)
		}
		text := name + ": " + some + have + " old findings, because "
		if name == triage.Wazuh {
			text += "the agent has not been seen for " + several(w.StaleDays, "day") + " or more (the longest: " + several(x.days, "day") + ")."
		} else {
			text += "the last scan is " + several(w.ReportDays, "day") + " old or more (the oldest: " + several(x.days, "day") + ")."
		}
		out = append(out, text)
	}
	if len(unread) > 0 {
		out = append(out, triage.Wazuh+": the status of the agents of "+kindsText(unread)+" has not been read since "+since.UTC().Format(time.DateOnly)+", so it is not known whether their findings are old.")
	}
	return
}

// Page makes one page of a list.
func Page[T any](rows []T, q url.Values) *List {
	return &List{Total: len(rows), Items: boxed(pageOf(rows, q, false))}
}

// sightings are the reports about a host, for its page.
func (w *World) sightings(h *triage.Host) []triage.Sighting {
	out := slices.Clone(value(h.Also).Reports)
	for i := range out {
		out[i].Old = w.IsOld(out[i].Scanned)
	}
	return out
}

// reported is when a scanner last reported a host in a file.
func reported(h *triage.Host) *string {
	var last time.Time
	for _, r := range value(h.Also).Reports {
		if r.Scanned.After(last) {
			last = r.Scanned
		}
	}
	if last.IsZero() {
		return nil
	}
	text := last.UTC().Format(timeText)
	return &text
}
