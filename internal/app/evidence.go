package app

import (
	"archive/zip"
	"bufio"
	"cmp"
	"compress/flate"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Evidence is what the package for an auditor is made from, beside the inventory and the history of the changes. The
// package shows what happened. It says nothing about whether that is enough for any rule or standard.
type Evidence struct {
	Period  *ReportPeriod
	User    *User
	Version string
	// How many days the history of the changes goes back.
	KeepDays int
	SignIn   string // how people sign in, in words
	// The audit trail with its head.
	Trail [][]string
	// Only for administrators.
	Changes     func(ctx context.Context, do func(*RuleChange)) error // goes through the changes of the settings, see EachRule
	Records     []store.Record
	Users       []store.User
	Tokens      []store.Token
	Connections []store.ConnectionChange
}

// WriteEvidence writes the package as a zip file. Nothing large is in memory: rows go out as they are made. The database
// has to be as it was at one moment, or the numbers of the page would not be those of the files.
func (w *World) WriteEvidence(ctx context.Context, db *store.Store, e *Evidence, out io.Writer) error {
	m, err := w.Management(ctx, db, e.Period, "", "", e.KeepDays)
	if err != nil {
		return err
	}
	x := &evidence{Evidence: e, w: w, db: db, m: m, zip: zip.NewWriter(out), may: w.evidenceOf(e.User)}
	x.zip.RegisterCompressor(zip.Deflate, func(to io.Writer) (io.WriteCloser, error) { return flate.NewWriter(to, flate.BestSpeed) })
	steps := []func(context.Context) error{x.scans, x.closed, x.now, x.decisions, x.trail}
	if e.User.Admin {
		steps = append(steps, x.rules, x.access)
	}
	for _, step := range append(steps, x.page, x.sums) {
		if err := step(ctx); err != nil {
			return err
		}
	}
	return x.zip.Close()
}

// evidenceOf tells which hosts a person may see in the package. This is the only place that decides it.
func (w *World) evidenceOf(*User) func(host string) bool { return func(string) bool { return true } }

type evidence struct {
	*Evidence
	w     *World
	db    *store.Store
	m     *Management
	zip   *zip.Writer
	may   func(host string) bool
	files []evidenceFile

	// For the page.
	looks     []evidenceLooks
	unscanned []string
	hosts     int // that were there in the period
	idle      int // of them without any scan
	unsure    int // of them, where days are missing on which nobody knows
	complete  string
	levels    [5]evidenceLevel
	later     int // rows after the period
	present   int
	closing   []evidenceDecision
	unclosed  int // decisions beyond those on the page
	claimed   int // decisions that say "fixed" on the word of a person
	ruled     []evidenceRule
	accounts  []evidenceAccount
	accessed  int
}

type evidenceFile struct {
	Name, About string
	Rows        int
	Sum         string
}

type evidenceLooks struct {
	Scanner                      string
	Hosts, Scanned, Idle, Unsure int
}

type evidenceLevel struct{ Fixed, OnTime, Gone int }

type evidenceDecision struct {
	CVE, State, Why, Applies, Who, At, Approved, Until, End string
	Covers                                                  int
}

type evidenceRule struct{ At, Who, Name, Text string }

type evidenceAccount struct{ Name, User, Role, Last string }

// Files on the page.
const (
	mostShownDecisions = 25
	mostShownNames     = 60
	mostShownRules     = 40
)

// sheet is a CSV file of the package.
type sheet struct {
	to   *bufio.Writer
	sum  hash.Hash
	rows int
}

func (s *sheet) row(cells ...string) {
	for i, cell := range cells {
		if i > 0 {
			s.to.WriteByte(',')
		}
		s.to.WriteString(csvCell(cell))
	}
	s.to.WriteString("\r\n") // the writer keeps its error until Flush
	s.rows++
}

// sheet adds a file with a head and the rows that fill makes.
func (x *evidence) sheet(name, about string, head []string, fill func(*sheet) error) error {
	at, err := x.create(name)
	if err != nil {
		return err
	}
	s := &sheet{sum: sha256.New()}
	s.to = bufio.NewWriterSize(io.MultiWriter(at, s.sum), 64<<10)
	s.to.WriteString("\ufeff")
	s.row(head...)
	s.rows = 0
	if err := cmp.Or(fill(s), s.to.Flush()); err != nil {
		return err
	}
	x.files = append(x.files, evidenceFile{name, about, s.rows, hex.EncodeToString(s.sum.Sum(nil))})
	return nil
}

func (x *evidence) create(name string) (io.Writer, error) {
	return x.zip.CreateHeader(&zip.FileHeader{Name: x.folder() + name, Method: zip.Deflate, Modified: x.w.Now().UTC()})
}

func (x *evidence) folder() string {
	return "evidence-" + x.Period.First + "-to-" + x.Period.Last + "/"
}

// key names a finding in all files: the CVE, and the host under the ID that the history knows. All versions of an image
// have one history.
func key(cve, host string) string { return cve + " " + host }

func (x *evidence) inside(day string) bool { return day >= x.Period.First && day <= x.Period.Last }

// monthDays are the days of one scanner on one host, a bit for each day of a month.
type monthDays map[string]int

func (m monthDays) has(day time.Time) bool {
	return m[day.Format("2006-01")]&(1<<(day.Day()-1)) != 0
}

type evidenceHost struct {
	id, name, kind, group, team, first, last string
	scanners                                 []string
}

// there lists the hosts that were there in the period.
func (x *evidence) there(ctx context.Context) ([]evidenceHost, error) {
	known, err := x.db.KnownHosts(ctx)
	if err != nil {
		return nil, err
	}
	live := x.Period.last >= x.w.today()
	seen := map[string]bool{}
	var out []evidenceHost
	for i := range known {
		k := &known[i]
		n := x.w.Inv.Host(k.ID)
		if k.First > x.Period.Last || k.Last < x.Period.First && !(live && n >= 0) || !x.may(k.ID) {
			continue
		}
		h := evidenceHost{id: k.ID, name: k.Name, kind: kindOfID(k.ID), group: k.Group, team: x.w.TeamName(k.Team), first: k.First, last: k.Last}
		if n >= 0 {
			h.name, h.scanners = x.w.Inv.Hosts[n].Name, x.w.Inv.Names(x.w.Inv.Hosts[n].SeenBy())
		}
		seen[k.ID] = true
		out = append(out, h)
	}
	for n := range x.w.Inv.Hosts {
		if h := &x.w.Inv.Hosts[n]; live && !seen[h.ID] && x.may(h.ID) {
			day := isoDay(x.w.today())
			out = append(out, evidenceHost{h.ID, h.Name, kindOf(h), h.Group, x.w.TeamName(x.w.TeamOf(n)), day, day, x.w.Inv.Names(h.SeenBy())})
		}
	}
	slices.SortStableFunc(out, func(a, b evidenceHost) int {
		return cmp.Or(triage.CompareText(a.name, b.name), cmp.Compare(a.id, b.id))
	})
	return out, nil
}

// scans writes on how many days each scanner looked at each host. A day on which FlawForge did not run is neither: nobody
// knows.
func (x *evidence) scans(ctx context.Context) error {
	hosts, err := x.there(ctx)
	if err != nil {
		return err
	}
	months, err := x.db.Scans(ctx, x.Period.First, x.Period.Last)
	if err != nil {
		return err
	}
	if x.complete, err = x.db.ScansSince(ctx); err != nil {
		return err
	}
	by, ran := map[string]map[string]monthDays{}, monthDays{}
	for _, m := range months {
		days := ran
		if m.Host != "" {
			if by[m.Host] == nil {
				by[m.Host] = map[string]monthDays{}
			}
			if by[m.Host][m.Scanner] == nil {
				by[m.Host][m.Scanner] = monthDays{}
			}
			days = by[m.Host][m.Scanner]
		}
		days[m.Month] = m.Days
	}
	per := map[string]*evidenceLooks{}
	x.hosts = len(hosts)
	about := "Each host and each scanner that knows it: on how many days of the period it was scanned, on how many not, and on how many this is not known."
	return x.sheet("scans.csv", about, []string{"Host ID", "Host", "Kind", "Group", "Owner team", "Scanner", "Result", "Days scanned", "Days not scanned", "Days not known", "First scan", "Last scan", "Longest time without a scan in days", "Host known from", "Host known until", "Days of the scans"}, func(s *sheet) error {
		for i := range hosts {
			h := &hosts[i]
			scanners := slices.Sorted(maps.Keys(by[h.id]))
			for _, name := range h.scanners {
				if !slices.Contains(scanners, name) {
					scanners = append(scanners, name)
				}
			}
			if len(scanners) == 0 {
				scanners = []string{""}
			}
			any, open := false, false
			for _, name := range scanners {
				r := x.look(h, by[h.id][name], ran)
				s.row(h.id, h.name, h.kind, h.group, h.team, name, r.result(), number(r.scanned), number(r.idle), number(r.unknown), r.first, r.last, optional(r.gap), h.first, h.last, strings.Join(r.days, " "))
				any, open = any || r.scanned > 0, open || r.unknown > 0
				if name == "" {
					continue
				}
				if per[name] == nil {
					per[name] = &evidenceLooks{Scanner: name}
				}
				per[name].Hosts++
				switch {
				case r.scanned > 0:
					per[name].Scanned++
				case r.unknown > 0:
					per[name].Unsure++
				default:
					per[name].Idle++
				}
			}
			switch {
			case !any && open:
				x.unsure++
			case !any:
				if x.idle++; len(x.unscanned) < mostShownNames {
					x.unscanned = append(x.unscanned, h.name)
				}
			}
		}
		for _, name := range sortedKeys(per) {
			x.looks = append(x.looks, *per[name])
		}
		return nil
	})
}

type looked struct {
	scanned, idle, unknown int
	first, last            string
	gap                    *int
	days                   []string // as ranges
}

func (r *looked) result() string {
	switch {
	case r.scanned > 0:
		return "Scanned"
	case r.unknown > 0:
		return "Not known"
	}
	return "Not scanned"
}

// look goes through the days of the period on which a host was there.
func (x *evidence) look(h *evidenceHost, days, ran monthDays) (r looked) {
	from, _ := dayNumber(max(h.first, x.Period.First))
	to, _ := dayNumber(x.Period.Last)
	if last, ok := dayNumber(h.last); ok && x.w.Inv.Host(h.id) < 0 {
		to = min(to, last)
	}
	started, previous, gap := -1, -1, 0
	end := func(until int) {
		if started < 0 {
			return
		}
		if text := isoDay(started); until > started {
			r.days = append(r.days, text+".."+isoDay(until))
		} else {
			r.days = append(r.days, text)
		}
		started = -1
	}
	for d := from; d <= to; d++ {
		switch at := time.Unix(int64(d)*86400, 0).UTC(); {
		case days.has(at):
			r.scanned++
			if r.last = isoDay(d); r.first == "" {
				r.first = r.last
			}
			if previous >= 0 {
				gap = max(gap, d-previous-1)
			}
			if previous = d; started < 0 {
				started = d
			}
			continue
		case ran.has(at):
			r.idle++
		default:
			r.unknown++
		}
		end(d - 1)
	}
	end(to)
	if r.scanned > 0 {
		r.gap = &gap
	}
	return
}

// closed writes what was fixed, came back or is not reported any more, from the first day of the period until now: with
// what came later, the state at the end of an earlier period can be worked out.
func (x *evidence) closed(ctx context.Context) error {
	kept, err := x.db.Packages(ctx)
	if err != nil {
		return err
	}
	names := map[string]string{}
	for n := range x.w.Inv.Hosts {
		h := &x.w.Inv.Hosts[n]
		names[h.ID] = h.Name
	}
	about := "Everything that was fixed, came back, is no longer reported, or is open again because its fix was taken back, with what was seen. Also what happened after the period until this package was made."
	return x.sheet("findings-closed.csv", about, []string{"Finding", "CVE", "Host ID", "Host", "Kind", "Group", "Package", "Severity", "What", "Day", "In the period", "First detected", "Days", "Within the deadline", "Proof", "Why it is not fixed"}, func(s *sheet) error {
		return x.db.EachChange(ctx, x.Period.First, x.Period.Last, func(c *store.Change, proof string) error {
			if !x.may(c.Host) {
				return nil
			}
			in := x.inside(c.Day)
			what, onTime, detected, seen := "Fixed", "", "", ""
			switch level := &x.levels[c.Severity]; c.Kind {
			case store.Reopened:
				if what = "Came back"; c.By != "" {
					seen = "Found again by " + c.By
				}
			case store.Restored:
				what = "Open again"
			case store.Unreported:
				if what = "No longer reported"; c.Why == triage.WhyNewVersion {
					what = "Gone with a new version"
				}
				if in {
					level.Gone++
				}
			case store.FoundAgain, store.NoRecord:
				what = changeNames[c.Kind]
			default:
				onTime = "no"
				if value(c.OnTime) > 0 {
					onTime = "yes"
				}
				if in {
					if level.Fixed++; onTime == "yes" {
						level.OnTime++
					}
				}
			}
			if !in {
				x.later++
			}
			if day, ok := dayNumber(c.Day); ok && c.Days != nil {
				detected = isoDay(day - *c.Days)
			}
			if proof != "" {
				p := &triage.Proof{}
				if err := json.Unmarshal([]byte(proof), p); err != nil {
					return err
				}
				seen = p.String()
			}
			pkg := c.Pkg // the first days have none
			if i := x.w.Inv.CVE(c.CVE); pkg == "" && i >= 0 {
				pkg = x.w.Inv.CVEs[i].Pkg
			}
			pkg = cmp.Or(pkg, kept[c.CVE])
			s.row(key(c.CVE, c.Host), c.CVE, c.Host, cmp.Or(names[c.Host], c.Name), kindOfID(c.Host), c.Group, pkg, string(triage.Levels[c.Severity]), what, c.Day, yes(in), detected, optional(c.Days), onTime, seen, whyTexts[c.Why])
			return nil
		})
	})
}

// now writes what is there, open or closed by a decision.
func (x *evidence) now(context.Context) error {
	w := x.w
	about := "Every finding that is there now and was first detected before the end of the period: open, or closed by a decision. decisions.csv has every decision that is named here."
	head := []string{"Finding", "CVE", "Host ID", "Host", "Kind", "Group", "Owner team", "Package", "Severity", "Custom rating", "CVSS", "Known exploited", "First detected", "Due", "Past due", "State", "Decision ID", "Scanners", "Not reported since", "Why it is still open"}
	return x.sheet("findings-now.csv", about, head, func(s *sheet) error {
		today := w.today()
		var teams, own []string
		for n := range w.Inv.Hosts {
			teams, own = append(teams, w.TeamName(w.TeamOf(n))), append(own, historyID(&w.Inv.Hosts[n]))
		}
		scanners := map[uint8]string{}
		for i := range w.Inv.CVEs {
			id := w.Inv.CVEs[i].ID
			_, exploited := w.Exploited[id]
			for p := int(w.Inv.First[i]); p < int(w.Inv.First[i+1]); p++ {
				f := w.finding(i, p, today, exploited)
				h := &w.Inv.Hosts[f.host]
				if int(w.Inv.Seen[p]) > x.Period.last || !x.may(h.ID) {
					continue
				}
				by := w.Inv.Of(p)
				if scanners[by] == "" {
					scanners[by] = strings.Join(w.Inv.Names(by), ", ")
				}
				decision, since, why := "", "", ""
				if f.applied != nil {
					decision = f.applied.ID
				}
				if l := w.Inv.Lost(p); l != nil {
					since = l.Since.UTC().Format(time.DateOnly)
					why = cmp.Or(whyTexts[l.Why], "nothing proves that it was fixed")
				}
				state := triage.States[f.state].Shown()
				s.row(key(id, own[f.host]), id, h.ID, h.Name, kindOf(h), h.Group, teams[f.host], w.packageAt(i, p), string(triage.Levels[f.level]), string(w.ownLevel(i, f.host, f.level)), score(int(w.Inv.Code[p])), yes(exploited), isoDay(int(w.Inv.Seen[p])), value(dueDay(f.due)), yes(f.late), state, decision, scanners[by], since, why)
				x.present++
			}
		}
		return nil
	})
}

// closing is a decision with how it went on.
type closing struct {
	*triage.Event
	approval, ending *triage.Event
	start, end, how  string      // empty start: never in force
	many             *triage.Set // one for many findings
}

// closes says whether a decision closes findings, and on what ground.
func (c *closing) closes() string {
	switch slices.Index(triage.States, c.State) {
	case 0, 1, triage.LastOpen:
		return "no, they stay open"
	}
	if c.State == "Fixed" {
		return "yes, as fixed on the word of a person, until a scan contradicts it"
	}
	return "yes, without a fix"
}

// closings are those that were made or in force in the period.
func (x *evidence) closings() (out []closing) {
	approved, ended := map[string]*triage.Event{}, map[string]*triage.Event{}
	for _, e := range x.w.Events.All() {
		if e.Approves != "" {
			approved[e.Approves] = e
		}
	}
	for _, e := range x.w.Events.All() {
		if e.Revokes != "" && ended[e.Revokes] == nil {
			ended[e.Revokes] = e
		}
		if e.Replaces != "" && (!e.Waiting || approved[e.ID] != nil) && ended[e.Replaces] == nil {
			ended[e.Replaces] = cmp.Or(approved[e.ID], e)
		}
	}
	now := x.w.Now().UTC().Format(timeText)
	var all []closing
	for _, e := range x.w.Events.All() {
		if e.Approves == "" && e.Revokes == "" && slices.Contains(triage.States, e.State) {
			all = append(all, closing{Event: e, approval: approved[e.ID], ending: ended[e.ID], start: e.At})
		}
	}
	for _, c := range append(all, x.w.setClosings()...) {
		e := c.Event
		if e.Waiting {
			if c.start = ""; c.approval != nil {
				c.start = c.approval.At
			}
		}
		if r := c.ending; r != nil {
			c.end = r.At
			switch {
			case r.Rejected:
				c.how = string(r.State)
			case r.Revokes != "":
				c.how = "Revoked"
			default:
				c.how = "Edited"
			}
		}
		if e.Expires != "" && e.Expires < cmp.Or(c.end, now) {
			c.end, c.how = e.Expires, "Ended on its date"
		}
		if c.how == "" {
			if c.how = "In force"; c.start == "" {
				c.how = "Waits for approval"
			}
		}
		until := c.end[:min(10, len(c.end))]
		if x.inside(e.At[:10]) || c.start != "" && c.start[:10] <= x.Period.Last && (until == "" || until >= x.Period.First) {
			out = append(out, c)
		}
	}
	return
}

// who is the person of an entry, with the username: auditors know people by it.
func (x *evidence) who(e *triage.Event) string {
	if e == nil {
		return ""
	}
	return x.w.person(e.Name, e.Actor, x.User.Admin)
}

// decisions writes who decided what, and what each of these decisions covers.
func (x *evidence) decisions(context.Context) error {
	all := x.closings()
	covered := map[string]map[int]bool{} // hosts by decision
	for _, applied := range x.w.Sum.Applied {
		for _, e := range applied {
			if e != nil {
				covered[e.ID] = map[int]bool{}
			}
		}
	}
	for i, applied := range x.w.Sum.Applied {
		first := int(x.w.Inv.First[i])
		for k, e := range applied {
			if e != nil {
				covered[e.ID][int(x.w.Inv.On[first+k])] = true
			}
		}
	}
	about := func(c *closing) string {
		if c.many != nil {
			return several(c.many.CVEs, "CVE")
		}
		return c.CVE
	}
	text := "Every decision that was made or in force in the period: whether it closes findings, who made it, when, why, until when, and who approved it."
	head := []string{"Decision ID", "CVE", "Decision", "Justification", "Note", "Applies to", "Also for later hosts", "Severity up to", "Owner", "Saved by", "Account", "Saved at", "Needed approval", "Approved by", "Approver's account", "Approved at", "In force from", "Until", "End date", "Result", "Ended by", "Note at the end", "Earlier decision ID", "Hosts when saved", "Hosts covered now", "Closes findings"}
	if err := x.sheet("decisions.csv", text, head, func(s *sheet) error {
		for _, c := range all {
			label, _ := x.w.public(c.Event)
			approver, account, at := x.who(c.approval), "", ""
			if c.approval != nil {
				account, at = c.approval.Actor, c.approval.At
			}
			ending := ""
			if c.ending != nil && c.how != "Ended on its date" {
				ending = c.ending.Reason
			}
			by := ""
			if c.how != "Ended on its date" {
				by = x.who(c.ending)
			}
			applies := scopeName(label, c.Value)
			if m := c.MaxSeverity; m != "" && m != triage.Levels[len(triage.Levels)-1] {
				applies += ", findings up to " + string(m) // the worse ones of the same CVE stay open
			}
			s.row(c.ID, about(&c), c.State.Shown(), Justifications[c.Justification], c.Reason, applies, yes(c.Future), string(cmp.Or(c.MaxSeverity, c.Severity)), c.Owner, x.who(c.Event), c.Actor, c.At, yes(c.Waiting), approver, account, at, c.start, c.end, c.Expires, c.how, by, ending, c.Replaces, optional(c.Count), number(len(covered[c.ID])), c.closes())
			if c.State == "Fixed" {
				x.claimed++
			}
			if !strings.HasPrefix(c.closes(), "yes") {
				continue
			}
			x.closing = append(x.closing, evidenceDecision{about(&c), c.State.Shown(), cmp.Or(strings.Trim(Justifications[c.Justification]+". "+c.Reason, ". "), "No reason was given"), applies, x.who(c.Event), day(c.At), x.approval(&c), cmp.Or(c.Expires, "none"), c.how, len(covered[c.ID])})
		}
		// The page has those that matter most.
		slices.SortStableFunc(x.closing, func(a, b evidenceDecision) int { return b.Covers - a.Covers })
		if x.unclosed = max(0, len(x.closing)-mostShownDecisions); x.unclosed > 0 {
			x.closing = x.closing[:mostShownDecisions]
		}
		return nil
	}); err != nil {
		return err
	}
	return x.sheet("decision-hosts.csv", "The findings that each of these decisions named when it was saved, and those that it covers now.", []string{"Decision ID", "Finding", "CVE", "Host ID", "Host", "Named when saved", "Covered now"}, func(s *sheet) error {
		for _, c := range all {
			if c.many != nil {
				x.setPairs(s, c.many)
				continue
			}
			named := map[string]bool{}
			for _, id := range c.Hosts {
				if named[id] || !x.may(id) {
					continue
				}
				named[id] = true
				history, n := id, x.w.Inv.Host(id)
				if n >= 0 {
					history = historyID(&x.w.Inv.Hosts[n])
				}
				s.row(c.ID, key(c.CVE, history), c.CVE, id, x.w.hostName(id), "yes", yes(n >= 0 && covered[c.ID][n]))
			}
			for _, n := range slices.Sorted(maps.Keys(covered[c.ID])) {
				if h := &x.w.Inv.Hosts[n]; !named[h.ID] && x.may(h.ID) {
					s.row(c.ID, key(c.CVE, historyID(h)), c.CVE, h.ID, h.Name, "", "yes")
				}
			}
		}
		return nil
	})
}

func (x *evidence) approval(c *closing) string {
	switch {
	case c.approval != nil:
		return x.who(c.approval) + " " + day(c.approval.At)
	case c.Waiting:
		return "no one yet"
	}
	return "not needed"
}

func day(at string) string { return at[:min(10, len(at))] }

func (x *evidence) trail(context.Context) error {
	return x.sheet("audit-trail.csv", "Everything that people did in the period, in the order of time: decisions, edits, approvals, revocations, tickets and more. Also each report that opened or closed findings, with who brought it.", x.Trail[0], func(s *sheet) error {
		for _, row := range x.Trail[1:] {
			if x.inside(day(row[0])) {
				s.row(row...)
			}
		}
		return nil
	})
}

// settingText is a setting in words.
func settingText(key string, s *config.Settings) string {
	switch key {
	case "sla":
		var parts []string
		for _, level := range slices.Backward(triage.Levels) {
			parts = append(parts, fmt.Sprintf("%s %d days", level, s.SLA.Days[level]))
		}
		return strings.Join(parts, ", ") + fmt.Sprintf(", known exploited %d days, %d%% of the time on business-critical hosts, exploited by the list of %s", s.SLA.KEV, s.SLA.CriticalShare, listsText(s.SLA.Lists))
	case "deadlineRules":
		return strings.Join(deadlineLines(s), "; ")
	case "owners":
		return strings.Join(teamLines(s), "; ")
	case "hostOwners":
		return strings.Join(ownerLines(s), "; ")
	case "hostContext":
		return strings.Join(factLines(s), "; ")
	case "defaultExpiryDays":
		return number(s.DefaultExpiryDays) + " days"
	case "maxExpiryDays":
		return number(s.MaxExpiryDays) + " days"
	case "quietDays":
		return number(s.QuietDays) + " days"
	case "scanDays":
		return number(s.ScanDays) + " days"
	case "supportMonths":
		return number(s.SupportMonths) + " months"
	case "support":
		return strings.Join(supportLines(s), "; ")
	case "appearance":
		return appearanceText(&s.Appearance)
	case "notice":
		return s.Notice
	case "approval":
		return s.Approval
	case "reasonRequired":
		return cmp.Or(s.Reason, "off")
	case "teamReaderNotes":
		return cmp.Or(s.TeamReaderNotes, "hidden")
	case "askExceptions":
		return cmp.Or(s.AskExceptions, "off")
	}
	return changedText(key, &config.Settings{}, s)
}

func appearanceText(a *config.Appearance) string {
	var parts []string
	for _, x := range [][2]string{{"look", a.Look}, {"mode", a.Mode}, {"density", a.Density}, {"layout", a.Layout}, {"language", a.Language}, {"overview", a.Overview}, {"accent", a.Accent}, {"organization", a.Organization}} {
		if x[1] != "" {
			parts = append(parts, x[0]+" "+x[1])
		}
	}
	return strings.Join(parts, ", ")
}

// rules writes the settings at the start, each change with the earlier and the later value, and what is in force.
func (x *evidence) rules(ctx context.Context) error {
	moved, err := x.db.ConnectionChangesIn(ctx, x.Period.First, x.Period.Last)
	if err != nil {
		return err
	}
	about := "The rules in force: at the start of the period, every change with the earlier and the later value, and now. Connections to scanners too."
	return x.sheet("rules.csv", about, []string{"What", "When", "Who", "Account", "Setting", "Before", "After"}, func(s *sheet) error {
		state := func(what, when string, set *config.Settings, others map[string][]string) {
			for _, key := range config.Keys {
				if key == "appearance" { // it is no rule, so only who changed it is there
					continue
				}
				s.row(what, when, "", "", cmp.Or(settingNames[key], key), "", settingText(key, set))
			}
			for _, name := range sortedKeys(others) {
				s.row(what, when, "", "", name, "", strings.Join(others[name], "; "))
			}
		}
		var last *RuleChange // only this one is in memory as a whole
		begun := false
		start := func(set *config.Settings, others map[string][]string) {
			begun = true
			state("At the start of the period", x.Period.First, set, others)
		}
		if err := x.Changes(ctx, func(c *RuleChange) {
			last = c
			if !begun && day(c.At) >= x.Period.First {
				start(&c.before, c.old)
			}
			if !x.inside(day(c.At)) {
				return
			}
			for _, key := range c.Changed {
				name, before, after := cmp.Or(settingNames[key], key), "", ""
				if slices.Contains(config.Keys, key) {
					before, after = settingText(key, &c.before), settingText(key, &c.after)
				} else {
					before, after = strings.Join(c.old[key], "; "), strings.Join(c.now[key], "; ")
				}
				s.row("Changed", c.At, c.Name, c.Actor, name, before, after)
			}
			x.ruled = append(x.ruled, evidenceRule{day(c.At), c.Name, "Settings", c.Text})
		}); err != nil {
			return err
		}
		var latest map[string][]string
		if last != nil {
			latest = last.now
		}
		if !begun && last != nil {
			start(&last.after, latest)
		} else if !begun {
			start(x.w.Settings, nil)
		}
		for _, c := range moved {
			var parts []struct {
				Field    string `json:"field"`
				From, To any
			}
			if len(c.Changes) > 0 {
				if err := json.Unmarshal(c.Changes, &parts); err != nil {
					return err
				}
			}
			if len(parts) == 0 {
				s.row("Connection: "+c.Action, c.At, cmp.Or(c.Name, c.Actor), c.Actor, c.Connection, "", "")
			}
			for _, p := range parts {
				s.row("Connection: "+c.Action, c.At, cmp.Or(c.Name, c.Actor), c.Actor, c.Connection+", "+p.Field, plainJSON(p.From), plainJSON(p.To))
			}
			x.ruled = append(x.ruled, evidenceRule{day(c.At), cmp.Or(c.Name, c.Actor), "Connection to a scanner", c.Action})
		}
		state("Now", x.w.Now().UTC().Format(timeText), x.w.Settings, latest)
		slices.SortStableFunc(x.ruled, func(a, b evidenceRule) int { return cmp.Compare(a.At, b.At) })
		return nil
	})
}

func plainJSON(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case string:
		return v
	}
	data, _ := json.Marshal(v)
	return string(data)
}

var accessKinds = []string{store.TokenCreated, store.TokenConfirmed, store.TokenDeleted, store.AccountCreated, store.AccountChanged, store.AccountDeleted, store.PasswordReset, store.FirstSignIn, store.TokenStopped, store.TokenWorks, store.RoleChanged}

// access writes who can sign in with which role, and what changed about it.
func (x *evidence) access(context.Context) error {
	about := "Accounts and API tokens as they are now, and every change of them in the period. " + x.SignIn
	return x.sheet("access.csv", about, []string{"What", "When", "Who did it", "Account", "Subject", "Role", "Owner teams", "Last sign-in or use", "Valid until", "Note"}, func(s *sheet) error {
		for _, u := range x.Users {
			note := ""
			if u.Disabled {
				note = "Disabled"
			}
			s.row("Account now", u.Created, "", "", strings.TrimSpace(u.Name+" ("+u.Username+")"), u.Role, strings.Join(u.Groups, ", "), u.LastLogin, "", note)
			x.accounts = append(x.accounts, evidenceAccount{u.Name, u.Username, strings.TrimSpace(u.Role + " " + strings.ToLower(note)), day(u.LastLogin)})
		}
		for _, t := range x.Tokens {
			s.row("API token now", t.Created, t.By, t.Actor, t.Name, cmp.Or(t.Kind, "reader"), "", value(t.Used), t.Expires, "")
		}
		for _, r := range x.Records {
			if slices.Contains(accessKinds, r.Kind) && x.inside(day(r.At)) {
				s.row(cmp.Or(recorded[r.Kind], r.Kind), r.At, cmp.Or(r.Name, r.Actor), r.Actor, r.Subject, "", "", "", "", r.Note)
				x.accessed++
			}
		}
		return nil
	})
}

// sums writes the checksums in the form that sha256sum -c reads.
func (x *evidence) sums(context.Context) error {
	at, err := x.create("SHA256SUMS.txt")
	if err != nil {
		return err
	}
	for _, f := range x.files {
		if _, err := fmt.Fprintf(at, "%s  %s\n", f.Sum, f.Name); err != nil {
			return err
		}
	}
	return nil
}
