package app

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/rzvn01/flawforge/internal/triage"
)

const (
	bad      = http.StatusBadRequest
	conflict = http.StatusConflict
	denied   = http.StatusForbidden

	undoTime = triage.UndoMinutes * time.Minute
	timeText = "2006-01-02T15:04:05.000Z"
)

// Justifications say why a host is not affected, in the words of VEX documents.
var Justifications = map[string]string{
	"component_not_present":                             "Component not present",
	"vulnerable_code_not_present":                       "Vulnerable code not present",
	"vulnerable_code_not_in_execute_path":               "Vulnerable code not in execute path",
	"vulnerable_code_cannot_be_controlled_by_adversary": "Vulnerable code cannot be controlled by an attacker",
	"inline_mitigations_already_exist":                  "Mitigations already in place",
}

// ExpiryRules tell which decisions end on a date. Open work is governed by its deadline and a marked fix by the
// scanner, so neither has an end date; an accepted risk is looked at again unless somebody says that
// it never ends; the rest may be.
var ExpiryRules = map[triage.State]string{
	"Investigating": "none", "Remediation required": "none", "Fixed": "none", "Duplicate": "none", triage.Checked: "none",
	"Risk accepted": "required", "Not affected": "optional", "False positive": "optional",
}

// RuleStates are the decisions a rule for future hosts can carry. An open one would keep new hosts out of review.
var RuleStates = []triage.State{"Risk accepted", "Not affected", "False positive", "Duplicate"}

// needsApproval are the decisions that close a finding without a fix.
var needsApproval = append(slices.Clone(RuleStates), triage.Checked)

var scopes = map[string]bool{"all": true, "os": true, "group": true, "image": true, "selection": true, "host": true}

// Terms are the parts of a decision that can be edited. An edit leaves out what stays the same.
type Terms struct {
	State         *triage.State `json:"state"`
	Owner         *string       `json:"owner"`
	Expires       *string       `json:"expires"`
	Reason        *string       `json:"reason"`
	Justification *string       `json:"justification"`
}

// Request is a decision as the page asks for it. Severity is the highest one covered, or "all".
type Request struct {
	Terms
	CVE         string       `json:"cve"`
	Scope       string       `json:"scope"`
	Value       string       `json:"value"`
	Severity    triage.Level `json:"severity"`
	Future      bool         `json:"future"`
	Hosts       []string     `json:"hosts"`
	Fingerprint string       `json:"fingerprint"`

	step bool // the hosts are those of a step of the plan, and nobody has sent them
}

// Proposal is a decision that is ready to be saved.
type Proposal struct {
	Event triage.Event
	Count int
	// Changes with anything the person did not see in the preview.
	Fingerprint string
}

// newID returns a random UUID, the form of all identifiers in the history.
func newID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// length counts characters as browsers do, so that the limit of an input field is the limit here.
func length(text string) int { return len(utf16.Encode([]rune(text))) }

func (w *World) checkTerms(t Terms) error {
	state, owner := value(t.State), value(t.Owner)
	switch {
	case slices.Index(triage.States, state) < 1:
		return fail(bad, "Invalid decision")
	case length(value(t.Reason)) > 1000:
		return fail(bad, "Notes can be up to 1,000 characters")
	case strings.TrimSpace(owner) == "" || length(owner) > 120:
		return fail(bad, "Enter an owner")
	case len(w.Settings.Owners) > 0 && !has(w.Settings.Owners, owner):
		return fail(bad, "Choose an owner team")
	}
	return nil
}

var errReason = fail(bad, "Enter a reason in the note: closing this without a fix needs one")

var errEndless = fail(bad, "Enter a reason in the note: a risk that is accepted without an end date needs one")

// reasoned refuses a decision that closes a finding without a fix and does not say why, where the settings ask for it, and
// always for a risk without an end: nothing brings it back for a review by itself.
// Why a host is not affected can also be one of the justifications.
func (w *World) reasoned(e *triage.Event) error {
	if e.State == accepted && e.Expires == "" && e.Reason == "" {
		return errEndless
	}
	_, exploited := w.Exploited[e.CVE]
	severe := exploited || cmp.Or(e.MaxSeverity, e.Severity) == "Critical"
	if !slices.Contains(RuleStates, e.State) || e.Reason != "" || e.Justification != "" || w.Settings.Reason != "always" && (w.Settings.Reason != "critical" || !severe) {
		return nil
	}
	return errReason
}

func has[V any](m map[string]V, key string) bool {
	_, ok := m[key]
	return ok
}

var (
	errChecked  = fail(bad, "This decision is only for findings that no scanner reports any more.")
	errCheckNew = fail(bad, "This decision is only for findings that no scanner reports any more, so it cannot hold for others or for later versions.")
)

var errFixedImage = fail(bad, "A fix is in one version, so it cannot hold for any version. Choose this version only.")

var isoDate = regexp.MustCompile(`^\d{4}-\d\d-\d\d$`)

// NoEnd in place of a date says that an accepted risk has no end. It has to be said: a date that is only missing is a mistake.
const NoEnd = "never"

// endDate checks the end of a decision. An end that stays the same is not checked again, so that a decision can still
// be edited after the longest time allowed was lowered.
func (w *World) endDate(state triage.State, expires, unchanged string) (string, error) {
	rule := ExpiryRules[state]
	if rule == "none" {
		return "", nil
	}
	if expires == NoEnd {
		return "", nil
	}
	if expires == "" {
		if rule == "required" {
			return "", fail(bad, "Choose an end date, or say that the risk is accepted without one")
		}
		return "", nil
	}
	if expires == unchanged {
		return expires, nil
	}
	end, err := time.Parse(time.DateOnly, expires)
	if !isoDate.MatchString(expires) {
		return "", fail(bad, "Choose a future end date")
	}
	if err != nil {
		// The 31st of February is no date; month 13 is not even close to one.
		if expires[5:7] <= "12" && expires[5:7] > "00" && expires[8:] <= "31" && expires[8:] > "00" {
			return "", fail(bad, "Choose a valid end date")
		}
		return "", fail(bad, "Choose a future end date")
	}
	if !end.After(w.Now()) {
		return "", fail(bad, "Choose a future end date")
	}
	if int(end.Unix()/86400)-w.today() > w.Settings.MaxExpiryDays {
		return "", fail(bad, fmt.Sprintf("Decisions can last at most %d days", w.Settings.MaxExpiryDays))
	}
	return expires, nil
}

func justified(state triage.State, j string) (string, error) {
	if j == "" {
		return "", nil
	}
	if !has(Justifications, j) {
		return "", fail(bad, "Unknown justification")
	}
	if state != "Not affected" {
		return "", nil
	}
	return j, nil
}

// owner returns the name shown for an owner and, with owner teams, the ID of the team.
func (w *World) owner(owner string) (name, team string) {
	if len(w.Settings.Owners) > 0 {
		return w.Settings.Owners[owner], owner
	}
	return strings.TrimSpace(owner), ""
}

// Propose turns a request into a decision on the hosts that match now.
func (w *World) Propose(r *Request, u *User) (*Proposal, error) {
	i := w.Inv.CVE(r.CVE)
	if i < 0 {
		return nil, fail(bad, "Select a current vulnerability")
	}
	if !scopes[r.Scope] || r.Scope == "all" && r.Value != "*" {
		return nil, fail(bad, "Invalid scope")
	}
	ceiling := slices.Index(triage.Levels, r.Severity)
	if r.Severity == "all" {
		ceiling = len(triage.Levels) - 1
	} else if ceiling < 0 {
		return nil, fail(bad, "Invalid decision or severity")
	}
	if err := w.checkTerms(r.Terms); err != nil {
		return nil, err
	}
	state := *r.State
	ends, err := w.endDate(state, value(r.Expires), "")
	if err != nil {
		return nil, err
	}
	future := r.Future || r.Scope == "image" // that covers the versions that come later, too
	switch {
	case r.Scope == "image" && state == "Fixed":
		return nil, errFixedImage
	case future && state == triage.Checked:
		return nil, errCheckNew
	case r.Future && r.Scope != "image" && !slices.Contains(RuleStates, state):
		return nil, fail(bad, "Rules carry closed decisions only")
	case r.Future && (r.Scope == "selection" || r.Scope == "host"):
		return nil, fail(bad, "A host decision cannot include future machines")
	case r.Scope != "all" && (r.Value == "" || r.Value == "Unknown"):
		return nil, fail(bad, "Select a known scope")
	}
	var selected map[string]bool
	if r.Scope == "selection" {
		if r.Value != "Selected hosts" || len(r.Hosts) == 0 || len(r.Hosts) > 5000 && !r.step {
			return nil, fail(bad, "Select up to 5,000 hosts")
		}
		selected = make(map[string]bool, len(r.Hosts))
		for _, id := range r.Hosts {
			selected[id] = true
		}
		if len(selected) != len(r.Hosts) {
			return nil, fail(bad, "Duplicate host")
		}
	}
	hosts, levels, highest, since, reported, half := []string{}, map[string]int{}, 0, time.Time{}, false, false
	for p := w.Inv.First[i]; p < w.Inv.First[i+1]; p++ {
		h, level := &w.Inv.Hosts[w.Inv.On[p]], int(w.Inv.Code[p]>>7)
		if (selected == nil || selected[h.ID]) && triage.Matches(h, r.Scope, r.Value) && triage.Covers(level, ceiling, false) {
			if state == triage.Checked {
				l := w.Inv.Lost(int(p))
				if l == nil {
					reported = true
					continue
				}
				if l.Known().After(since) {
					since = l.Known()
				}
			}
			hosts, levels[h.ID] = append(hosts, h.ID), level
			highest, half = max(highest, level), half || w.Inv.Half(int(p))
		}
	}
	if reported && (selected != nil || r.Scope == "host" || len(hosts) == 0) {
		return nil, errChecked
	}
	if len(hosts) == 0 {
		return nil, fail(bad, "No matching hosts at this severity")
	}
	if selected != nil && len(hosts) != len(selected) {
		return nil, fail(conflict, "The hosts or their decisions changed meanwhile. Preview again to see what saving does now.")
	}
	slices.Sort(hosts)
	// The decision covers findings up to this severity. If the scanner later rates one higher, that host returns to
	// review: an accepted High never silently covers a Critical.
	severity := r.Severity
	if severity == "all" {
		severity = triage.Levels[highest]
	}
	reason, err := justified(state, value(r.Justification))
	if err != nil {
		return nil, err
	}
	e := triage.Event{CVE: r.CVE, Scope: r.Scope, Value: r.Value, Severity: severity, MaxSeverity: severity, State: state, Reason: strings.TrimSpace(value(r.Reason)),
		Justification: reason, Expires: ends, Future: future, Actor: u.Actor}
	e.Unrated = r.Severity == "all" && highest < len(triage.Levels)-1
	e.Half = future && half
	e.Listed = w.listed(r.CVE)
	e.WithoutFix = w.withoutFix(&e, hosts)
	e.Owner, e.OwnerGroup = w.owner(*r.Owner)
	if err := w.reasoned(&e); err != nil {
		return nil, err
	}
	// What it touches, and nothing else: a colleague can decide on something else meanwhile.
	seen, err := json.Marshal([]any{e, hosts, levels, w.stanceNow().on(w, r.CVE, hosts)})
	if err != nil {
		return nil, err // without it, every preview would be the same
	}
	sum := sha256.Sum256(seen)
	count := len(hosts)
	e.ID, e.At, e.Count, e.Hosts = newID(), w.Now().UTC().Format(timeText), &count, hosts
	switch state {
	case "Fixed":
		e.FixedAt = w.fixedAt(&e)
	case triage.Checked:
		// It has to come after what it is about, also in the same millisecond, or when the time noted there is that of a scanner
		// whose clock is ahead.
		if e.FixedAt = e.At; !since.Before(w.Now().Truncate(time.Millisecond)) {
			e.FixedAt = since.UTC().Add(time.Millisecond).Format(timeText)
		}
	}
	for _, id := range hosts {
		e.Also = append(e.Also, w.Inv.OtherIDs(id)...)
	}
	if future {
		e.Hosts = []string{}
	}
	return &Proposal{Event: e, Count: count, Fingerprint: hex.EncodeToString(sum[:])}, nil
}

// claimed returns when somebody first said that a CVE is fixed on each of these hosts, as far as it has been reported there
// ever since.
func (w *World) claimed(e *triage.Event) map[string]time.Time {
	first := map[string]time.Time{}
	i := w.Inv.CVE(e.CVE)
	if i < 0 {
		return first
	}
	seen := make(map[string]int, len(e.Hosts)) // since which day it is reported there
	for _, id := range e.Hosts {
		if n := w.Inv.Host(id); n >= 0 {
			if p := w.Inv.Finding(i, n); p >= 0 {
				seen[id] = int(w.Inv.Seen[p])
			}
		}
	}
	approved := map[string]bool{}
	for _, e := range w.Events.All() {
		approved[e.Approves] = true
	}
	for _, old := range w.Events.All() {
		if old.State != "Fixed" || old.CVE != e.CVE || old.Waiting && !approved[old.ID] {
			continue
		}
		since, err := time.Parse(time.RFC3339, cmp.Or(old.FixedAt, old.At))
		if err != nil {
			continue
		}
		for _, id := range old.Hosts {
			if day, ok := seen[id]; ok && day <= int(since.Unix()/86400) && (first[id].IsZero() || since.Before(first[id])) {
				first[id] = since
			}
		}
	}
	return first
}

// fixedAt is when the time for the scanner's check begins: with the first claim while that still runs on all of these
// hosts, and otherwise now.
func (w *World) fixedAt(e *triage.Event) string {
	first := w.claimed(e)
	begins := w.Now()
	for _, id := range e.Hosts {
		since, ok := first[id]
		if !ok {
			return e.At
		}
		if since.Before(begins) {
			begins = since
		}
	}
	if len(e.Hosts) == 0 || w.Now().Sub(begins) >= w.rules.VerifyAfter {
		return e.At
	}
	return begins.UTC().Format(timeText)
}

// tried tells whether a claim that something is fixed gives one of these hosts more time than an earlier one did, although
// it has been reported there ever since. That would keep the finding closed without an end.
func (w *World) tried(e *triage.Event) bool {
	begins, err := time.Parse(time.RFC3339, cmp.Or(e.FixedAt, e.At))
	if err != nil {
		return false
	}
	for _, since := range w.claimed(e) {
		if since.Before(begins) {
			return true
		}
	}
	return false
}

// Preview tells what a decision would change.
type Preview struct {
	Count       int    `json:"count"`
	Fingerprint string `json:"fingerprint"`
	// Hosts that keep a decision made for a smaller scope.
	Protected int `json:"protectedCount"`
	// Hosts whose decision would be replaced.
	Previous int `json:"previous"`
}

// Preview answers what would happen without saving anything.
func (w *World) Preview(p *Proposal) *Preview {
	out := &Preview{Count: p.Count, Fingerprint: p.Fingerprint}
	i, e := w.Inv.CVE(p.Event.CVE), &p.Event
	applied, ceiling := w.Sum.Applied[i], slices.Index(triage.Levels, e.MaxSeverity)
	chosen := make(map[string]bool, len(e.Hosts))
	for _, id := range e.Hosts {
		chosen[id] = true
	}
	for k, old := range applied {
		at := int(w.Inv.First[i]) + k
		h := &w.Inv.Hosts[w.Inv.On[at]]
		if old == nil || !triage.Covers(int(w.Inv.Code[at]>>7), ceiling, e.Unrated) || w.Inv.Half(at) && !e.Halves() || e.Future && !triage.Matches(h, e.Scope, e.Value) || !e.Future && !chosen[h.ID] {
			continue
		}
		if rank := triage.ScopeRank(old.Scope) - triage.ScopeRank(e.Scope); rank > 0 || rank == 0 && !old.Future && e.Future {
			out.Protected++
		} else {
			out.Previous++
		}
	}
	return out
}

// signed completes a decision for the history: the name of the person, and whether somebody else has to approve it.
func (w *World) signed(e triage.Event, u *User) triage.Event {
	e.Name, e.Maker = u.Name, u.Maker
	e.Waiting = w.rules.Approval && (slices.Contains(needsApproval, e.State) || e.State == "Fixed" && (w.tried(&e) || w.unreported(&e)))
	return e
}

// unreported tells whether a claim that something is fixed is about a finding that nobody reports any more. No scanner can
// contradict it, as with triage.Checked. An edit of such a claim claims nothing new.
func (w *World) unreported(e *triage.Event) bool {
	if old := byID(w.Sum.Active, e.Replaces); old != nil && old.State == "Fixed" {
		return false
	}
	i := w.Inv.CVE(e.CVE)
	return i >= 0 && w.Inv.HasLost(i) && slices.ContainsFunc(e.Hosts, func(id string) bool {
		n := w.Inv.Host(id)
		return n >= 0 && w.Inv.Finding(i, n) >= 0 && w.Inv.Lost(w.Inv.Finding(i, n)) != nil
	})
}

var changed = fail(conflict, "Already changed. Refresh first.")

func byID(list []*triage.Event, id string) *triage.Event {
	for _, e := range list {
		if e.ID == id {
			return e
		}
	}
	return nil
}

// Decide saves nothing itself: it returns the entries to add to the history, and the same goes for the others below.
func (w *World) Decide(r *Request, u *User) ([]triage.Event, error) {
	p, err := w.Propose(r, u)
	if err != nil {
		return nil, err
	}
	if p.Fingerprint != r.Fingerprint {
		return nil, fail(conflict, "The hosts or their decisions changed meanwhile. Preview again to see what saving does now.")
	}
	return []triage.Event{w.signed(p.Event, u)}, nil
}

// Edit makes a new version of a decision with the same CVE, scope, severity and hosts.
func (w *World) Edit(id string, revision int, t Terms, u *User) ([]triage.Event, error) {
	old := byID(w.Sum.Active, id)
	if old == nil || w.Touched(revision, []triage.Event{*old}) {
		return nil, changed
	}
	for _, e := range w.Sum.Waiting {
		if e.Replaces == id {
			return nil, fail(conflict, "An edit of this decision is already awaiting approval.")
		}
	}
	next, err := w.revise(old, t, u)
	if err != nil {
		return nil, err
	}
	return []triage.Event{w.signed(*next, u)}, nil
}

func (w *World) revise(old *triage.Event, t Terms, u *User) (*triage.Event, error) {
	keep := func(p **string, text string) {
		if *p == nil {
			*p = &text
		}
	}
	if t.State == nil {
		t.State = &old.State
	}
	// Without owner teams, the owner stays the saved name, not the ID of a team that is no longer configured.
	if len(w.Settings.Owners) > 0 {
		keep(&t.Owner, cmp.Or(old.OwnerGroup, old.Owner))
	} else {
		keep(&t.Owner, old.Owner)
	}
	if old.State == accepted && old.Expires == "" {
		keep(&t.Expires, NoEnd)
	}
	keep(&t.Expires, old.Expires)
	keep(&t.Reason, old.Reason)
	keep(&t.Justification, old.Justification)
	if err := w.checkTerms(t); err != nil {
		return nil, err
	}
	if old.Scope == "image" && *t.State == "Fixed" {
		return nil, errFixedImage
	}
	if *t.State == triage.Checked && old.State != triage.Checked {
		return nil, fail(bad, "Make a decision of its own for this: it covers only what no scanner reports any more.")
	}
	if old.Future && old.Scope != "image" && !slices.Contains(RuleStates, *t.State) {
		return nil, fail(bad, "Rules carry closed decisions only")
	}
	ends, err := w.endDate(*t.State, *t.Expires, old.Expires)
	if err != nil {
		return nil, err
	}
	next := *old
	if next.Justification, err = justified(*t.State, *t.Justification); err != nil {
		return nil, err
	}
	next.State, next.Reason, next.Expires, next.Actor, next.Name, next.Waiting, next.Batch = *t.State, strings.TrimSpace(*t.Reason), ends, u.Actor, "", false, ""
	next.Owner, next.OwnerGroup = w.owner(*t.Owner)
	if next.State == old.State && next.Reason == old.Reason && next.Owner == old.Owner && next.OwnerGroup == old.OwnerGroup && next.Expires == old.Expires && next.Justification == old.Justification {
		return nil, fail(bad, "Nothing changed")
	}
	if err := w.reasoned(&next); err != nil {
		return nil, err
	}
	next.ID, next.Replaces, next.At, next.FixedAt = newID(), old.ID, w.Now().UTC().Format(timeText), ""
	next.Listed = w.listed(old.CVE)
	next.WithoutFix = w.withoutFix(&next, next.Hosts)
	if next.State == triage.Checked {
		next.FixedAt = cmp.Or(old.FixedAt, old.At) // an edit does not check again
	}
	if next.State == "Fixed" {
		// The scanner's check counts from when the fix was first claimed: an edit must not restart it.
		next.FixedAt = w.fixedAt(&next)
		if old.State == "Fixed" {
			next.FixedAt = cmp.Or(old.FixedAt, old.At)
		}
	}
	return &next, nil
}

// Bulk decides on several CVEs of one host, each at the severity the scanner reports there. replaced is the number of
// decisions that would be replaced. With any, they are for any version of the image that the host is.
func (w *World) Bulk(host string, any bool, cves []string, revision int, t Terms, u *User) (made []triage.Event, replaced int, err error) {
	n := w.Inv.Host(host)
	unique := map[string]bool{}
	for _, id := range cves {
		unique[id] = true
	}
	switch {
	case n < 0:
		return nil, 0, fail(bad, "Unknown host")
	case any && w.Inv.Hosts[n].Image == nil:
		return nil, 0, fail(bad, "Only an image has versions")
	case len(cves) == 0 || len(cves) > 1000:
		return nil, 0, fail(bad, "Select 1 to 1,000 CVEs")
	case len(unique) != len(cves):
		return nil, 0, fail(bad, "Duplicate CVE")
	}
	seen := make([]triage.Event, len(cves))
	for k, id := range cves {
		seen[k] = triage.Event{CVE: id, Hosts: []string{w.Inv.Hosts[n].ID}}
	}
	if w.Touched(revision, seen) {
		return nil, 0, changed
	}
	batch, scope, about := newID(), "host", host
	if any {
		scope, about = "image", w.Inv.Hosts[n].Image.Name
	}
	for _, id := range cves {
		i, p := w.Inv.CVE(id), -1
		if i >= 0 {
			p = w.Inv.Finding(i, n)
		}
		if p < 0 {
			return nil, 0, fail(conflict, id+" is no longer reported on this host")
		}
		done, err := w.Propose(&Request{Terms: t, CVE: id, Scope: scope, Value: about, Severity: triage.Levels[w.Inv.Code[p]>>7]}, u)
		if err != nil {
			return nil, 0, err
		}
		if applied := w.Sum.Applied[i]; applied != nil && applied[p-int(w.Inv.First[i])] != nil {
			replaced++
		}
		done.Event.Batch = batch
		made = append(made, w.signed(done.Event, u))
	}
	return made, replaced, nil
}

// Shown names the vulnerabilities of several decisions with the severities and hosts that they cover. When one of them was
// rated higher after the preview, or is on another host too, it is another name.
func Shown(made []triage.Event) string {
	sum := sha256.New()
	for i := range made {
		fmt.Fprintf(sum, "%s %s %q %q\n", made[i].CVE, made[i].MaxSeverity, made[i].Value, made[i].Hosts)
	}
	return hex.EncodeToString(sum.Sum(nil))
}

func (w *World) about(old *triage.Event, u *User) triage.Event {
	return triage.Event{ID: newID(), Actor: u.Actor, Name: u.Name, At: w.Now().UTC().Format(timeText), CVE: old.CVE, Value: old.Value, Scope: old.Scope, Maker: u.Maker}
}

// Revoke ends a decision, or rejects one that waits for approval.
func (w *World) Revoke(id, reason string, revision int, u *User) ([]triage.Event, error) {
	waiting := byID(w.Sum.Waiting, id)
	old := cmp.Or(waiting, byID(w.Sum.Active, id))
	if old == nil || w.Touched(revision, []triage.Event{*old}) {
		return nil, changed
	}
	if length(reason) > 1000 {
		return nil, fail(bad, "Notes can be up to 1,000 characters")
	}
	e := w.about(old, u)
	e.Revokes, e.Reason, e.State, e.Rejected = id, strings.TrimSpace(reason), "Revoked", waiting != nil
	if waiting != nil {
		e.State = "Rejected"
		if old.Actor == u.Actor {
			e.State = "Withdrawn"
		}
	}
	return []triage.Event{e}, nil
}

// Approve puts decisions of colleagues in force.
func (w *World) Approve(ids []string, u *User) ([]triage.Event, error) {
	unique := map[string]bool{}
	for _, id := range ids {
		unique[id] = true
	}
	if len(ids) == 0 || len(ids) > 1000 || len(unique) != len(ids) {
		return nil, fail(bad, "Select 1 to 1,000 decisions")
	}
	asked := make([]*triage.Event, len(ids))
	for k, id := range ids {
		if asked[k] = byID(w.Sum.Waiting, id); asked[k] == nil {
			return nil, fail(conflict, "Already approved, rejected or expired. Refresh first.")
		}
	}
	for _, e := range asked {
		if e.Actor == u.Actor {
			return nil, fail(denied, "You cannot approve your own decision. Ask a colleague.")
		}
		if e.Maker == u.Actor {
			return nil, fail(denied, "You made the API token that saved this. Ask a colleague.")
		}
	}
	var out []triage.Event
	for _, e := range asked {
		if !w.mayApprove(u, e) {
			return nil, fail(denied, "Only an administrator can approve decisions")
		}
		// Approving an edit after its decision was revoked would bring that decision back.
		if e.Replaces != "" && byID(w.Sum.Active, e.Replaces) == nil {
			return nil, fail(conflict, "The decision this edit changes is no longer active. Reject the edit.")
		}
		a := w.about(e, u)
		a.Approves, a.State = e.ID, "Approved"
		out = append(out, a)
	}
	return out, nil
}

// Undo takes back what the same person saved in the last ten minutes.
func (w *World) Undo(ids []string, u *User) ([]triage.Event, error) {
	if len(ids) == 0 || len(ids) > 1000 {
		return nil, fail(bad, "Nothing to undo")
	}
	var out []triage.Event
	for _, id := range ids {
		waiting := byID(w.Sum.Waiting, id)
		old := cmp.Or(byID(w.Sum.Active, id), waiting)
		late := fail(conflict, "This can no longer be undone. Revoke the decision instead.")
		// Undoing an edit that is in force would take the whole decision away.
		if old == nil || old.Actor != u.Actor || old.Replaces != "" && waiting == nil {
			return nil, late
		}
		if at, err := time.Parse(time.RFC3339, old.At); err != nil || w.Now().Sub(at) >= undoTime {
			return nil, late
		}
		e := w.about(old, u)
		e.Revokes, e.Reason, e.State, e.Rejected = id, "Undone", "Revoked", waiting != nil
		if waiting != nil {
			e.State = "Withdrawn"
		}
		out = append(out, e)
	}
	return out, nil
}
