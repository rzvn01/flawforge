package app

import (
	"cmp"
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Somebody can rate a CVE higher than the scanners do: for all hosts, for a host group or for chosen hosts, with a reason.
// It is no decision. The rating of the scanner stays and is shown beside it; everything that asks how severe a finding is
// goes on asking the scanner. Only the deadline follows the higher one, so it can only come sooner.

// mostRatings is how many can be in force at once.
const mostRatings = 2000

// rated is what a world knows about them.
type rated struct {
	seen    int             // entries of the log
	last    string          // the ID of the last one
	inForce []*store.Rating // the oldest first
}

// RatingsSeen says how many entries about ratings this world has applied, and which one was the last.
func (w *World) RatingsSeen() (n int, last string) {
	if w.rated == nil {
		return 0, ""
	}
	return w.rated.seen, w.rated.last
}

// takeRatings puts those in force that nobody has taken back. One that cannot be read counts for nothing: it could only
// have shortened a deadline.
func (w *World) takeRatings(log []store.Rating) {
	w.rated = &rated{seen: len(log)}
	over := map[string]bool{}
	for i := range log {
		if w.rated.last = log[i].ID; log[i].Ends != "" {
			over[log[i].Ends] = true
		}
	}
	by := map[string]map[string]uint8{}
	for i := range log {
		r := &log[i]
		level := slices.Index(triage.Levels, triage.Level(r.Severity))
		if r.Ends != "" || over[r.ID] || level < 1 {
			continue
		}
		w.rated.inForce = append(w.rated.inForce, r)
		cve := w.Inv.CVE(r.CVE)
		if cve < 0 {
			continue // it is kept, because the finding can come back
		}
		for _, n := range w.ratedHosts(cve, r) {
			id := w.Inv.Hosts[n].ID
			if by[r.CVE] == nil {
				by[r.CVE] = map[string]uint8{}
			}
			by[r.CVE][id] = max(by[r.CVE][id], uint8(level))
		}
	}
	w.rules.Rated = by
}

// ratedHosts are the hosts with a CVE that a rating is about now.
func (w *World) ratedHosts(cve int, r *store.Rating) (out []int) {
	chosen := map[int]bool{}
	for _, id := range r.Hosts {
		chosen[w.Inv.Host(id)] = true
	}
	for p := range w.positions(cve) {
		n := int(w.Inv.On[p])
		if r.Scope == "all" || r.Scope == "group" && w.Inv.Hosts[n].Group == r.Value || r.Scope == "selection" && chosen[n] {
			out = append(out, n)
		}
	}
	return out
}

// ratedAt is the level that somebody gave a CVE on a host, or 0. A part of the inventory knows it too.
func (w *World) ratedAt(cve, n int) int {
	if len(w.rules.Rated) == 0 {
		return 0
	}
	return int(w.rules.Rated[w.Inv.CVEs[cve].ID][w.Inv.Hosts[n].ID])
}

// highestOwn is the highest rating of one's own on an open finding of a CVE, where it is above the one of the scanner, or "".
func (w *World) highestOwn(cve int) triage.Level {
	if w.rules.Rated[w.Inv.CVEs[cve].ID] == nil {
		return ""
	}
	applied, first, top := w.Sum.Applied[cve], int(w.Inv.First[cve]), 0
	for p := range w.positions(cve) {
		if up := w.ratedAt(cve, int(w.Inv.On[p])); up > int(w.Inv.Code[p]>>7) && (applied == nil || applied[p-first] == nil || isOpen(applied[p-first])) {
			top = max(top, up)
		}
	}
	if top == 0 {
		return ""
	}
	return triage.Levels[top]
}

// RatedOn is the level that somebody gave a CVE on the host with this ID, or 0.
func (w *World) RatedOn(cve, host string) int {
	return int(w.rules.Rated[cve][host])
}

// ownLevel is the rating of one's own of a finding where it is higher than the one of the scanner, or "".
func (w *World) ownLevel(cve, n, level int) triage.Level {
	if up := w.ratedAt(cve, n); up > level {
		return triage.Levels[up]
	}
	return ""
}

// Rate is a rating as the page asks for it.
type Rate struct {
	CVE      string       `json:"-"`
	Severity triage.Level `json:"severity" about:"Low, Medium, High or Critical. It must be higher than the rating of the scanner on one of the hosts at least."`
	Scope    string       `json:"scope" about:"all for every host that has the CVE, also later; group for the hosts of one group; selection for the hosts that are named."`
	Value    string       `json:"value,omitempty" about:"The group."`
	Hosts    []string     `json:"hosts,omitempty" about:"IDs of up to 5,000 hosts."`
	Reason   string       `json:"reason" about:"Why, up to 1,000 characters. It is needed."`
}

// OwnRating is a rating of one's own that is in force.
type OwnRating struct {
	ID       string       `json:"id"`
	Severity triage.Level `json:"severity"`
	Scope    string       `json:"scope"`
	Value    string       `json:"value,omitempty"`
	Hosts    int          `json:"hosts" about:"On how many hosts that have the CVE now it is higher than the rating of the scanner."`
	Reason   string       `json:"reason"`
	Actor    string       `json:"actor"`
	Name     string       `json:"name"`
	At       string       `json:"at"`
}

// OwnRatings are those in force for a CVE, the newest first.
func (w *World) OwnRatings(id string) []OwnRating {
	out := []OwnRating{}
	if w.rated == nil {
		return out
	}
	cve := w.Inv.CVE(id)
	for _, r := range w.rated.inForce {
		if r.CVE != id || cve < 0 {
			continue
		}
		o := OwnRating{ID: r.ID, Severity: triage.Level(r.Severity), Scope: r.Scope, Value: r.Value, Reason: r.Reason, Actor: r.Actor, Name: cmp.Or(r.Name, r.Actor), At: r.At}
		level := slices.Index(triage.Levels, o.Severity)
		for _, n := range w.ratedHosts(cve, r) {
			if p := w.Inv.Finding(cve, n); p >= 0 && level > int(w.Inv.Code[p]>>7) {
				o.Hosts++
			}
		}
		out = append(out, o)
	}
	slices.Reverse(out)
	return out
}

var errNotHigher = fail(bad, "Choose a higher severity than the scanner reports: a rating of your own can only be higher")

// Rate checks a rating and returns the entry and the line of the audit trail about it. An API token cannot rate: the
// address is for people only.
func (w *World) Rate(r *Rate, u *User, at string) (*store.Rating, *store.Record, error) {
	if w.rated == nil { // a part of the inventory: who sees only some hosts cannot rate
		return nil, nil, fail(denied, "Not allowed")
	}
	cve := w.Inv.CVE(r.CVE)
	if cve < 0 {
		return nil, nil, fail(notFound, "Nothing in the inventory has this CVE")
	}
	named, _ := triage.Named(triage.Levels, string(r.Severity))
	level, reason := slices.Index(triage.Levels, named), strings.TrimSpace(r.Reason)
	switch {
	case level < 1:
		return nil, nil, fail(bad, "Choose a severity")
	case reason == "":
		return nil, nil, fail(bad, "Enter a reason: a rating of your own needs one")
	case length(reason) > 1000:
		return nil, nil, fail(bad, "The reason can be up to 1,000 characters")
	case r.Scope != "all" && r.Scope != "group" && r.Scope != "selection":
		return nil, nil, fail(bad, "Choose all hosts, a host group or some hosts")
	case len(r.Hosts) > mostHeld:
		return nil, nil, fail(bad, "At most "+thousands(mostHeld)+" hosts at once")
	case w.rated != nil && len(w.rated.inForce) >= mostRatings:
		return nil, nil, fail(conflict, "There are "+thousands(mostRatings)+" ratings of your own, and no room for more. Take some back first.")
	}
	out := &store.Rating{ID: newID(), CVE: r.CVE, Scope: r.Scope, Severity: string(named), Reason: reason, Actor: u.Actor, Name: u.Name, At: at}
	switch r.Scope {
	case "group":
		out.Value = r.Value
	case "selection":
		for _, id := range r.Hosts {
			if n := w.Inv.Host(id); n >= 0 && w.Inv.Finding(cve, n) >= 0 && !slices.Contains(out.Hosts, w.Inv.Hosts[n].ID) {
				out.Hosts = append(out.Hosts, w.Inv.Hosts[n].ID)
			}
		}
	}
	slices.Sort(out.Hosts)
	for _, x := range w.rated.inForce {
		if x.CVE == out.CVE && x.Scope == out.Scope && x.Value == out.Value && x.Severity == out.Severity && slices.Equal(x.Hosts, out.Hosts) {
			return nil, nil, fail(conflict, "This rating is in force already.")
		}
	}
	hosts := w.ratedHosts(cve, out)
	if len(hosts) == 0 {
		return nil, nil, fail(conflict, "None of these hosts has this vulnerability any more. Reload the page.")
	}
	higher, top := 0, 0
	for _, n := range hosts {
		now := int(w.Inv.Code[w.Inv.Finding(cve, n)] >> 7)
		if top = max(top, now); level > now {
			higher++
		}
	}
	if higher == 0 {
		return nil, nil, errNotHigher
	}
	record := &store.Record{ID: newID(), Kind: store.SeverityRated, At: at, Actor: u.Actor, Name: u.Name, CVE: r.CVE, Subject: w.ratedWhere(out, hosts),
		Note: string(named) + ", the scanner reports " + string(triage.Levels[top]) + " at most. Reason: " + reason}
	return out, record, nil
}

// ratedWhere says in the audit trail what a rating is about.
func (w *World) ratedWhere(r *store.Rating, hosts []int) string {
	switch {
	case r.Scope == "all":
		return "All hosts"
	case r.Scope == "group":
		return "Host group " + r.Value
	case len(hosts) == 1:
		return w.Inv.Hosts[hosts[0]].Name
	}
	return several(len(r.Hosts), "host")
}

// Unrate takes a rating back. The deadline is the one of the scanner again, and the audit trail says who did it.
func (w *World) Unrate(cve, id string, u *User, at string) (*store.Rating, *store.Record, error) {
	if w.rated != nil {
		for _, r := range w.rated.inForce {
			if r.ID != id || r.CVE != cve {
				continue
			}
			where := "All hosts"
			if n := w.Inv.CVE(cve); n >= 0 {
				where = w.ratedWhere(r, w.ratedHosts(n, r))
			} else if r.Scope != "all" {
				where = w.ratedWhere(r, nil)
			}
			return &store.Rating{ID: newID(), CVE: cve, Ends: id, Actor: u.Actor, Name: u.Name, At: at},
				&store.Record{ID: newID(), Kind: store.RatingWithdrawn, At: at, Actor: u.Actor, Name: u.Name, CVE: cve, Subject: where, Note: r.Severity + " of " + cmp.Or(r.Name, r.Actor) + " is not in force any more"}, nil
		}
	}
	return nil, nil, fail(notFound, "This rating is not in force any more. Reload the page.")
}

// countRated counts the open findings with a rating of one's own that is higher than the one of the scanner.
func (w *World) countRated(holds func(n int) bool) (n int) {
	if len(w.rules.Rated) == 0 {
		return 0
	}
	for cve := range w.Inv.CVEs {
		if w.rules.Rated[w.Inv.CVEs[cve].ID] == nil {
			continue
		}
		applied, first := w.Sum.Applied[cve], int(w.Inv.First[cve])
		for p := range w.positions(cve) {
			host := int(w.Inv.On[p])
			if holds(host) && (applied == nil || applied[p-first] == nil || isOpen(applied[p-first])) && w.ratedAt(cve, host) > int(w.Inv.Code[p]>>7) {
				n++
			}
		}
	}
	return n
}
