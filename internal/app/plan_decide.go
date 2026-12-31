package app

import (
	"cmp"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Limits for one save: this many decisions can be undone, and every decision keeps the names of its hosts.
const (
	mostMarked         = 1000
	mostMarkedFindings = 100000
)

// Mark asks for the decision "Remediation required", or "Fixed", on what a step removes.
type Mark struct {
	Plan     url.Values // what the plan was asked for with: its scope and number of updates
	Update   string     // key of the step
	Fixed    bool       // the update is installed: "Fixed" for all that it removes and that is open, not only for what awaits review
	Owner    string
	Reason   string
	Revision int
	// Nothing is saved, or what is saved is compared with what was shown. Otherwise any decision since can have changed the
	// step, also one about other findings.
	Compared bool
}

// Marked says what saving does.
type Marked struct {
	CVEs     int `json:"cves"`
	Findings int `json:"findings"`
	// What does not fit in one save. The most urgent CVEs go first.
	LeftCVEs     int    `json:"leftCVEs"`
	LeftFindings int    `json:"leftFindings"`
	Fingerprint  string `json:"fingerprint"` // of what would be saved, see Shown

	StillThere int    `json:"stillThere,omitempty" about:"For how many findings that nobody reports any more the list of programs last showed a version with the flaw. They are open again when it does so after the decision."`
	Such       string `json:"such,omitempty" about:"One of these programs, with its version."`
}

// MarkStep makes the decisions for a step: one for each CVE, on the hosts where nobody has decided on it yet.
func (w *World) MarkStep(m *Mark, u *User) (made []triage.Event, out Marked, err error) {
	if !m.Compared && m.Revision != w.Events.Len() {
		return nil, out, changed
	}
	q := m.Plan
	type marking struct {
		Tally
		cve   int
		hosts []string
	}
	var all []marking
	w.planner.mu.Lock()
	plan, k, err := w.planWith(q, m.Update)
	if k >= 0 {
		s, _ := scopeOf(q)
		in, _ := w.hostsIn(s)
		w.planner.known.walk(w, in, map[int32]int{plan.Steps[k].group: k}, func(x *openFinding) {
			if x.Pending == 0 && !m.Fixed || x.need < 0 || plan.gone[x.need] != k {
				return
			}
			if len(all) == 0 || all[len(all)-1].cve != x.cve {
				all = append(all, marking{cve: x.cve})
			}
			last := &all[len(all)-1]
			last.add(x.Tally)
			last.hosts = append(last.hosts, w.Inv.Hosts[x.host].ID)
		})
	}
	w.planner.mu.Unlock()
	switch {
	case err != nil:
		return nil, out, err
	case k < 0:
		return nil, out, planChanged
	case len(all) == 0 && m.Revision != w.Events.Len():
		return nil, out, changed
	case len(all) == 0:
		return nil, out, fail(bad, "Every finding that this update removes has a decision already.")
	}
	slices.SortStableFunc(all, func(a, b marking) int { return compareRisk(&a.Tally, &b.Tally) })
	state, batch := triage.States[triage.LastOpen], newID()
	if m.Fixed {
		if plan.Kind != "host" {
			return nil, out, fail(bad, "An image or an app is not updated but built again: its next report says what is fixed.")
		}
		state = "Fixed"
	}
	for _, x := range all {
		// An image is built again: the decision is for any version of it, or the next build would await review.
		by := map[string][]string{}
		for _, id := range x.hosts {
			name := ""
			if h := &w.Inv.Hosts[w.Inv.Host(id)]; h.Image != nil {
				name = h.Image.Name
			}
			by[name] = append(by[name], id)
		}
		if out.LeftCVEs > 0 || len(made)+len(by) > mostMarked || out.Findings+len(x.hosts) > mostMarkedFindings {
			out.LeftCVEs++
			out.LeftFindings += len(x.hosts)
			continue
		}
		out.CVEs++
		out.Findings += len(x.hosts)
		for _, name := range slices.Sorted(maps.Keys(by)) {
			r := &Request{Terms: Terms{State: &state, Owner: &m.Owner, Reason: &m.Reason}, CVE: w.Inv.CVEs[x.cve].ID, Scope: "selection", Value: "Selected hosts", Severity: "all", Hosts: by[name], step: true}
			if name != "" {
				r.Scope, r.Value, r.Hosts = "image", name, nil
			}
			done, err := w.Propose(r, u)
			if err != nil {
				return nil, out, err
			}
			done.Event.Batch = batch
			made = append(made, w.signed(done.Event, u))
		}
	}
	if w.Touched(m.Revision, made) {
		return nil, out, changed
	}
	out.Fingerprint = Shown(made)
	return made, out, nil
}

// OldSystem is an operating system that its maker does not support any more.
type OldSystem struct {
	Name  string `json:"name"`
	Ended string `json:"ended"`
	Hosts int    `json:"hosts"`
}

// unsupported lists the operating systems of some hosts whose support has ended, the one with the most hosts first. Those
// with a contract, and those that stay on purpose, are not among them.
func unsupported(all []SupportCount) []OldSystem {
	out := []OldSystem{}
	for _, s := range all {
		if s.Kind != "system" || s.State != supportEnded {
			continue
		}
		at := slices.IndexFunc(out, func(o OldSystem) bool { return o.Name == s.Name })
		if at < 0 {
			at = len(out)
			out = append(out, OldSystem{Name: s.Name, Ended: s.last()})
		}
		out[at].Hosts += s.Hosts
	}
	slices.SortFunc(out, func(a, b OldSystem) int {
		return cmp.Or(b.Hosts-a.Hosts, strings.Compare(a.Name, b.Name))
	})
	return out
}
