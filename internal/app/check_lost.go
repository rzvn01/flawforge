package app

import (
	"cmp"
	"net/url"
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/triage"
)

// mostHostsOfOne is how many hosts one decision can name.
const mostHostsOfOne = 5000

// Check asks for the decision "No longer reported" on many findings at once.
type Check struct {
	List     url.Values // the filters of the list of vulnerabilities
	Owner    string
	Reason   string
	Revision int
}

// CheckLost makes the decisions: one for each CVE, on the hosts of the list where it is open and nobody reports it any
// more. What does not fit stays for the next time.
func (w *World) CheckLost(c *Check, u *User) (made []triage.Event, out Marked, err error) {
	q := url.Values{}
	for name, values := range c.List {
		q[name] = values
	}
	if q.Get("unreported") == "" {
		q.Set("unreported", "yes")
	}
	f, err := w.newFilter(q, u, strings.ToLower(strings.TrimSpace(q.Get("q"))))
	if err != nil {
		return nil, out, err
	}
	state, batch := triage.Checked, newID()
	for _, r := range w.Sum.Rows { // the most urgent ones first
		if !f.cve(r.CVE) || f.exploited && !f.any && !r.Exploited {
			continue
		}
		var hosts []string
		still, such := 0, ""
		f.each(r.CVE, func(_ int, x finding) {
			if x.state <= triage.LastOpen {
				hosts = append(hosts, w.Inv.Hosts[x.host].ID)
				if name := flawedNow(w.Inv.Lost(w.Inv.Finding(r.CVE, x.host))); name != "" {
					still, such = still+1, cmp.Or(such, name)
				}
			}
		})
		if len(hosts) == 0 {
			continue
		}
		parts := (len(hosts) + mostHostsOfOne - 1) / mostHostsOfOne
		if out.LeftCVEs > 0 || len(made)+parts > mostMarked || out.Findings+len(hosts) > mostMarkedFindings {
			out.LeftCVEs++
			out.LeftFindings += len(hosts)
			continue
		}
		out.CVEs++
		out.Findings += len(hosts)
		out.StillThere, out.Such = out.StillThere+still, cmp.Or(out.Such, such)
		for part := range slices.Chunk(hosts, mostHostsOfOne) {
			done, err := w.Propose(&Request{Terms: Terms{State: &state, Owner: &c.Owner, Reason: &c.Reason}, CVE: w.Inv.CVEs[r.CVE].ID, Scope: "selection", Value: "Selected hosts", Severity: "all", Hosts: part}, u)
			if err != nil {
				return nil, out, err
			}
			done.Event.Batch = batch
			made = append(made, w.signed(done.Event, u))
		}
	}
	if len(made) == 0 {
		return nil, out, fail(bad, "Nothing on this list is open and no longer reported.")
	}
	if w.Touched(c.Revision, made) {
		return nil, out, changed
	}
	out.Fingerprint = Shown(made)
	return made, out, nil
}

// countLost counts the open findings of each host that nobody reports any more, and those of all hosts whose program is
// only missing in the list of their host.
func (w *World) countLost() (on []int, unlisted int) {
	on = make([]int, len(w.Inv.Hosts))
	for i := range w.Inv.CVEs {
		if !w.Inv.HasLost(i) {
			continue
		}
		for p := int(w.Inv.First[i]); p < int(w.Inv.First[i+1]); p++ {
			if l := w.Inv.Lost(p); l != nil && w.finding(i, p, 0, false).state <= triage.LastOpen {
				if on[w.Inv.On[p]]++; l.Reason() == triage.WhySignedIn {
					unlisted++
				}
			}
		}
	}
	return on, unlisted
}
