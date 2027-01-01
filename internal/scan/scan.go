// Package scan reads findings from vulnerability scanners. It never changes anything in them.
//
// A scanner that can be asked needs a type that implements Scanner, and Assessor when it checks the configuration of
// hosts as well. The files of all others are read by package report and kept by package assets.
package scan

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Record is what every scanner reports: one package with a CVE on one host. Give the records to a triage.Builder.
type Record = triage.Record

// Scanner is a source of findings.
type Scanner interface {
	// Read returns all findings. It fails rather than return a part of them, because a missing finding looks fixed.
	// With an inventory of before, it takes breaks, so that the scanner can go on with its own work, and hosts that have
	// no findings at the moment stay known.
	Read(ctx context.Context, before *triage.Inventory) (*triage.Inventory, error)
	// Detail returns what the scanner knows about one CVE.
	Detail(ctx context.Context, cve string) (*Detail, error)
}

// PackageLister is a scanner that can say which package with which version is behind each finding of one host.
type PackageLister interface {
	// PackagesOf returns them by CVE. The host has the ID of the inventory.
	PackagesOf(ctx context.Context, host string) (map[string][]Installed, error)
}

// Witness is a scanner that can say what is behind one finding: a CVE on one host.
type Witness interface {
	// Behind returns the packages, each version for itself. The host has the ID of the inventory.
	Behind(ctx context.Context, cve, host string) ([]Evidence, error)
}

// Evidence is one package behind a finding. What the scanner does not say is empty.
type Evidence struct {
	Installed
	Path   string // where the package lies
	Source string // whose word it is that this version has the flaw
}

// Listener is a scanner that can also read only what changed.
type Listener interface {
	// Round returns what the scanner has now, given what it had before, or nil. The result is new also when nothing in it
	// changed, because it knows more about how current it is. A round that was cut short returns what it got together
	// with the error. Fixes that wait for confirmation have their hosts read again. When somebody asked for the round, the
	// hosts that changed do not wait until their last read is long enough ago.
	Round(ctx context.Context, before *triage.Inventory, waiting []triage.Pending, asked bool) (*triage.Inventory, error)
}

// Assessor is a scanner that also checks how hosts are configured.
type Assessor interface {
	// Assess returns the failed checks of the hosts. The previous result saves reading what did not change; it may be nil.
	Assess(ctx context.Context, hosts []triage.Host, previous *Assessment) (*Assessment, error)
}

var (
	// ErrBusy means that the scanner refused to answer and must be left alone for a while.
	ErrBusy = errors.New("the scanner is busy")
	// ErrNoChecks means that the scanner has no answers about the configuration of hosts, as Wazuh 5 in its API.
	ErrNoChecks = errors.New("Wazuh 5 has no configuration checks in its API")
	// ErrNotReadOnly means that the user of FlawForge could change something in the scanner. Asking again does not help.
	ErrNotReadOnly = errors.New("the user is not read-only")
)

// Detail is what a scanner knows about one CVE.
type Detail struct {
	Description string   `json:"description"`
	Published   string   `json:"published"`
	CVSS        *CVSS    `json:"cvss"`
	Source      string   `json:"source"`
	Links       []string `json:"links"`
	Evaluating  int      `json:"evaluating"` // records that are not final yet
	Truncated   bool     `json:"truncated"`  // there are more hosts than listed here
	Silent      []string `json:"-"`          // of several Wazuh servers, those that did not tell all of their hosts, by key
	// By host ID.
	Hosts map[string][]Installed `json:"hosts"`
	// The same from the reports of other scanners.
	Reports map[string][]Reported `json:"-"`
}

type CVSS struct {
	Base    float64 `json:"base"`
	Version string  `json:"version,omitempty"`
}

// Installed is a package with the flaw as it is on a host.
type Installed struct {
	Pkg       string `json:"pkg,omitempty"`
	Version   string `json:"version,omitempty"`
	Condition string `json:"condition,omitempty"`
}

// Reported is the same from a report.
type Reported struct {
	Installed
	Scanner string
	Fixed   string // in the words of the report
	NoFix   triage.NoFix
	Where   []string // files or ports
	Kept    bool     // the last report does not have it any more
}

// Assessment is the result of the configuration checks. It is stored as JSON.
type Assessment struct {
	Updated time.Time        `json:"updated"`
	Checks  map[string]Check `json:"checks"` // the text of each failed check, once
	// By AgentID.
	Agents map[string][]Policy `json:"agents"`
	Failed []string            `json:"failed"` // agents that could not be read
	// While the hosts are still being read: how many there are. A part is no result: hosts that it does not have are not
	// without failed checks.
	Of int `json:"of,omitempty"`
}

// Progress keeps what a long reading has so far, so that one that is broken off goes on from there. Both can be nil.
type Progress struct {
	Load func() *Assessment
	Save func(*Assessment)
}

type Check struct {
	Policy      string   `json:"policy"`
	PolicyName  string   `json:"policyName"`
	ID          int      `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Rationale   string   `json:"rationale"`
	Remediation string   `json:"remediation"`
	Compliance  []string `json:"compliance"`
}

// Policy is the result of one set of checks on one host.
type Policy struct {
	Policy  string   `json:"policy"`
	Name    string   `json:"name"`
	Score   int      `json:"score"`
	Pass    int      `json:"pass"`
	Fail    int      `json:"fail"`
	EndScan string   `json:"endScan,omitempty"`
	Failed  []string `json:"failed"` // keys of Assessment.Checks
}

// HostID is the counterpart of triage.AgentID.
func HostID(id, name string) string {
	if name == "" {
		return id
	}
	return id + "@" + name
}

// KeepFailed gives the agents that could not be read their previous results.
func (a *Assessment) KeepFailed(before *Assessment) {
	if before == nil {
		return
	}
	kept := 0
	for _, c := range a.Checks {
		kept += c.size()
	}
	for _, id := range a.Failed {
		policies, ok := before.Agents[id]
		if !ok || slices.ContainsFunc(policies, func(p Policy) bool { return !before.has(&p) }) {
			continue
		}
		more := map[string]Check{}
		size := 0
		for _, p := range policies {
			for _, key := range p.Failed {
				if _, ok := a.Checks[key]; ok {
					continue
				}
				if _, ok := more[key]; !ok {
					c := before.Checks[key]
					more[key] = c
					size += c.size()
				}
			}
		}
		if kept+size > mostCheckTexts {
			continue
		}
		kept += size
		a.Agents[id] = policies
		maps.Copy(a.Checks, more)
	}
}

// Together joins the results of several servers, by the keys of the servers. Two servers can have an agent with the same
// number, so the agents get the key of their server. It is as old as the oldest one, and a part while one of them is.
func Together(of map[string]*Assessment) *Assessment {
	if first := of[""]; len(of) == 0 || len(of) == 1 && first != nil {
		return first
	}
	out, all, parts := &Assessment{Checks: map[string]Check{}, Agents: map[string][]Policy{}, Failed: []string{}}, 0, false
	for _, key := range slices.Sorted(maps.Keys(of)) {
		a := of[key]
		if out.Updated.IsZero() || a.Updated.Before(out.Updated) {
			out.Updated = a.Updated
		}
		for id, policies := range a.Agents {
			out.Agents[triage.OnServer(key, id)] = policies
		}
		for _, id := range a.Failed {
			out.Failed = append(out.Failed, triage.OnServer(key, id))
		}
		maps.Copy(out.Checks, a.Checks) // the same key has the same text
		if parts = parts || a.Of > 0; a.Of > 0 {
			all += a.Of
		} else {
			all += len(a.Agents)
		}
	}
	if parts {
		out.Of = all
	}
	return out
}

// has tells whether all texts of a result are there.
func (a *Assessment) has(p *Policy) bool {
	return !slices.ContainsFunc(p.Failed, func(key string) bool { _, ok := a.Checks[key]; return !ok })
}
