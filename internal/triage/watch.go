package triage

import (
	"strings"
	"time"
)

// AgentID returns the scanner's own ID of a host. Host IDs have the form "ID@name", because a scanner may give the ID
// of a removed host to another one.
func AgentID(host string) string {
	id, _, _ := strings.Cut(host, "@")
	return id
}

// Mark tells two states of an agent's records apart. The indexer numbers its writes, so a record that is new or was
// written again raises Max and Sum, and one that was deleted lowers N.
type Mark struct {
	N   int   `json:"n,omitempty"`
	Max int64 `json:"max,omitempty"`
	Sum int64 `json:"sum,omitempty"`
}

// Reading is what is known about the records of one agent. Times are Unix seconds, 0 for never.
type Reading struct {
	Data  Mark  `json:"data"`            // of the records that the findings come from
	Look  Mark  `json:"look"`            // at the last look
	Since int64 `json:"since,omitempty"` // when Look was first seen
	Moved int64 `json:"moved,omitempty"` // since when Look and Data differ
	At    int64 `json:"at,omitempty"`    // the last complete read
	Tried int64 `json:"tried,omitempty"` // the last read of this agent alone
	// Findings were added since the last complete read, so that Data does not tell all.
	Added bool `json:"added,omitempty"`
	// Somebody pressed Sync since it changed, so it is read as soon as it is at rest.
	Asked bool `json:"asked,omitempty"`
}

// Behind tells whether the findings may differ from what the scanner has.
func (r *Reading) Behind() bool { return r.Added || r.Data != r.Look }

// Watch is what it takes to read only what changed in the scanner.
type Watch struct {
	Index  string              `json:"index"`           // its name, when it has one part only
	Shards int                 `json:"shards"`          // the parts of the index, which number their writes separately
	Max    int64               `json:"max"`             // the highest number at the last look
	Next   int64               `json:"next"`            // records up to this number are not asked for again
	Full   int64               `json:"full"`            // the last full read
	Listed int64               `json:"listed"`          // the last read of the list of agents
	Notes  int                 `json:"notes,omitempty"` // what the last full read took of each record, see scan.notes
	Took   time.Duration       `json:"took"`            // how long the last look took
	Agents map[string]*Reading `json:"agents"`
	Drift  *Drift              `json:"drift,omitempty"`
	Checks *Checks             `json:"checks,omitempty"` // nil until the scanner was asked

	// What the last round did, for the log.
	NewRecords, AgentsRead int `json:"-"`
}

// ReadSince tells whether an agent was read completely after a time.
func (w *Watch) ReadSince(agent string, at time.Time) bool {
	if w == nil || w.Agents[agent] == nil {
		return false
	}
	return time.Unix(w.Agents[agent].At, 0).After(at)
}

// Drift is what a full read found different from what the rounds before it had, on agents that did not change. All of
// it should be zero.
type Drift struct {
	Missing int `json:"missing"` // findings that the rounds did not have
	Extra   int `json:"extra"`   // findings that they had and should not
	Changed int `json:"changed"` // findings with another severity or score
	Hosts   int `json:"hosts"`   // compared
	Skipped int `json:"skipped"` // changing at that moment, or held
}

// ReadAt returns when a host was last read completely, the zero time for never. Only such a read proves that a finding
// is gone.
func (inv *Inventory) ReadAt(h *Host) time.Time {
	if inv.Parts != nil {
		return inv.oldest(h)
	}
	if inv.Watch == nil {
		return inv.Updated
	}
	at := inv.Watch.Full
	if r := inv.Watch.Agents[AgentID(h.ID)]; r != nil {
		at = r.At
	}
	if at == 0 {
		return time.Time{}
	}
	return time.Unix(at, 0)
}

// StatusLasts is how long the status of an agent counts when its list cannot be read any more. Without rounds, everything
// is read once a day.
const StatusLasts = 48 * time.Hour

// AgentsListed is when the list of agents was last read, in Unix seconds, 0 when that is not known. With several servers it
// is that of the first one.
func (inv *Inventory) AgentsListed() int64 {
	switch {
	case inv == nil:
		return 0
	case inv.Watch != nil:
		return inv.Watch.Listed
	case inv.Checks != nil:
		return inv.Checks.Agents
	}
	return 0
}

// StatusAt returns when the status that a host shows of its agent was last read, the zero time when that is not known.
func (inv *Inventory) StatusAt(h *Host) (at time.Time) {
	if inv.Parts == nil {
		if listed := inv.AgentsListed(); listed > 0 {
			at = time.Unix(listed, 0)
		}
		return at
	}
	for _, s := range inv.sidesOf(h) {
		// Of a host that several know, the status is the one of one of them.
		if a := s.host.Agent; a != nil && h.Agent != nil && a.Status == h.Agent.Status && a.LastSeen == h.Agent.LastSeen {
			if t := s.part.Inv.StatusAt(s.host); t.After(at) {
				at = t
			}
		}
	}
	return at
}

// Behind tells whether the scanner has changed something on a host that was not read completely since.
func (inv *Inventory) Behind(h *Host) bool {
	if inv.Parts != nil {
		return inv.anySide(h, (*Inventory).Behind)
	}
	if inv.Watch == nil {
		return false
	}
	r := inv.Watch.Agents[AgentID(h.ID)]
	return r != nil && r.Behind()
}

// Measure compares what the rounds had with a full read, on the hosts that count.
func Measure(had, full *Inventory, counts func(*Host) bool) *Drift {
	d := &Drift{}
	use := make([]bool, len(had.Hosts))
	for n := range had.Hosts {
		if use[n] = counts(&had.Hosts[n]); use[n] {
			d.Hosts++
		} else {
			d.Skipped++
		}
	}
	to, back := places(had, full), places(full, had)
	at := make([]uint32, len(full.Hosts))
	for i := range had.CVEs {
		now := full.CVE(had.CVEs[i].ID)
		full.mark(now, at)
		for p := had.First[i]; p < had.First[i+1]; p++ {
			n := had.On[p]
			switch m := to[n]; {
			case !use[n]:
			case m < 0 || at[m] == 0:
				d.Extra++
			case full.Code[at[m]-1] != had.Code[p]:
				d.Changed++
			}
		}
		full.unmark(now, at)
	}
	// What is left in the full read is missing here.
	at = make([]uint32, len(had.Hosts))
	for i := range full.CVEs {
		old := had.CVE(full.CVEs[i].ID)
		had.mark(old, at)
		for p := full.First[i]; p < full.First[i+1]; p++ {
			if m := back[full.On[p]]; m >= 0 && use[m] && at[m] == 0 {
				d.Missing++
			}
		}
		had.unmark(old, at)
	}
	return d
}

// partly tells whether the records of a host may not be all: it is held, or something changed there since its last complete
// read.
func (inv *Inventory) partly(h *Host) bool {
	if inv.Parts != nil {
		return inv.anySide(h, (*Inventory).partly)
	}
	if h.HeldSince != "" || inv.Watch == nil {
		return h.HeldSince != ""
	}
	r := inv.Watch.Agents[AgentID(h.ID)]
	return r != nil && r.Behind()
}
