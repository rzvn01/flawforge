package triage

import "time"

// Loss tells why a finding is still open that nobody reports any more: nothing proves that it was repaired.
type Loss struct {
	Since   time.Time
	Noted   time.Time // when this was learned, by our own clock; zero when an earlier version did not note it
	By      string    // the scanner that had it last
	Why     string    // see Why…, empty for Wazuh
	Scans   int       // how many have looked for it since
	Seen    string    // what is known about its packages, in words
	Waiting *Pending
}

// Reason is why it is open, see Why….
func (l *Loss) Reason() string {
	if l.Waiting != nil {
		return l.Waiting.Why
	}
	return l.Why
}

// Known is when it was learned that nobody reports the finding any more. The clock of a scanner can be another one.
func (l *Loss) Known() time.Time {
	if l.Noted.IsZero() {
		return l.Since
	}
	return l.Noted
}

// SeenSince tells whether the list of programs has shown a version that surely has the flaw after somebody said that the
// finding is fixed or gone. The newer word counts. That nobody can tell says nothing against a person who has looked.
//
// An earlier version has not noted when. Until the first look of this one, what it was sure of counts as seen.
func (l *Loss) SeenSince(said time.Time) bool {
	p := l.Waiting
	return p != nil && (p.Flawed != "" && p.FlawedAt.After(said) || p.Flawed == "" && p.Sure)
}

// SetLost notes the findings, by their position, that nobody reports any more. It has to come before the inventory is used.
func (inv *Inventory) SetLost(at map[int]*Loss) {
	inv.lost, inv.lostCVEs = at, map[int]bool{}
	if len(at) == 0 {
		return
	}
	for i := range inv.CVEs {
		for p := inv.First[i]; p < inv.First[i+1]; p++ {
			if at[int(p)] != nil {
				inv.lostCVEs[i] = true
				break
			}
		}
	}
}

// Lost returns why the finding at a position is still open, or nil when somebody reports it.
func (inv *Inventory) Lost(p int) *Loss { return inv.lost[p] }

// HasLost tells whether nobody reports a CVE any more on some host.
func (inv *Inventory) HasLost(cve int) bool { return inv.lostCVEs[cve] }

// Waiting lists what Wazuh does not report any more and Keep has added.
func (inv *Inventory) Waiting() map[[2]string]*Pending { return inv.kept.waiting }
