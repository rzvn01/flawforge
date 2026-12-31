package report

import "time"

// NewFalconHost begins the report about one host from what CrowdStrike Falcon Spotlight lists as open for it. It lists no
// programs without a flaw, and not when it has looked at the host last, so the report never counts as that of a whole look.
// The time is that of the latest change of an entry.
func NewFalconHost(id, name, system string, at time.Time) *Machine {
	return newMachine("crowdstrike", id, name, system, at, false, "Falcon Spotlight does not say here when it has looked at this host last")
}
