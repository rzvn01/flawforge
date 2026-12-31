package report

import "time"

// NewFleetHost begins the report about one host from what Fleet lists about its software. As with NewMachine, the time is
// that of the last look at the host, and the list of programs never counts as complete: Fleet works out the vulnerabilities
// later than it takes the list, and does not say when it has done that or whether it does it at all.
func NewFleetHost(id, name, system string, at time.Time, fresh bool) *Machine {
	return newMachine("fleet", id, name, system, at, fresh, "This host has not sent its details to Fleet since "+at.UTC().Format(time.DateOnly))
}
