package report

import (
	"strings"
	"time"
)

// Machine makes the report about one machine from what Microsoft Defender Vulnerability Management lists about it.
type Machine struct {
	b *builder
	e *entry
}

// NewMachine begins a report. The time is that of the last look at the machine, and not that of the question. Fresh says
// that the machine still reports: Microsoft lets what a silent one had expire bit by bit, which is no repair. That something
// is missing proves nothing for the others either: a person can have made an exception for it, or left its files out, and the
// interface says neither. So the list of programs never counts as complete. The address
// is left out: laptops at home have the same few, so it would put two machines together.
func NewMachine(id, name, system string, at time.Time, fresh bool) *Machine {
	return newMachine("defender", id, name, system, at, fresh, "This machine has not reported to Microsoft Defender since "+at.UTC().Format(time.DateOnly))
}

func newMachine(scanner, id, name, system string, at time.Time, fresh bool, silent string) *Machine {
	b := newBuilder()
	e, _ := b.start(scanner) // the first one always fits
	e.Asset = Asset{Kind: "host", ID: id, Name: name, OS: system}
	e.Scanned = at
	l := &e.Look
	b.machine(&l.Machine, "agent", id)
	b.machine(&l.Machine, "name", name)
	b.machine(&l.Machine, "os", systemFamily(system))
	if fresh {
		l.Host, l.Finished = "answered", "yes"
	} else {
		e.Partial = silent
	}
	return &Machine{b, e}
}

// Programs are found in places that Microsoft keeps for different times.
const (
	// InMachine is for what the machine as a whole has. It expires after a month without news.
	InMachine = "machine"
	// InFiles is for what was found in files or in the profile of a user. It expires after a week, for example when that
	// user does not sign in, so nobody knows whether it is really gone.
	InFiles = "files ?"
)

// Has notes a program that is there.
func (m *Machine) Has(place, name, version string) { m.b.installed(m.e, place, name, version) }

// Flaw adds a finding.
func (m *Machine) Flaw(f Finding, severity string, cvss float64) error {
	name := f.CVE
	if f.CVE = cveID(f.CVE); f.CVE == "" {
		m.e.skip(name)
		return nil
	}
	f.Severity, f.Score = level(severity), score(cvss)
	return m.b.add(m.e, f)
}

// Report is what was said about the machine.
func (m *Machine) Report() (*Report, error) {
	m.e.worth(Unknown)
	err := m.b.place(m.e)
	return &m.b.reports()[0], err
}

// ProgramName is the name of a program in words: "microsoft windows 10" for windows_10 of microsoft.
func ProgramName(vendor, name string) string {
	name = strings.TrimSpace(strings.ReplaceAll(name, "_", " "))
	vendor = strings.TrimSpace(strings.ReplaceAll(vendor, "_", " "))
	if vendor == "" || strings.HasPrefix(strings.ToLower(name)+" ", strings.ToLower(vendor)+" ") {
		return name
	}
	return strings.TrimSpace(vendor + " " + name)
}
