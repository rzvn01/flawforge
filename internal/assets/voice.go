package assets

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Who may say what a host is. Owner teams, business-critical hosts, maintenance windows and rules follow the group, the name
// and the operating system of a host that Wazuh does not know, and decisions follow it when it is found again under another
// name or address. So one rule holds for whoever is bound: a token that can only hand in reports, and an analyst while
// decisions need approval, because a rule for another group would close findings without it.
//
// Who is bound brings findings and the facts of a scan. That never changes who owns a host that is there already, which
// rules hold for it, or what was decided about it.
//
// The first report about something new says what it is, also from somebody who is bound. A new version of an image that is
// known is nothing new: it has the group of the image. After that, only other people, connections and Wazuh change it. What
// a bound report says later is stored and shown with that report, and counts for nothing else. hush is the only place that
// decides this, and Meet when Wazuh has the host after all; describe and spotsOf read what they leave.

// Counts is what a host goes on being called when somebody who is bound says something else.
type Counts struct {
	Name    string `json:"name,omitempty"`
	Address string `json:"address,omitempty"`
	OS      string `json:"os,omitempty"`
}

func (a *Asset) counts() Counts {
	if a.Counts != nil {
		return *a.Counts
	}
	return Counts{a.Name, a.Address, a.OS}
}

// hush takes from a report what whoever is bound may not say. Beside tells whether somebody else reports the host too.
func (c *Change) hush(a, old *Asset, h *Handed, beside bool) {
	if !h.Bound {
		return // from now on this report counts like any other
	}
	if a.Bound = old == nil || old.Bound; old == nil {
		if a.Silent = beside; beside {
			a.Group = ""
		} else if of := c.imageOf(a); of != nil {
			a.Group = cmp.Or(of.Group, of.HostGroup)
		}
		return
	}
	a.Silent, a.Group = old.Silent, old.Group
	was, now := old.counts(), Counts{a.Name, a.Address, a.OS}
	if !beside && triage.OSFamily(was.OS) == triage.OSFamily(now.OS) {
		was.OS = now.OS // an update of the system, and it is about the findings of this scanner alone
	}
	if was != now {
		a.Counts = &was
	}
}

// compareTaken orders reports by when they were taken: many have the same time, so their number counts then. Those of earlier
// versions have none.
func (a *Asset) compareTaken(b *Asset) int {
	return cmp.Or(a.Received.Compare(b.Received), cmp.Compare(a.Taken, b.Taken), a.Created.Compare(b.Created), strings.Compare(a.ID, b.ID))
}

// imageOf returns the report that says what an image is of which this is a new version, or nil: the latest of those that
// speak for it.
func (c *Change) imageOf(a *Asset) (of *Asset) {
	if a.Kind != Image {
		return nil
	}
	name, _ := report.Repository(a.Name)
	for _, b := range c.now {
		if b.Kind != Image || b.Silent || of != nil && b.compareTaken(of) < 0 {
			continue
		}
		if other, _ := report.Repository(b.shownName()); other == name {
			of = b
		}
	}
	return of
}

// stays says what a report could not change. Group is the one that the host is in now.
func (r *Result) stays(a *Asset, h *Handed, group string, onWazuh bool) {
	if h.Group != "" && h.Group != group {
		r.Group = group
	}
	var what []string
	if r.Group != "" {
		what = append(what, "the group "+group)
	}
	if c := a.Counts; c != nil {
		for _, x := range []struct{ name, was, now string }{{"the name", c.Name, a.Name}, {"the address", c.Address, a.Address}, {"the operating system", c.OS, a.OS}} {
			if x.was != x.now && x.now != "" {
				what = append(what, strings.TrimSpace(x.name+" "+x.was))
			}
		}
	}
	if len(what) == 0 {
		return
	}
	why := "A token does not change what a host is that is there already. An administrator can, or an analyst while decisions need no approval"
	switch {
	case onWazuh:
		why = "Wazuh knows this host, so its group comes from there"
	case !h.Bound:
		why = "Another report about it says so"
	case !h.Script:
		why = "Decisions need approval here, so only an administrator changes what a host is that is there already"
	}
	r.Stays = "For decisions and owners it keeps " + strings.Join(what, ", ") + ". " + why
}

// speakers are the reports that say what a host is. When all others are gone, it is what it was shown as before.
func speakers(list []*Asset) (out []*Asset) {
	for _, a := range list {
		if !a.Silent {
			out = append(out, a)
		}
	}
	if out != nil {
		return out
	}
	first := *list[0]
	first.Counts = &Counts{Name: first.HostName, OS: first.HostOS}
	if first.HostName == "" {
		first.Counts.Name = first.Name
	}
	if first.HostOS == "" {
		first.Counts.OS = first.OS
	}
	if first.Group == "" {
		first.Group = first.HostGroup
	}
	return []*Asset{&first}
}

// allPackages are the options with which a scanner writes all packages into its report.
var allPackages = map[string]string{"Trivy": "--list-all-pkgs", "OSV-Scanner": "--all-packages"}

// unproven says how many findings stay because they are too important to leave without a list that shows a repair. A script
// reads the answer, and nobody else sees that the word of its sender was not enough.
func (r *Result) unproven(a *Asset) {
	n := 0
	for _, l := range a.Lost {
		if l.Why == triage.WhyNoPackages {
			n++
		}
	}
	if n == 0 || a.View == nil || !a.View.Whole {
		return
	}
	text := fmt.Sprintf("%d critical, known exploited or unrated findings stay open", n)
	if n == 1 {
		text = "1 critical, known exploited or unrated finding stays open"
	}
	text += ": the report has no list of all packages, so nothing proves a fix"
	if option := allPackages[a.Scanner]; option != "" {
		text += ". " + a.Scanner + " names all packages with " + option
	}
	if r.Stays != "" {
		text = r.Stays + ". " + text
	}
	r.Stays = text
}
