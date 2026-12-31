package triage

import (
	"slices"
	"testing"
	"time"
)

// A host has a new Windows, and what was found in the old one is not reported any more. Only a limit shows that it is repaired:
// one for the new line, or one for the line that gets the same updates.
func TestTheNextWindows(t *testing.T) {
	const pro, server = "Microsoft Windows 11 Pro ", "Microsoft Windows Server 2025 Standard "
	const limit = "Package less than 10.0.26100.7000"
	for _, c := range []struct {
		what, os, name, text, others string
		open                         string // the limit with which a host of the new line still has it
		want                         Verdict
	}{
		{"above the limit", pro + "10.0.26200.7100", pro + "10.0.26100.6000", limit, "", "", Gone},
		{"the pair before", pro + "10.0.22631.3300", pro + "10.0.22621.3000", "Package less than 10.0.22621.3200", "", "", Gone},
		{"below it", pro + "10.0.26200.6900", pro + "10.0.26100.6000", limit, "", "", There},
		{"exactly there", pro + "10.0.26200.7000", pro + "10.0.26100.6000", limit, "", "", Unsure},
		{"above one limit of two", pro + "10.0.26200.7100", pro + "10.0.26100.6000", limit, "Package less than 10.0.26100.7200", "", There},
		{"the old line has it with the same number", pro + "10.0.26200.7100", pro + "10.0.26100.7100", limit, "", "", There},
		{"the old line has it with a higher number", pro + "10.0.26200.7100", pro + "10.0.26100.7150", limit, "", "", There},
		{"the new line has a limit of its own", pro + "10.0.26200.7100", pro + "10.0.26100.6000", limit, "", "Package less than 10.0.26200.7500", There},
		{"and has reached it", pro + "10.0.26200.7500", pro + "10.0.26100.6000", limit, "", "Package less than 10.0.26200.7500", Gone},
		{"no limit", pro + "10.0.26200.7100", pro + "10.0.26100.6000", "Package default status", "", "", Unsure},
		{"the last number is missing", pro + "10.0.26200", pro + "10.0.26100.6000", limit, "", "", Unsure},
		{"the limit of the server is another one", pro + "10.0.26200.33000", server + "10.0.26100.32000", "Package less than 10.0.26100.32900", "", "", Unsure},
		{"a server in such a line", server + "10.0.26200.33000", server + "10.0.26100.32000", "Package less than 10.0.26100.32900", "", "", Unsure},
		{"a step back", pro + "10.0.26100.7100", pro + "10.0.26200.6000", "Package less than 10.0.26200.7000", "", "", Unsure},
		{"two lines further", pro + "10.0.26100.7100", pro + "10.0.22631.3000", "Package less than 10.0.22631.3200", "", "", Unsure},
		{"from Windows 10", pro + "10.0.26200.7100", "Microsoft Windows 10 Pro 10.0.19045.3996", "Package less than 10.0.19045.5000", "", "", Unsure},
		{"within Windows 10", "Microsoft Windows 10 Pro 10.0.19045.5100", "Microsoft Windows 10 Pro 10.0.19044.3996", "Package less than 10.0.19044.5000", "", "", Unsure},
	} {
		b := NewBuilder()
		if err := b.AddHost(&Host{ID: "1@a", Name: "a", OS: c.os, Agent: &Agent{Status: "active"}}); err != nil {
			t.Fatal(err)
		}
		if c.open != "" {
			add(t, b, Host{ID: "2@b", Name: "b", OS: pro + "10.0.26200.6100"}, Record{CVE: "X", Package: pro + "10.0.26200.6100", Condition: c.open})
		}
		p := &Pending{Change: Change{CVE: "X", Host: "1@a"}, Family: "Microsoft Windows 11 Pro", Programs: []Program{{Name: c.name, Condition: c.text, Others: c.others, System: true}}}
		StillThere(slices.Values([]*Pending{p}), b.Finish(time.Now()), func([]string, []string) map[string]map[string][]string {
			return map[string]map[string][]string{"1": {}}
		}, func(_ *Pending, v Verdict, left Left) {
			if v != c.want {
				t.Errorf("%s: verdict %d (%+v), want %d", c.what, v, left, c.want)
			}
		})
	}
}
