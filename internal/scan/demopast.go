package scan

import (
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// DemoDays is how far the figures of the demo go back: far enough to compare the last whole month with the one before.
const DemoDays = 66

// GoneHost is a host of the demo that was removed some days ago.
type GoneHost struct {
	Host     triage.Host
	Ago      int
	Findings [5]int
}

var DemoGone = []GoneHost{
	{triage.Host{ID: "demo-y1", Name: "WS-0147", Group: "Workstations"}, 19, [5]int{0, 11, 38, 21, 3}},
	{triage.Host{ID: "demo-y2", Name: "DB-0150", Group: "Database servers"}, 41, [5]int{0, 9, 31, 17, 4}},
}

// DemoJoined tells how many days ago a host of the demo joined.
func DemoJoined(h *triage.Host) int {
	if strings.HasPrefix(h.ID, "demo-x") {
		return 4 + 3*int(h.ID[len(h.ID)-1]-'0')
	}
	return DemoDays
}

// DemoFixes makes up the fixes that lead from the figures of the past to those of today: what was there before and what
// is new, without what is there now. Changes are those of DemoChanges, which count too.
func DemoFixes(inv *triage.Inventory, now time.Time, limits triage.Deadlines, changes []*DayChanges) []*DayChanges {
	if inv.Count() > 50000 {
		return nil // a fleet for measurements
	}
	today, feeds := int(now.Unix()/86400), DemoFeeds(inv, now)
	var figures [DemoDays + 1][]int // by days ago
	var need [DemoDays + 1][5]int   // how many findings must go on that day
	severities := make([]int, 5)
	for p, code := range inv.Code {
		severities[code>>7]++
		if ago := today - int(inv.Seen[p]); ago <= DemoDays {
			need[max(0, ago)][code>>7]++
		}
	}
	figures[0] = severities
	for ago := 1; ago <= DemoDays; ago++ {
		figures[ago] = DemoPast(severities, ago)
		for level := range severities {
			need[ago-1][level] += figures[ago][level] - figures[ago-1][level]
		}
	}
	for _, g := range DemoGone {
		for level, n := range g.Findings {
			need[g.Ago][level] -= n
		}
	}
	taken := map[[2]string]bool{}
	for _, d := range changes {
		on, _ := time.Parse(time.DateOnly, d.Day)
		ago := today - int(on.Unix()/86400)
		for _, c := range d.Rows {
			taken[[2]string{c.CVE, c.Host}] = true
			if d.Kind != "fixed" {
				if ago <= DemoDays {
					need[ago][c.Severity]++
				}
				continue
			}
			if ago <= DemoDays {
				need[ago][c.Severity]--
			}
			if found := ago + c.Days; found <= DemoDays {
				need[found][c.Severity]++
			}
		}
	}

	byPackage := map[string][]int{}
	for i := range inv.CVEs {
		byPackage[inv.CVEs[i].Pkg] = append(byPackage[inv.CVEs[i].Pkg], i)
	}
	// Most critical findings go with one large update, first of one package and then of another.
	large := func(ago int) string {
		if ago < 35 {
			return "Chromium"
		}
		return "OpenSSL"
	}
	random := dice(71)
	pick := func(level, ago int) (cve *triage.CVE, h *triage.Host) {
		for range 200 {
			i, n := random.below(len(inv.CVEs)), random.below(len(inv.Hosts))
			if level == 4 && random.roll() < 0.75 {
				of := byPackage[large(ago)]
				i = of[random.below(len(of))]
				n = n - n%2 // every other host has it
			}
			cve, h = &inv.CVEs[i], &inv.Hosts[n]
			key := [2]string{cve.ID, h.ID}
			if !strings.HasPrefix(h.ID, "demo-x") && !taken[key] && fits(cve.Pkg, h.OS) && inv.Finding(i, n) < 0 {
				taken[key] = true
				return
			}
		}
		return nil, nil
	}
	var out []*DayChanges
	for ago := range DemoDays {
		d := &DayChanges{Day: isoDay(now.Add(-time.Duration(ago) * day)), Kind: "fixed"}
		for level := range severities {
			left := need[ago][level]
			if left < 0 {
				need[ago+1][level] += left // more came than went: some of the day before stay
				continue
			}
			for range left {
				cve, h := pick(level, ago)
				if cve == nil {
					break
				}
				c := triage.Change{CVE: cve.ID, Host: h.ID, Name: h.Name, Group: h.Group, Severity: level, Pkg: cve.Pkg, Days: 1 + int((0.3+random.roll())*float64(limits.Days[level]))}
				c.Proof = demoProof(d.Day)
				if _, exploited := feeds.KEV[cve.ID]; c.Days <= limits.Allowed(level, exploited, false) {
					c.OnTime = 1
				}
				if found := ago + c.Days; found <= DemoDays {
					need[found][level]++
				}
				d.Rows = append(d.Rows, c)
			}
		}
		out = append(out, d)
	}
	return slices.DeleteFunc(out, func(d *DayChanges) bool { return len(d.Rows) == 0 })
}
