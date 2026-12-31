package assets

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// folder is a path instead of the name of something.
var folder = regexp.MustCompile(`^(\.{1,2}([/\\].*)?|[/\\].*|[A-Za-z]:[/\\].*)$`)

// suspicious is how many findings of one sort have to be gone together.
const suspicious = 20

const byLevel, byFix = "severity", "fix"

// mayFilter says how a scanner may have been told to leave findings out. One from the network says that itself.
func mayFilter(scanner, sort string) string {
	option := map[string]string{"Trivy " + byLevel: "--severity", "Trivy " + byFix: "--ignore-unfixed", "Grype " + byFix: "--only-fixed", "Vuls " + byLevel: "-cvss-over", "Vuls " + byFix: "-ignore-unfixed"}[scanner+" "+sort]
	return scanner + " may have run with " + cmp.Or(option, "a filter")
}

// filtered tells why a report looks as if it was made with a filter such as --severity or --ignore-unfixed of Trivy, which
// leave no trace in the file: all findings of a sort are gone at once, and hardly any other. An update takes some of all sorts. Once
// there is a doubt, it stays until such findings are back.
func (c *Change) filtered(old, now *Asset) (doubt, text string) {
	if now.Scanner == scannerNames["osv-scanner"] {
		return "", c.unread(old, now)
	}
	if FromNetwork(now.Scanner) {
		return
	}
	flaws := c.set.book.all()
	before, after := marks(flaws, old), marks(flaws, now)
	const add = "Upload all of them, or add ?complete=yes if they are really gone"
	if len(after) == 0 {
		if len(before) > 0 && (old.Doubt != "" || len(before) >= suspicious) {
			return cmp.Or(old.Doubt, byLevel), fmt.Sprintf("It has no finding at all, the report before had %d. %s. "+add, len(before), mayFilter(now.Scanner, byLevel))
		}
		return
	}
	fixable := func(a *Asset) map[string]bool {
		out := map[string]bool{}
		for _, h := range a.hits {
			out[flaws[h.Flaw].CVE] = out[flaws[h.Flaw].CVE] || flaws[h.Flaw].Fixed != ""
		}
		return out
	}
	// gone tells how many findings of a sort there were, when none is left and four of five others are.
	gone := func(doubt string, sort func(cve string, m mark) bool) int {
		missing, others, still := 0, 0, 0
		for cve, m := range before {
			if sort(cve, m) {
				missing++
				continue
			}
			others++
			if _, ok := after[cve]; ok {
				still++
			}
		}
		if old.Doubt == doubt || missing >= suspicious && others > 0 && still*5 >= others*4 {
			return missing
		}
		return 0
	}
	lowest := uint16(len(triage.Levels))
	for _, m := range after {
		lowest = min(lowest, m.code>>7)
	}
	lower := func(_ string, m mark) bool { return m.code>>7 < lowest }
	if n := gone(byLevel, lower); n > 0 {
		return byLevel, fmt.Sprintf("It has nothing below %s, the report before had %d such findings. %s. "+add, triage.Levels[lowest], n, mayFilter(now.Scanner, byLevel))
	}
	had, has, unfixed := fixable(old), fixable(now), false
	for _, fix := range has {
		unfixed = unfixed || !fix
	}
	if n := gone(byFix, func(cve string, _ mark) bool { return !had[cve] }); n > 0 && !unfixed {
		return byFix, fmt.Sprintf("It has nothing without a fix, the report before had %d such findings. %s. "+add, n, mayFilter(now.Scanner, byFix))
	}
	return
}

// unread tells why what is missing in a report of OSV-Scanner stays: without a network, or when it cannot read a lock
// file, it writes the same kind of file as after a complete scan.
func (c *Change) unread(old, now *Asset) string {
	flaws, missing := c.set.book.all(), 0
	after := marks(flaws, now)
	for cve := range marks(flaws, old) {
		if _, ok := after[cve]; !ok {
			missing++
		}
	}
	if missing == 0 {
		return ""
	}
	return fmt.Sprintf("OSV-Scanner does not say in the file whether it could read everything, and %d findings of the report before are missing. Add ?complete=yes if it showed no error", missing)
}

// asks is the same for a report that FlawForge fetched. It names the sorts that are gone all at once, without those that
// the connection surely looks for: its other reports show them, or an administrator has said so. A question that was open
// stays open.
func (c *Change) asks(old, now *Asset, sure report.Sorts) (asks report.Sorts, text string) {
	if FromNetwork(now.Scanner) {
		return 0, ""
	}
	flaws := c.set.book.all()
	before, after := marks(flaws, old), marks(flaws, now)
	fixable := map[string]bool{}
	unfixed := false // whether the report has one without a fix
	for _, a := range []*Asset{old, now} {
		for _, h := range a.hits {
			f := &flaws[h.Flaw]
			fixable[f.CVE] = fixable[f.CVE] || f.Fixed != ""
			unfixed = unfixed || a == now && f.Fixed == ""
		}
	}
	lowest := uint16(len(triage.Levels))
	for _, m := range after {
		lowest = min(lowest, m.code>>7)
	}
	total := 0
	// look asks about the sorts of the findings that are missing, when that is nearly all that is missing.
	look := func(sort func(cve string, m mark) report.Sorts) {
		var sorts report.Sorts
		missing, others, still, unknown := 0, 0, 0, 0
		for cve, m := range before {
			if s := sort(cve, m); s != 0 {
				if missing++; s == report.Severity(0) {
					unknown++
				}
				sorts |= s
				continue
			}
			others++
			if _, ok := after[cve]; ok {
				still++
			}
		}
		if unknown < suspicious && sorts != report.Severity(0) {
			sorts &^= report.Severity(0) // a few of them can go any day
		}
		if old.Asks&sorts != 0 || missing >= suspicious && (len(after) == 0 || others > 0 && still*5 >= others*4) {
			asks |= sorts
			total = max(total, missing)
		}
	}
	look(func(_ string, m mark) report.Sorts {
		if m.code>>7 < lowest {
			return report.Severity(int(m.code >> 7))
		}
		return 0
	})
	if !unfixed {
		look(func(cve string, _ mark) report.Sorts {
			if !fixable[cve] {
				return report.WithoutFix
			}
			return 0
		})
		if len(after) == 0 && asks != 0 && slices.ContainsFunc(slices.Collect(maps.Keys(before)), func(cve string) bool { return !fixable[cve] }) {
			asks |= report.WithoutFix
		}
	}
	if asks &^= sure; asks == 0 {
		return 0, ""
	}
	return asks, fmt.Sprintf("It has no findings %s any more, and nothing shows yet that the scanner looked for them. %d are kept", asks.Say(), total)
}
