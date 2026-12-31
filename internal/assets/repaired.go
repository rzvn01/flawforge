package assets

import (
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// FromNetwork tells whether a scanner looks for flaws and not for packages. It can say nothing more than that it has not
// found one again.
func FromNetwork(scanner string) bool {
	return scanner == "Greenbone" || scanner == "Nessus" || scanner == "InsightVM" || scanner == "Qualys"
}

// ProvesNothing tells whether nothing that is missing in the reports of a scanner can be a proof of a repair.
func ProvesNothing(scanner string) bool {
	return scanner == scannerNames["defender"] || scanner == scannerNames["insightvm"] || scanner == scannerNames["dependabot"] || scanner == scannerNames["fleet"] || scanner == scannerNames["crowdstrike"]
}

// changed tells whether an image or app is another one than in the report before, and if not, why.
func (a *Asset) changed(old *Asset) (why string, yes bool) {
	if a.Kind == Host || len(a.Builds) == 0 || len(old.Builds) == 0 || slices.Contains(a.Builds, report.NoBuild) || slices.Contains(old.Builds, report.NoBuild) {
		return triage.WhyUnproven, false
	}
	if a.Platform != "" && old.Platform != "" && a.Platform != old.Platform {
		return triage.WhyPlatform, false
	}
	// A digest in a registry says nothing about one of a configuration.
	of := func(list []string, kind string) (out []string) {
		for _, b := range list {
			if buildKind(b) == kind {
				out = append(out, b)
			}
		}
		return out
	}
	why = triage.WhyUnproven
	for _, kind := range []string{"@", "import", ""} {
		before, after := of(old.Builds, kind), of(a.Builds, kind)
		if len(before) == 0 || len(after) == 0 {
			continue
		}
		same := func(b string) bool { return slices.Contains(after, b) }
		if kind == "import" && !slices.ContainsFunc(before, same) {
			continue // the same package list can be handed in again and again
		}
		if len(a.From) > 0 && len(old.From) > 0 {
			// Several builds can run at the same time. It is a repair when one of them is gone.
			if slices.ContainsFunc(before, func(b string) bool { return !same(b) }) {
				yes = true
				continue
			}
		} else if !slices.ContainsFunc(before, same) {
			yes = true
			continue
		}
		return triage.WhySameBuild, false
	}
	return why, yes
}

func buildKind(b string) string {
	switch {
	case strings.HasPrefix(b, "@"):
		return "@"
	case strings.HasPrefix(b, "import "):
		return "import"
	}
	return ""
}
