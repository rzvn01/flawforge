package connect

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// A connector that nobody has tried against the real product says so on the page, in its instructions, in the list of
// connectors and in the README. When somebody has tried one, it leaves this list and all four places.
func TestTriedAgainstAStandInOnly(t *testing.T) {
	untried := map[string]string{"nessus": "Nessus", "tenable": "Tenable", "defender": "Microsoft Defender", "insightvm": "InsightVM", "qualys": "Qualys", "dependabot": "Dependabot", "aws-inspector": "AWS Inspector", "fleet": "Fleet", "crowdstrike": "CrowdStrike"}
	read := func(name string) string {
		data, err := os.ReadFile("../../" + name)
		ok(t, err)
		return string(data)
	}
	readme, notes, settings := read("README.md"), read("docs/technical.md"), read("docs/settings.md")
	line := func(text string, all ...string) bool {
		return slices.ContainsFunc(strings.Split(text, "\n"), func(l string) bool {
			return !slices.ContainsFunc(all, func(s string) bool { return !strings.Contains(l, s) })
		})
	}
	for _, k := range Kinds {
		name, is := untried[k.ID]
		if strings.HasSuffix(k.About, standIn) != is {
			t.Errorf("%s says %q", k.ID, k.About)
		}
		if is && !line(readme, name, "tested against simulated servers only, not against the real product") {
			t.Error("README.md does not say it of", name)
		}
		if is && !line(notes, "| "+k.Title+" |", "| Only a stand-in |") {
			t.Error("docs/technical.md does not say it of", name)
		}
		if is && !line(settings, "`kind: "+k.ID+"`", "tried against a stand-in only") {
			t.Error("docs/settings.md does not say it of", name)
		}
	}
}
