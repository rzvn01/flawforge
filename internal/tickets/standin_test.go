package tickets

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// A ticket system that nobody has tried against the real product says so on the page, in its instructions and in the
// README. When somebody has tried one, it leaves this list and all three places.
func TestTriedAgainstAStandInOnly(t *testing.T) {
	untried := []string{"jira-cloud", "jira", "github", "gitlab", "azure-devops", "servicenow", "gitea", "forgejo", "youtrack"}
	// said has the lines of a file with these words.
	said := func(name, words string) string {
		data, err := os.ReadFile("../../" + name)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(slices.DeleteFunc(strings.Split(string(data), "\n"), func(l string) bool { return !strings.Contains(l, words) }), "\n")
	}
	readme, settings := said("README.md", "- The same applies to tickets in "), said("docs/settings.md", "ried against a stand-in only")
	for _, k := range kinds {
		is := slices.Contains(untried, k.ID)
		if strings.HasSuffix(k.About, standIn) != is {
			t.Errorf("%s says %q", k.ID, k.About)
		}
		if is && !strings.Contains(readme, k.Title) {
			t.Error("README.md does not say it of", k.Title)
		}
		if is && !strings.Contains(settings, "**`"+k.ID+"`**") {
			t.Error("docs/settings.md does not say it of", k.Title)
		}
	}
}
