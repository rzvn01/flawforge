package config

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// .gitignore names what the project leaves in a working copy: programs, data and keys. What somebody works with is not a
// matter of the project, so no line names an editor or another tool. Such a tool keeps its folder hidden, and hidden
// folders are ignored as a whole.
func TestIgnoreFileNamesNoLocalTool(t *testing.T) {
	file, err := os.ReadFile("../../.gitignore")
	if err != nil {
		t.Fatal(err)
	}
	ours := []string{"/flawforge", "*.exe", "node_modules/", "*.sqlite*", "*.log", ".env*", "*.pem", "*.key", "coverage/", "/*.png", "*.tgz", "*.crt", "*.pfx", "*.kubeconfig", "values-private.yaml", ".*/", "!/.github/"}
	rules := "\n"
	for n, line := range strings.Split(strings.ReplaceAll(string(file), "\r", ""), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !slices.Contains(ours, line) {
			t.Errorf(".gitignore line %d: %q is not in the list of this test. Add it there if the project itself writes it; the hidden folder of a tool is ignored already and is not named", n+1, line)
		}
		rules += line + "\n"
	}
	// The last rule that fits a folder decides, so the folder of the project comes after the rule for all hidden ones.
	if hidden := strings.LastIndex(rules, "\n.*/\n"); hidden < 0 || strings.LastIndex(rules, "\n!/.github/\n") < hidden {
		t.Error(".gitignore does not ignore hidden folders, or it ignores .github with them")
	}
}
