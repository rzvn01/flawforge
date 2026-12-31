package scan

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The fixes of the demo have a made-up proof. Only DemoChanges and DemoFixes write one, and the server calls these only
// from demoInventory, which it runs only when the mode is not "live". Whoever adds another way to them has to say here why
// it cannot reach the findings of somebody.
func TestMadeUpProofsAreOnlyInTheDemo(t *testing.T) {
	root := filepath.Join("..", "..")
	uses := map[string][]string{}
	names := []string{"demoProof(", "DemoChanges(", "DemoFixes(", "demoInventory("}
	var jobs string
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel, text := filepath.ToSlash(rel), strings.ReplaceAll(string(data), "\r\n", "\n")
		if rel == "internal/server/jobs.go" {
			jobs = text
		}
		for _, line := range strings.Split(text, "\n") {
			if strings.HasPrefix(line, "func ") || strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			for _, name := range names {
				if strings.Contains(line, name) && !slices.Contains(uses[name], rel) {
					uses[name] = append(uses[name], rel)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string][]string{"demoProof(": {"internal/scan/demo.go", "internal/scan/demopast.go"}, "DemoChanges(": {"internal/server/demo.go"},
		"DemoFixes(": {"internal/server/demo.go"}, "demoInventory(": {"internal/server/jobs.go"}} {
		if slices.Sort(uses[name]); !slices.Equal(uses[name], want) {
			t.Errorf("%s is used in %v, want only %v", name, uses[name], want)
		}
	}
	if !strings.Contains(jobs, "\tif !s.cfg.Live {\n\t\treturn s.demoInventory(ctx)\n\t}\n") || strings.Count(jobs, "demoInventory(") != 1 {
		t.Error("demoInventory does not stand only behind the mode that is not live")
	}
}
