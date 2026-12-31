package testrace

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every test that is shorter with the race detector is one of those that the workflow runs whole without it.
func TestShorterTestsRunWholeSomewhere(t *testing.T) {
	workflow, err := os.ReadFile("../../.github/workflows/build.yml")
	if err != nil {
		t.Fatal(err)
	}
	list := regexp.MustCompile(`(?m)^ +SHORTER: (\S+)\r?$`).FindSubmatch(workflow)
	if list == nil || strings.Count(string(workflow), `go test -timeout 15m -run "$SHORTER" ./internal/...`) != 1 {
		t.Fatal("the workflow does not run them whole")
	}
	named, used := strings.Split(string(list[1]), "|"), []string{}
	files, err := filepath.Glob("../*/*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	head := regexp.MustCompile(`^func (\w+)\(`)
	for _, file := range files {
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		in := ""
		for line := range strings.Lines(string(text)) {
			if m := head.FindStringSubmatch(line); m != nil {
				in = m[1]
			}
			if strings.Contains(line, "testrace.Some(") && !strings.Contains(file, "testrace_test") {
				used = append(used, in+"$")
			}
		}
	}
	slices.Sort(named)
	slices.Sort(used)
	if used = slices.Compact(used); !slices.Equal(named, used) {
		t.Errorf("the workflow names\n%s\nand these are shorter\n%s", strings.Join(named, "|"), strings.Join(used, "|"))
	}
}
