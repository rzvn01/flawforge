package web

import (
	"cmp"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const goLicenses = "licenses/go.txt"

// The image has the licence of every Go module that is in the program, and that of Go. When this fails after a change of
// go.mod, run it once with WRITE=1.
func TestLicencesOfTheGoModules(t *testing.T) {
	ask := func(args ...string) string {
		c := exec.Command("go", args...)
		c.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
		out, err := c.Output()
		if err != nil {
			t.Fatal(args, err)
		}
		return strings.TrimSpace(string(out))
	}
	parts := []string{"Go\t\t" + ask("env", "GOROOT")} // without its version, which changes with every correction
	parts = append(parts, strings.Split(ask("list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{end}}{{end}}", "../cmd/flawforge"), "\n")...)
	slices.SortStableFunc(parts[1:], cmp.Compare[string])
	isLicence := regexp.MustCompile(`(?i)^(licen[cs]e|notice|copying)`)
	var texts []string
	for _, part := range slices.Compact(parts) {
		f := strings.Split(part, "\t")
		if len(f) != 3 {
			continue // a package of Go itself
		}
		found := false
		files, err := os.ReadDir(f[2])
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			// The logo of one module has a licence of its own, and the program has no logo.
			if file.IsDir() || !isLicence.MatchString(file.Name()) || strings.Contains(file.Name(), "LOGO") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(f[2], file.Name()))
			if err != nil {
				t.Fatal(err)
			}
			found = true
			head := strings.TrimSpace(f[0]+" "+f[1]) + ", " + file.Name()
			texts = append(texts, head+"\n\n"+strings.TrimSpace(strings.ReplaceAll(string(data), "\r\n", "\n"))+"\n")
		}
		if !found {
			t.Error(f[0], "has no licence text")
		}
	}
	want := strings.Join(texts, "\n"+strings.Repeat("-", 80)+"\n\n")
	if os.Getenv("WRITE") != "" {
		if err := os.WriteFile(goLicenses, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	have, _ := os.ReadFile(goLicenses)
	if strings.ReplaceAll(string(have), "\r\n", "\n") != want {
		t.Error(goLicenses, "does not fit go.mod. Run this test once with WRITE=1")
	}
}
