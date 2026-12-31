package assets

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
)

// Grype 0.124.0 wrote these files about python:3.11.0-slim-bullseye and the same line of tags on 24 December 2026. They have the
// critical findings only. It lists the packages, but leaves out without a word those whose version it cannot read. So one that is
// missing proves nothing: libexpat1 is really not in the new image, and in the second case python is still there.
func TestMissingInAFileOfGrype(t *testing.T) {
	read := func(name string, without ...string) string {
		data, err := os.ReadFile("testdata/grype/" + name + ".cdx.json")
		if err != nil {
			t.Fatal(err)
		}
		var file map[string]any
		if err := json.Unmarshal(data, &file); err != nil {
			t.Fatal(err)
		}
		file["components"] = slices.DeleteFunc(file["components"].([]any), func(c any) bool {
			name, _ := c.(map[string]any)["name"].(string)
			return slices.Contains(without, name)
		})
		data, _ = json.Marshal(file)
		return string(data)
	}
	for _, c := range []struct {
		without []string
		open    string
	}{{nil, "CVE-2024-45491"}, {[]string{"python"}, "CVE-2025-4517"}, {[]string{"libssl1.1", "openssl"}, "CVE-2024-5535"}} {
		b := newBench(t)
		for _, text := range []string{read("debian-old"), read("debian-new", c.without...)} {
			h := b.handed()
			h.Name = "web:1"
			if _, err := b.try(parsed(t, text), h); err != nil {
				t.Fatal(err)
			}
		}
		if b.set.all[0].Lost[c.open] == nil {
			t.Errorf("without %v: %s is not open", c.without, c.open)
		}
		for _, x := range b.last.Fixed {
			if x.CVE == c.open {
				t.Errorf("without %v: %s is fixed", c.without, x.CVE)
			}
		}
	}
}
