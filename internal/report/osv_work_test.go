package report

import (
	"fmt"
	"math/rand"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// A source of OSV-Scanner has nothing to do with the places of those before it. What it takes is counted in pieces of memory.
func TestOSVSourcesWithoutPackages(t *testing.T) {
	const sources = 3000
	taken := func(places int) uint64 {
		var text strings.Builder
		text.WriteString(`{"results":[`)
		for i := range places {
			fmt.Fprintf(&text, `{"source":{"type":"l"},"packages":[{"package":{"name":"a%d","version":"1","ecosystem":"e%d"}}]},`, i, i)
		}
		first := text.String()
		more := strings.TrimSuffix(strings.Repeat(`{"source":{"path":"x","type":"l"}},`, sources), ",")
		count := func(file string) uint64 {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			if _, err := parse(file); err != nil {
				t.Fatal(err)
			}
			runtime.ReadMemStats(&after)
			return after.Mallocs - before.Mallocs
		}
		return count(first+more+"]}") - count(strings.TrimSuffix(first, ",")+"]}")
	}
	if few, many := taken(1), taken(1500); many > 2*few {
		t.Errorf("%d sources take %d pieces of memory after one place and %d after 1,500", sources, few, many)
	}
}

// Each place has the path of its own source, wherever that stands in the file.
func TestOSVPlacesOfSources(t *testing.T) {
	random := rand.New(rand.NewSource(2))
	for range 300 {
		var sources, want []string
		for n := range 1 + random.Intn(6) {
			path := []string{"", "a/lock", "b/lock", "c 1 ?"}[random.Intn(4)]
			var packages []string
			kinds := map[string]bool{}
			for k := range random.Intn(4) {
				kind := []string{"npm", "Go", "PyPI"}[random.Intn(3)]
				packages = append(packages, fmt.Sprintf(`{"package":{"name":"p%d-%d","version":"1","ecosystem":%q}}`, n, k, kind))
				if kinds[kind] {
					continue
				}
				if kinds[kind] = true; path == "" {
					want = append(want, strings.ToLower(kind)+fmt.Sprintf(" %d ", n)+NoPlace)
				} else {
					want = append(want, strings.ToLower(kind)+" "+path)
				}
			}
			source, list := fmt.Sprintf(`"source":{"path":%q,"type":"lockfile"}`, path), `"packages":[`+strings.Join(packages, ",")+`]`
			if random.Intn(2) == 0 {
				source, list = list, source
			}
			sources = append(sources, "{"+source+","+list+"}")
		}
		list, err := parse(`{"results":[` + strings.Join(sources, ",") + `],"experimental_config":{}}`)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		if p := list[0].Packages; p != nil {
			got = p.Kinds
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%v: got %q, want %q", sources, got, want)
		}
	}
}
