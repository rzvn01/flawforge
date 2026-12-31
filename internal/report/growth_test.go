package report

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/testrace"
)

// Thousands of reports about one image in a file are put together, each with other builds.
func TestManyReportsOfOneImage(t *testing.T) {
	for _, later := range []bool{false, true} {
		var text strings.Builder
		const n = 5000
		for k := range n {
			at, results := "", `[{"Class":"os-pkgs","Type":"debian"}]`
			if later {
				at, results = fmt.Sprintf(`"CreatedAt":%q,`, time.Date(2026, 12, 1, 0, 0, k, 0, time.UTC).Format(time.RFC3339)), "[]"
			}
			fmt.Fprintf(&text, `,{"SchemaVersion":2,%s"ArtifactName":"shop:1","ArtifactType":"container_image","Metadata":{"RepoTags":["shop:1"],"RepoDigests":["shop@sha256:0","shop@sha256:%d","shop@sha256:x%d"]},"Results":%s}`, at, k+1, k+1, results)
		}
		began := time.Now()
		list, err := Parse(strings.NewReader("["+text.String()[1:]+"]"), 1<<30)
		if err != nil || len(list) != 1 || len(list[0].Asset.Builds) != 2*n+1 {
			t.Fatal(len(list), err)
		}
		builds := list[0].Asset.Builds
		first, last := "@sha256:1", fmt.Sprint("@sha256:x", n)
		if later {
			first, last = fmt.Sprint("@sha256:", n), "@sha256:x1" // the newest one comes first
		}
		if builds[0] != "@sha256:0" || builds[1] != first || builds[2*n] != last {
			t.Error(builds[:3], builds[2*n])
		}
		if took := time.Since(began); took > testrace.Time(time.Minute) {
			t.Error("it takes", took)
		}
	}
}

// Reports that are put together leave the lists of the others alone.
func TestUniteLeavesTheOthersAlone(t *testing.T) {
	of := func(n string) *Report {
		return &Report{Asset: Asset{Kind: "image", Name: "a", Builds: append(make([]string, 0, 9), "b"+n)}, Ignored: append(make([]string, 0, 9), "i"+n),
			Packages: &Packages{Versions: map[string][]string{"p": append(make([]string, 0, 9), n)}, Kinds: append(make([]string, 0, 9), "k"+n), Except: append(make([]string, 0, 9), "e"+n)}}
	}
	one, two, three := of("1"), of("2"), of("3")
	for range 2 {
		out := *one
		out.Unite(two)
		out.Unite(three)
		if got := fmt.Sprint(out.Asset.Builds, out.Ignored, out.Packages.Versions, out.Packages.Kinds, out.Packages.Except); got != "[b1 b2 b3] [i1 i2 i3] map[p:[1 2 3]] [k1 k2 k3] [e1 e2 e3]" {
			t.Error(got)
		}
	}
	for n, r := range []*Report{one, two, three} {
		if x := fmt.Sprint(n + 1); !slices.Equal(r.Packages.Versions["p"], []string{x}) || fmt.Sprint(r.Asset.Builds, r.Ignored, r.Packages.Kinds, r.Packages.Except) != "[b"+x+"] [i"+x+"] [k"+x+"] [e"+x+"]" {
			t.Errorf("%+v %+v", r, r.Packages)
		}
	}
}

// A file can have thousands of entries about one host, and each of them can say something else about how it looked.
func TestManyLooksAtOneHost(t *testing.T) {
	b, began := newBuilder(), time.Now()
	const n = 20_000
	for k := range n {
		e, err := b.start("nessus")
		if err != nil {
			t.Fatal(err)
		}
		e.Asset, e.Method = Asset{Kind: "host", Name: "h", Address: "10.0.0.1"}, fmt.Sprintf("task %05d", n-k)
		if e.Look.Limited = "less"; k == 1 {
			e.Look.Limited = "no rights"
		}
		for i := range 20 {
			e.Look.Machine = append(e.Look.Machine, fmt.Sprintf("mac:%08d", k*20+i))
		}
		if err := b.place(e); err != nil {
			t.Fatal(err)
		}
	}
	list := b.reports()
	r := &list[0]
	if len(list) != 1 || len(r.Look.Machine) != 20*n || r.Look.Machine[0] != "mac:00000000" || !strings.HasPrefix(r.Method, "task 00001 + task 00002 + ") || !strings.HasPrefix(r.Look.Limited, "less; no rights; less") {
		t.Errorf("%d reports, %d IDs, %.60s, %.60s", len(list), len(r.Look.Machine), r.Method, r.Look.Limited)
	}
	if took := time.Since(began); took > testrace.Time(time.Minute) {
		t.Error("it takes", took)
	}
}
