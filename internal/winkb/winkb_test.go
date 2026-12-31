package winkb

import (
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func sample(t *testing.T) []byte {
	t.Helper()
	content, err := os.ReadFile("testdata/month.json")
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// Only a build of Windows with the number of one update counts.
func TestParse(t *testing.T) {
	got, err := Parse(sample(t))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"10.0.19045.9001": "9000001", "10.0.19044.9001": "9000001", "10.0.26100.9002": "9000002", "10.0.22631.9007": ""}
	if !maps.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
	for _, bad := range []string{``, `[]`, `{}`, `{"Vulnerability":"x"}`, `{"Vulnerability":[{"Remediations":[{"Description":{"Value":7}}]}]}`, `{"Vulnerability":[`} {
		if got, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%q was read: %v", bad, got)
		}
	}
	var many strings.Builder
	many.WriteString(`{"Vulnerability":[{"Remediations":[`)
	for i := range mostBuilds + 1 {
		fmt.Fprintf(&many, `{"Description":{"Value":"9000001"},"Type":2,"FixedBuild":"10.0.19045.%d"},`, i)
	}
	many.WriteString(`{}]}]}`)
	if _, err := Parse([]byte(many.String())); err != errTooLarge {
		t.Errorf("a document with too many builds: %v", err)
	}
}

// What the list does not have is not known, and never the update of another build.
func TestUpdate(t *testing.T) {
	builds, _ := Parse(sample(t))
	builds["10.0.19045.9010"] = "KB1<b>" // a stored list is not trusted either
	for version, want := range map[string]string{
		"10.0.19045.9001": "9000001 true", "10.0.19045.9000": " true", "10.0.19045.9002": " true", "10.0.22631.9007": " true", "10.0.19045.9010": " true",
		"10.0.19045": " false", "6.3.9600.9005": " false", "0:1.2.3-4": " false", "": " false", "10.0.19045.9001 ": " false",
	} {
		if kb, windows := Update(builds, version); fmt.Sprint(kb, " ", windows) != want {
			t.Errorf("%q: %q %v", version, kb, windows)
		}
	}
	if kb, windows := Update(nil, "10.0.19045.9001"); kb != "" || !windows {
		t.Errorf("without a list: %q %v", kb, windows)
	}
}

// A round reads the months that are missing, a few at a time, and keeps what it has when one fails.
func TestLoad(t *testing.T) {
	var asked []string
	fail := ""
	x := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
		asked = append(asked, id)
		switch {
		case r.Header.Get("Accept") != "application/json":
			http.Error(w, "<xml/>", http.StatusNotAcceptable)
		case id == "2031-Mar" || id == fail:
			http.NotFound(w, r)
		case id == "2031-Feb":
			w.Write(sample(t))
		default:
			fmt.Fprintf(w, `{"Vulnerability":[{"Remediations":[{"Description":{"Value":"8000001"},"Type":2,"FixedBuild":"10.0.19045.9001"},{"Description":{"Value":"8000002"},"Type":2,"FixedBuild":"10.0.17763.%d"}]}]}`, len(asked))
		}
	}))
	defer x.Close()
	now := time.Date(2031, 3, 5, 0, 0, 0, 0, time.UTC)
	first, err := Load(t.Context(), x.Client(), x.URL+"/cvrf/", nil, now)
	if err != nil || len(asked) != perRound || asked[0] != "2031-Mar" || asked[1] != "2031-Feb" || asked[2] != "2031-Jan" || len(first.Months) != perRound-1 || slices.Contains(first.Months, "2031-Mar") {
		t.Fatalf("first round: %v, asked %v, has %v", err, asked, first)
	}
	// Two documents name different updates for one build: it stays without.
	if kb, _ := Update(first.Builds, "10.0.19045.9001"); kb != "" {
		t.Errorf("one build with two updates got %q", kb)
	}
	if kb, _ := Update(first.Builds, "10.0.26100.9002"); kb != "9000002" {
		t.Errorf("got %q", kb)
	}
	asked = nil
	second, err := Load(t.Context(), x.Client(), x.URL+"/cvrf", first, now)
	if err != nil || len(asked) != perRound || asked[1] != "2031-Feb" || asked[2] != "2030-Mar" || len(second.Months) != 2*perRound-3 || len(first.Months) != perRound-1 {
		t.Fatalf("second round: %v, asked %v, has %v", err, asked, second.Months)
	}
	// A month that is missing is said, the others are read; a server that fails stops the round with what was read.
	asked, fail = nil, "2029-Mar"
	third, err := Load(t.Context(), x.Client(), x.URL+"/cvrf", second, now)
	if err == nil || !strings.Contains(err.Error(), "2029-Mar") || slices.Contains(third.Months, "2029-Mar") || len(third.Months) <= len(second.Months) {
		t.Fatalf("third round: %v, has %v", err, third.Months)
	}
	x.Close()
	last, err := Load(t.Context(), x.Client(), x.URL+"/cvrf", third, now)
	if err == nil || !maps.Equal(last.Builds, third.Builds) || !slices.Equal(last.Months, third.Months) {
		t.Fatalf("without a server: %v", err)
	}
}
