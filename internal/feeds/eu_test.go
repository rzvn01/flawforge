package feeds

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/config"
)

// The list as it was until November 2026 and as it is now: how something is exploited was a text and is a list.
const euList = `[
  {"cveID": "CVE-2026-1001", "euvdID": "EUVD-2026-1", "vendorProject": "Example", "product": "Gateway", "dateReported": "2026/12/02", "originSupplier": true, "shortDescription": "A flaw", "exploitationType": ["unknown"], "cwes": ["CWE-78"]},
  {"cveID": "CVE-2025-1002", "euvdID": "EUVD-2025-2", "vendorProject": "Example", "product": "Mail", "vulnerabilityName": "Example Mail injection", "dateReported": "2025/01/31", "exploitationType": ["APT", "Ransomware"]},
  {"cveID": "CVE-2024-1003", "euvdID": "EUVD-2024-3", "vendorProject": "Example", "product": "Files", "dateReported": "2024/07/01", "exploitationType": "ransomware"},
  {"cveID": "CVE-2024-1004", "vendorProject": "Example", "product": "Clock", "dateReported": "9999/01/01", "exploitationType": 7}
]`

func TestListOfTheEU(t *testing.T) {
	parts, err := ReadUpload([]byte(euList), "uploaded by Ada")
	if err != nil || len(parts) != 1 || parts[0].Kind != "eukev" || parts[0].Date != "2026-12-02" {
		t.Fatalf("%v %+v", err, parts)
	}
	want := map[string]app.Exploit{
		"CVE-2026-1001": {Added: "2026-12-02", Name: "Example Gateway"},
		"CVE-2025-1002": {Added: "2025-01-31", Name: "Example Mail injection", Ransomware: true},
		"CVE-2024-1003": {Added: "2024-07-01", Name: "Example Files", Ransomware: true},
		"CVE-2024-1004": {Name: "Example Clock"}, // a day in the future says nothing
	}
	if !reflect.DeepEqual(parts[0].Exploited, want) {
		t.Errorf("%+v", parts[0].Exploited)
	}
	// It comes back from the database as it was.
	raw, err := parts[0].MarshalJSON()
	again := &Part{}
	if err != nil || again.UnmarshalJSON(raw) != nil || !reflect.DeepEqual(again, parts[0]) {
		t.Errorf("%v %+v", err, again)
	}
	for name, text := range map[string]string{
		"nothing":        `[]`,
		"cut off":        euList[:len(euList)/2],
		"another form":   `[{"id":"CVE-2026-1001"},{"id":"CVE-2026-1002"}]`,
		"half unknown":   `[{"cveID":"CVE-2026-1001"},{"cve":"CVE-2026-1002"},{"cve":"CVE-2026-1003"}]`,
		"numbers":        `[1,2,3]`,
		"too many":       "[" + strings.Repeat("1,", mostExploited) + "1]",
		"null in a list": `[null]`,
	} {
		if _, err := ReadUpload([]byte(text), ""); err == nil {
			t.Errorf("%s was taken over", name)
		}
	}
}

func TestWhichListsCount(t *testing.T) {
	cisa := &Part{Kind: "kev", Exploited: map[string]app.Exploit{
		"CVE-2025-1002": {Added: "2025-02-03", Due: "2025-02-24", Name: "Named by CISA"}, "CVE-2020-1": {Added: "2021-11-03"}, "CVE-2024-1003": {Added: "2024-06-01"}}}
	eu, err := parseEU([]byte(euList))
	if err != nil {
		t.Fatal(err)
	}
	f := (&Feeds{}).Take([]*Part{cisa, eu})
	if got := f.Known(""); len(got) != 3 || got["CVE-2025-1002"].Lists != nil {
		t.Errorf("CISA alone: %+v", got)
	}
	if got := f.Known(EU); len(got) != 4 || !reflect.DeepEqual(got["CVE-2025-1002"].Lists, []app.Listing{{List: EU, Since: "2025-01-31"}}) {
		t.Errorf("the EU alone: %+v", got)
	}
	both := f.Known(Both)
	for id, want := range map[string]app.Exploit{
		"CVE-2025-1002": {Added: "2025-01-31", Due: "2025-02-24", Name: "Named by CISA", Ransomware: true, Lists: []app.Listing{{List: CISA, Since: "2025-02-03"}, {List: EU, Since: "2025-01-31"}}},
		"CVE-2024-1003": {Added: "2024-06-01", Ransomware: true, Lists: []app.Listing{{List: CISA, Since: "2024-06-01"}, {List: EU, Since: "2024-07-01"}}},
		"CVE-2020-1":    {Added: "2021-11-03", Lists: []app.Listing{{List: CISA, Since: "2021-11-03"}}},
		"CVE-2024-1004": {Name: "Example Clock", Lists: []app.Listing{{List: EU}}},
	} {
		if !reflect.DeepEqual(both[id], want) {
			t.Errorf("%s: %+v, expected %+v", id, both[id], want)
		}
	}
	if len(both) != 5 || f.Known("")["CVE-2025-1002"].Lists != nil {
		t.Errorf("%d with both; the lists themselves must not change", len(both))
	}
	if got := Join(cisa, nil).Known(EU); len(got) != 0 {
		t.Errorf("the list of the EU is not there, but %+v", got)
	}
	// What guards findings is every list that is there, and nothing while one that counts is missing.
	for _, x := range []struct {
		f       *Feeds
		lists   string
		guards  int
		missing []string
	}{{f, "", 5, nil}, {f, EU, 5, nil}, {f, Both, 5, nil}, {Join(cisa, nil), "", 3, nil}, {Join(cisa, nil), EU, 0, []string{EU}}, {Join(cisa, nil), Both, 0, []string{EU}},
		{(&Feeds{}).Take([]*Part{eu}), "", 0, []string{CISA}}, {(&Feeds{}).Take([]*Part{eu}), EU, 4, nil}, {Join(nil, nil), Both, 0, []string{CISA, EU}}} {
		if got := x.f.Guard(x.lists); len(got) != x.guards || !reflect.DeepEqual(x.f.Missing(x.lists), x.missing) {
			t.Errorf("lists %q: %d guarded, %v missing, expected %d and %v", x.lists, len(got), x.f.Missing(x.lists), x.guards, x.missing)
		}
	}
}

// Nobody asks for the list of the EU unless it counts, and one list can fail without the others.
func TestTheEUIsAskedOnlyWhenItCounts(t *testing.T) {
	asked, down := 0, false
	x := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/eu":
			if asked++; down {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			fmt.Fprint(w, euList)
		case "/kev":
			w.Write(file(t, "kev"))
		default:
			w.Write(file(t, "epss"))
		}
	}))
	defer x.Close()
	c := config.Feeds{KEVURL: x.URL + "/kev", EPSSURL: x.URL + "/epss", EUURL: x.URL + "/eu", Dir: t.TempDir()}
	if f, err := Load(t.Context(), c, "", http.DefaultClient); err != nil || f.EU != nil || asked != 0 {
		t.Errorf("%v %+v, asked %d times", err, f, asked)
	}
	if f, err := Load(t.Context(), c, Both, http.DefaultClient); err != nil || f.EU.Len() != 4 || f.Error != "" {
		t.Errorf("%v %+v", err, f)
	}
	down = true
	if f, err := Load(t.Context(), c, EU, http.DefaultClient); err != nil || f.EU != nil || len(f.Exploited) == 0 || !strings.Contains(f.Error, "eukev.json") {
		t.Errorf("%v %+v", err, f)
	}
	os.WriteFile(filepath.Join(c.Dir, "eukev.json"), []byte(euList), 0o600)
	if f, err := Load(t.Context(), c, Both, http.DefaultClient); err != nil || f.EU.Len() != 4 || f.EU.From != "local file" || len(f.Notes) != 1 {
		t.Errorf("%v %+v", err, f)
	}
}
