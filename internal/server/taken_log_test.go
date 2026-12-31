package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	parser "github.com/rzvn01/flawforge/internal/report"
)

// The log says how many findings a report does not have any more, and for how many of them nothing shows a repair: of one
// that a person hands in, and of one that a connection fetches.
func TestTheLogOfAReport(t *testing.T) {
	on, of := withToys(t, "toy-images", 1, "East")
	s := on[0]
	var log bytes.Buffer
	quiet := slog.Default()
	slog.SetDefault(newLogger(&log))
	defer slog.SetDefault(quiet)
	last := func(who string) string {
		t.Helper()
		out := "nothing"
		for line := range strings.Lines(log.String()) {
			var x map[string]any
			if json.Unmarshal([]byte(line), &x) == nil && x["msg"] == "Report imported" {
				out = fmt.Sprint(x["findings"], " ", x["new"], " ", x["gone"], " ", x["goneWithoutRepair"], " ", x[who] != nil)
			}
		}
		log.Reset()
		return out
	}

	me := &person{t: t}
	upload := func(build, found string) {
		t.Helper()
		body := `{"SchemaVersion":2,"ArtifactName":"registry.example.org/a:1","ArtifactType":"container_image","Metadata":{"ImageID":"sha256:` + strings.Repeat(build, 64) + `"},"Results":[{"Target":"a","Class":"os-pkgs","Type":"debian","Vulnerabilities":[` + found + `]}]}`
		if w := me.send(s, http.MethodPost, v1+"/reports?complete=yes", "application/octet-stream", []byte(body)); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
	const low = `{"VulnerabilityID":"CVE-2026-0009","PkgName":"x","InstalledVersion":"1","Severity":"LOW"}`
	upload("a", low)
	equal(t, "handed in", last("actor"), "1 1 0 0 true")
	upload("b", "")
	equal(t, "gone, and no list of packages shows why", last("actor"), "0 0 1 1 true")

	at := time.Now().Add(-time.Hour)
	fetch := func(version int, r parser.Report) {
		of["East"].units["web"] = &toyUnit{version, "a", "a", []parser.Report{r}}
		fetchNow(t, s, "East")
	}
	fetch(1, imageReport("web:1", "d1", at, "CVE-1", "CVE-2"))
	equal(t, "fetched", last("connections"), "2 2 0 0 true")
	fetch(2, imageReport("web:1", "d2", at.Add(time.Minute), "CVE-2"))
	equal(t, "gone, and the program is, too", last("connections"), "1 0 1 0 true")
}
