package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/rzvn01/flawforge/internal/assets"
)

// A connection that finds the right name of an image does not make the findings vanish without a line in the history.
func TestRightNameFromAConnection(t *testing.T) {
	w := newWays(t, "analyst", "Critical", false)
	by := handedBy{who: "FlawForge", from: []string{"one"}}
	w.take(by, used(w.image("nginx:nginx:1.16.1", "sha256:a", w.with())))
	ok(t, w.changeReports(t.Context(), by, func(c *assets.Change, h *assets.Handed) error {
		h.From = by.from
		r := used(w.image("nginx:1.16.1", "sha256:b", w.without()))
		if _, err := c.Take(&r, h); err != nil {
			return err
		}
		a := c.Get(w.asset("nginx:nginx:1.16.1").ID)
		c.Renamed(a, c.Named(a, "nginx:1.16.1"), h)
		return nil
	}))
	if why := w.gone(); why == "without a word" {
		t.Error("it is gone", why)
	}
}

// The number in the answer to the first sending is what leaves when the file is sent again as complete.
func TestHowManyLeaveAsComplete(t *testing.T) {
	for _, tag := range []string{"the same tag", "a newer tag"} {
		s, by := withPeople(t, map[string]string{"ada": "admin"})
		exploit(s, "CVE-2026-0002")
		send := func(query string, r []byte) int {
			w := by["ada"].send(s, http.MethodPost, v1+"/reports"+query, "application/octet-stream", r)
			var out struct{ Assets []map[string]any }
			ok(t, json.Unmarshal(w.Body.Bytes(), &out))
			n, _ := out.Assets[0]["critical"].(float64)
			return int(n)
		}
		rest := []string{"CVE-2026-0008 LOW", "CVE-2026-0009 LOW"}
		send("", tagged(trivyFile("a", append(rest, "CVE-2026-0001 CRITICAL", "CVE-2026-0002 HIGH")...), "3", "2026-12-20T01:00:00Z"))
		next := trivyFile("b", rest...)
		if tag == "a newer tag" {
			next = tagged(next, "4", "2026-12-23T01:00:00Z")
		}
		first := send("", next)
		equal(t, tag+": left before", left(t, s), 0)
		send("?complete=true", next)
		equal(t, tag+": the number in the first answer, and what left", fmt.Sprint(first, " ", left(t, s)), "2 2")
	}
}

func tagged(file []byte, tag, built string) []byte {
	var x map[string]any
	json.Unmarshal(file, &x)
	x["ArtifactName"] = "shop/web:" + tag
	m := x["Metadata"].(map[string]any)
	m["RepoTags"] = []string{"shop/web:" + tag}
	m["ImageConfig"] = object{"created": built}
	out, _ := json.Marshal(x)
	return out
}

func left(t *testing.T, s *Server) (n int) {
	for _, cve := range []string{"CVE-2026-0001", "CVE-2026-0002"} {
		rows, err := s.db.HistoryOfCVE(t.Context(), cve, 9)
		ok(t, err)
		n += len(rows)
	}
	return
}
