package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/connect"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// measure returns the lines of the metrics that begin with a name.
func measure(s *Server, name string) (out []string) {
	var text strings.Builder
	s.writeMetrics(&text)
	for line := range strings.Lines(text.String()) {
		if strings.HasPrefix(line, name) {
			out = append(out, strings.TrimSpace(line))
		}
	}
	return out
}

// A connection that should work and does not is 0 and never missing: an alert cannot fire for a series that is gone.
func TestMetricsOfConnectionsThatCannotBeUsed(t *testing.T) {
	const list = `[{"name":"Main","kind":"toy-images","address":"https://metrics-main.example.org"},{"name":"Off","kind":"toy-images","address":"https://metrics-off.example.org","paused":true}]`
	key := map[string]string{"CONNECTIONS_KEY": randomKey(), "CONNECTIONS": list}
	s := withoutWazuh(t, key)
	const up = `flawforge_connection_up{connection="Main",kind="toy-images"}`
	equal(t, "before anything was read", measure(s, "flawforge_connection_up"), []string{up + " 0"})

	ok(t, s.loadConnections(t.Context()))
	y, _ := toys.LoadOrStore("metrics-main", &toy{units: map[string]*toyUnit{}})
	y.(*toy).units["web"] = &toyUnit{1, "a", "a", []parser.Report{imageReport("web:1", "d", time.Now(), "CVE-1")}}
	me := &person{t: t}
	me.use(s, "change", "Main", object{"mark": markOf(me, s, "Main"), "values": object{}, "password": "typed-here"}, 200)
	fetchNow(t, s, "Main")
	equal(t, "it works", measure(s, "flawforge_connection_up"), []string{up + " 1"})
	good := measure(s, "flawforge_connection_fetched_timestamp_seconds")

	// The next pod has another key, so it cannot open the password.
	key["CONNECTIONS_KEY"] = randomKey()
	next := withoutWazuh(t, key)
	next.db = s.db
	ok(t, next.loadConnections(t.Context()))
	equal(t, "asked", next.link("Main").runs(), false)
	equal(t, "with another key", measure(next, "flawforge_connection_up"), []string{up + " 0"})
	equal(t, "when it worked last", measure(next, "flawforge_connection_fetched_timestamp_seconds"), good)

	// A source that fails is 0 as before.
	y.(*toy).broken = &connect.Problem{Text: "No."}
	fetchNow(t, s, "Main")
	equal(t, "it fails", measure(s, "flawforge_connection_up"), []string{up + " 0"})
}

// The complete read has a time of its own: looks and new data can go on while it fails.
func TestMetricOfTheFullRead(t *testing.T) {
	const name = "flawforge_inventory_full_read_timestamp_seconds"
	equal(t, "without Wazuh", len(measure(withoutWazuh(t, nil), name)), 0)

	s := onFile(t, liveSettings(t, newIndexer(t, map[string][]string{"web": {"CVE-1"}}), nil), ":memory:", "a")
	equal(t, "before the first read", measure(s, name), []string{name + " 0"})
	readNow(t, s, "one")
	at := s.now.Load().Inv.Updated.Unix()
	equal(t, "every read is a complete one", measure(s, name), []string{fmt.Sprintf("%s %d", name, at)})

	inv := *s.now.Load().Inv
	inv.Watch = &triage.Watch{Full: at - 3*86400}
	now := *s.now.Load()
	now.Inv = &inv
	s.now.Store(&now)
	equal(t, "with rounds", measure(s, name), []string{fmt.Sprintf("%s %d", name, at-3*86400)})
}

// Only what should work is measured: not what is not in the configuration any more or is not used at all. A connection of
// a later version should work, and does not here.
func TestMetricsOfConnectionsThatAreGone(t *testing.T) {
	add := func(s *Server, id, payload string) {
		ok(t, s.db.ChangeConnection(t.Context(), id, "", []byte(payload), nil))
	}
	s := withoutWazuh(t, map[string]string{"CONNECTIONS": `[{"name":"Main","kind":"toy-images","address":"https://metrics-gone.example.org"}]`})
	add(s, "Vanished", `{"kind":"toy-images","config":"Vanished","values":{"minutes":30}}`)
	add(s, "11111111-0000-4000-8000-000000000001", `{"kind":"of-tomorrow","values":{"name":"Later"}}`)
	ok(t, s.loadConnections(t.Context()))
	equal(t, "vanished", s.link("Vanished").state, "vanished")
	equal(t, "measured", measure(s, "flawforge_connection_up"), []string{`flawforge_connection_up{connection="Main",kind="toy-images"} 0`, `flawforge_connection_up{connection="Later",kind="of-tomorrow"} 0`})

	// Where nobody may edit them on the page, those of the page are ignored.
	other := withoutWazuh(t, map[string]string{"CONNECTIONS": `[]`})
	other.cfg.Connections.Edit = false
	add(other, "11111111-0000-4000-8000-000000000002", `{"kind":"toy-images","values":{"name":"Page","address":"https://metrics-page.example.org"}}`)
	ok(t, other.loadConnections(t.Context()))
	equal(t, "ignored", other.allLinks()[0].state, "ignored")
	equal(t, "nothing is measured", len(measure(other, "flawforge_connection")), 0)
}
