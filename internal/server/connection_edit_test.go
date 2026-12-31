package server

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/connect"
	parser "github.com/rzvn01/flawforge/internal/report"
)

func randomKey() string {
	raw := make([]byte, 32)
	rand.Read(raw)
	return base64.StdEncoding.EncodeToString(raw)
}

// replicas starts servers that share a database. Each can have its own settings.
func replicas(t *testing.T, envs ...map[string]string) []*Server {
	t.Helper()
	var out []*Server
	for i, env := range envs {
		all := map[string]string{"MODE": "live", "PUBLIC_ORIGIN": publicOrigin, "DATABASE_URL": "postgres://nobody:nothing@127.0.0.1:1/none", "AUTH": "local", "FEEDS": "off"}
		maps.Copy(all, env)
		c, problems := config.Load(environment(all))
		if len(problems) > 0 {
			t.Fatal(problems)
		}
		var s *Server
		if i == 0 {
			s = onFile(t, c, ":memory:", "x")
		} else {
			var err error
			s, err = prepare(c)
			ok(t, err)
			s.db, s.auth = out[0].db, out[0].auth
			t.Cleanup(func() { s.stop(); s.jobs.Wait() })
		}
		ok(t, s.startReports(t.Context()))
		ok(t, s.loadConnections(t.Context()))
		out = append(out, s)
	}
	return out
}

func toyAt(name string) *toy {
	y, _ := toys.LoadOrStore(name, &toy{units: map[string]*toyUnit{}})
	return y.(*toy)
}

func markOf(me *person, s *Server, id string) string {
	me.t.Helper()
	mark, _ := me.use(s, "show", id, object{}, 200)["mark"].(string)
	return mark
}

// An administrator adds, changes, pauses and removes a connection, and no request brings a password back or sends it
// somewhere else.
func TestEditConnections(t *testing.T) {
	var log bytes.Buffer
	quiet := slog.Default()
	slog.SetDefault(newLogger(&log))
	defer slog.SetDefault(quiet)
	s := replicas(t, map[string]string{"CONNECTIONS_KEY": randomKey()})[0]
	me := &person{t: t}
	const secret = "the-very-secret-token"
	target, evil := toyAt("edit-target"), toyAt("edit-evil")
	target.units["a"] = &toyUnit{1, "p", "", []parser.Report{imageReport("edit:1", "d", time.Now(), "CVE-1")}}
	var answers bytes.Buffer
	ask := func(action, id string, body object, status int) map[string]any {
		t.Helper()
		out := me.use(s, action, id, body, status)
		text, _ := json.Marshal(out)
		answers.Write(text)
		return out
	}
	look := func(id string) map[string]any {
		t.Helper()
		out := me.use(s, "show", id, object{}, 200)
		text, _ := json.Marshal(out)
		answers.Write(text)
		return out
	}

	draft := object{"name": "Cluster", "address": "edit-target.example.org", "minutes": 30}
	equal(t, "check before saving", ask("check", "", object{"kind": "toy-images", "values": draft, "password": secret}, 200)["works"], true)
	equal(t, "nothing is saved", len(s.allLinks()), 0)
	id := ask("add", "", object{"kind": "toy-images", "values": draft, "password": secret}, 200)["id"].(string)
	equal(t, "it is there", len(s.allLinks()), 1)
	fetchNow(t, s, id)
	equal(t, "fetched", s.openOn("edit:1"), "[CVE-1]")
	shown := look(id)
	password := shown["password"].(map[string]any)
	equal(t, "password", []any{password["set"], password["here"], password["by"] != ""}, "[true true true]")
	mark := shown["mark"].(string)

	// Nothing that says where it goes changes without the password.
	for field, value := range map[string]any{"address": "https://edit-evil.example.org", "direct": true, "fingerprint": strings.Repeat("ab", 32), "ca": testCA(t)} {
		for action, body := range map[string]object{"check": {}, "change": {"mark": mark}} {
			body["values"] = object{field: value}
			if text := ask(action, id, body, 400)["detail"].(string); !strings.HasPrefix(text, "Type the password again") {
				t.Errorf("%s of %s: %s", action, field, text)
			}
		}
	}
	ask("check", id, object{"kind": "toy-hosts", "values": object{"address": "https://edit-evil.example.org"}}, 400)
	ask("check", "", object{"kind": "toy-images", "values": object{"name": "x", "address": "https://edit-evil.example.org"}}, 200)
	for _, field := range []string{"password", "passwordFile", "passwordEnv", "caFile", "proxy", "allowHTTP", "kind", "id", "secret", "target"} {
		ask("change", id, object{"mark": mark, "values": object{field: "x"}}, 400)
	}
	ask("add", "", object{"kind": "toy-images", "values": object{"name": "y", "address": "http://edit-evil.example.org"}}, 400)
	ask("add", "", object{"kind": "toy-images", "values": object{"name": "cluster", "address": "edit-evil.example.org"}}, 409) // the name is taken

	// The database cannot be used for that either: the row of one connection moved to another address or ID.
	rows, err := s.db.Connections(t.Context())
	ok(t, err)
	var row connect.Saved
	ok(t, json.Unmarshal(rows[0].Payload, &row))
	if strings.Contains(string(rows[0].Payload), secret) {
		t.Fatal("the database has the password")
	}
	forged := row
	forged.ID, forged.Values = id, maps.Clone(row.Values)
	forged.Values["address"] = json.RawMessage(`"https://edit-evil.example.org"`)
	forged.Target = connect.Target(nil, &forged)
	text, _ := json.Marshal(forged)
	ok(t, s.db.ChangeConnection(t.Context(), id, rows[0].Mark, text, nil))
	ok(t, s.loadConnections(t.Context()))
	equal(t, "forged", s.link(id).reason != nil, true)
	equal(t, "forged, checked", ask("check", id, object{}, 200)["works"], false)
	rows, err = s.db.Connections(t.Context())
	ok(t, err)
	text, _ = json.Marshal(row)
	ok(t, s.db.ChangeConnection(t.Context(), id, rows[0].Mark, text, nil))
	ok(t, s.loadConnections(t.Context()))
	equal(t, "right again", s.link(id).reason == nil, true)
	mark = markOf(me, s, id)

	ask("change", id, object{"mark": "another", "values": object{"minutes": 60}}, 409)
	ask("change", id, object{"mark": mark, "values": object{"minutes": 60, "name": "Renamed"}}, 200)
	equal(t, "interval", s.link(id).config.Every, time.Hour)
	mark = markOf(me, s, id)
	ask("change", id, object{"mark": mark, "values": object{"address": "https://edit-second.example.org"}, "password": "second-secret-token"}, 200)
	mark = markOf(me, s, id)
	ask("change", id, object{"mark": mark, "values": object{"paused": true}}, 200)
	ask("fetch", id, object{}, 409)
	equal(t, "paused", look(id)["connection"].(map[string]any)["state"], "paused")
	history := look(id)["history"].([]any)
	equal(t, "history", len(history), 4)
	told, _ := json.Marshal(history)
	for _, want := range []string{`"field":"minutes","from":30,"to":60`, `"from":"edit-target.example.org","to":"https://edit-second.example.org"`} {
		if !strings.Contains(string(told), want) {
			t.Errorf("%s is missing in %s", want, told)
		}
	}

	// Removed, with its findings or without. Neither is a fix.
	mark = markOf(me, s, id)
	ask("remove", id, object{"mark": mark}, 400)
	ask("remove", id, object{"mark": mark, "findings": "keep"}, 200)
	equal(t, "gone from the list", len(s.allLinks()), 0)
	s.finishAll(t)
	equal(t, "its findings", s.openOn("edit:1"), "[CVE-1]")
	equal(t, "belong to no one", s.asset("edit:1").From == nil, true)
	id = ask("add", "", object{"kind": "toy-images", "values": draft, "password": secret}, 200)["id"].(string)
	target.units["a"].version++
	target.units["a"].list[0].Scanned = time.Now()
	fetchNow(t, s, id)
	ask("remove", id, object{"mark": markOf(me, s, id), "findings": "forget"}, 200)
	s.finishAll(t)
	equal(t, "forgotten", s.asset("edit:1") == nil, true)
	gone, err := s.db.Records(t.Context())
	ok(t, err)
	equal(t, "an entry stays", gone[len(gone)-1].Kind, "connection-removed")
	equal(t, "fixes", s.fixes(t, "CVE-1"), 0)
	left, err := s.db.Connections(t.Context())
	ok(t, err)
	equal(t, "rows", len(left), 0)

	// Everything that ever left the server.
	for _, name := range []string{"scanners", "connections", "about", "summary", "settings"} {
		answers.Write(me.send(s, "GET", v1+"/"+name, "", nil).Body.Bytes())
	}
	var figures strings.Builder
	s.writeMetrics(&figures)
	for where, text := range map[string]string{"an answer": answers.String(), "the log": log.String(), "the metrics": figures.String()} {
		for _, x := range []string{secret, "second-secret-token"} {
			if strings.Contains(text, x) || strings.Contains(text, base64.StdEncoding.EncodeToString([]byte(x))) {
				t.Errorf("the password is in %s", where)
			}
		}
		if strings.Contains(text, "v1:") {
			t.Errorf("the locked password is in %s", where)
		}
	}
	equal(t, "sent elsewhere", evil.sent, "[]")
	for _, sent := range target.sent {
		equal(t, "sent", sent, "https://edit-target.example.org "+secret)
	}
}

func testCA(t *testing.T) string {
	return string(pemOf(newIndexer(t, nil)))
}

// finishAll deals with the connections that were removed, as the loop does.
func (s *Server) finishAll(t *testing.T) {
	t.Helper()
	ok(t, s.loadConnections(t.Context()))
	for _, c := range s.links.left {
		s.finishLeaving(t.Context(), connect.KindOf(c.Kind).Scanner, c, s.links.marks[c.ID])
	}
	ok(t, s.loadConnections(t.Context()))
	ok(t, s.syncReports(t.Context()))
	equal(t, "left to do", len(s.links.left), 0)
}

// Changes to a connection of the configuration, field by field, with two replicas.
func TestOverrule(t *testing.T) {
	quiet := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	defer slog.SetDefault(quiet)
	key := randomKey()
	env := func(more string) map[string]string {
		return map[string]string{"CONNECTIONS_KEY": key, "CONNECTION_T": "of-the-configuration", "CONNECTIONS": `[{"name":"Main","kind":"toy-images","passwordEnv":"CONNECTION_T"` + more + `}]`}
	}
	first := `,"address":"over-first.example.org","minutes":20`
	on := replicas(t, env(first), env(first))
	me := &person{t: t}
	a, b := on[0], on[1]
	change := func(s *Server, action string, body object, status int) map[string]any {
		t.Helper()
		if action != "check" {
			body["mark"] = markOf(me, s, "Main")
		}
		return me.use(s, action, "Main", body, status)
	}
	both := func() {
		t.Helper()
		for _, s := range on {
			ok(t, s.loadConnections(t.Context()))
		}
	}
	change(a, "change", object{"values": object{"minutes": 45}}, 200)
	both()
	equal(t, "on the other replica", b.link("Main").config.Every, 45*time.Minute)
	equal(t, "with its password", me.use(b, "check", "Main", object{}, 200)["works"], true)
	row := me.v1(b, "GET /connections", nil, 200)["items"].([]any)[0].(map[string]any)
	equal(t, "row", []any{row["configured"], row["changed"], row["name"]}, "[true 1 Main]")
	form := me.use(b, "show", "Main", object{}, 200)
	equal(t, "both values", []any{form["values"].(map[string]any)["minutes"], form["configuration"].(map[string]any)["minutes"], form["set"].(map[string]any)["minutes"] != nil}, "[45 20 true]")

	change(a, "change", object{"values": object{"address": "over-evil.example.org"}}, 400)
	change(a, "check", object{"values": object{"address": "over-evil.example.org"}}, 400)
	change(a, "change", object{"values": object{"name": "Other"}}, 400)
	change(a, "remove", object{"findings": "forget"}, 409)
	change(a, "change", object{"values": object{"address": "over-second.example.org"}, "password": "typed-here"}, 200)
	both()
	equal(t, "check", me.use(b, "check", "Main", object{}, 200)["works"], true)
	equal(t, "sent to the second", toyAt("over-second").sent, "[https://over-second.example.org typed-here]")
	// Back to the address of the configuration: the password that was typed does not go there.
	change(a, "change", object{"values": object{"address": nil}}, 400)
	change(a, "change", object{"values": object{"address": nil}, "back": true}, 200)
	both()
	equal(t, "check", me.use(b, "check", "Main", object{}, 200)["works"], true)
	change(a, "change", object{"values": object{"paused": true}}, 200)
	both()
	equal(t, "paused", b.link("Main").runs(), false)
	change(b, "reset", object{}, 200)
	both()
	equal(t, "back to the configuration", []any{a.link("Main").config.Every, a.link("Main").runs(), a.link("Main").saved == nil}, "[20m0s true true]")

	// A password that was typed waits when the configuration moves.
	change(a, "change", object{"password": "typed-here"}, 200)
	restart := func(env map[string]string) *Server {
		t.Helper()
		c, problems := config.Load(environment(merge(map[string]string{"MODE": "live", "PUBLIC_ORIGIN": publicOrigin, "DATABASE_URL": "postgres://nobody:nothing@127.0.0.1:1/none", "AUTH": "local", "FEEDS": "off"}, env)))
		if len(problems) > 0 {
			t.Fatal(problems)
		}
		s, err := prepare(c)
		ok(t, err)
		s.db, s.auth = a.db, a.auth
		t.Cleanup(func() { s.stop(); s.jobs.Wait() })
		ok(t, s.startReports(t.Context()))
		ok(t, s.loadConnections(t.Context()))
		return s
	}
	moved := restart(env(`,"address":"over-third.example.org"`))
	row = me.v1(moved, "GET /connections", nil, 200)["items"].([]any)[0].(map[string]any)
	equal(t, "it waits", row["state"], "waits")
	equal(t, "check", me.use(moved, "check", "Main", object{}, 200)["works"], false)

	// Another key: it says so, and everything else goes on.
	other := env(first)
	other["CONNECTIONS_KEY"] = randomKey()
	wrong := restart(other)
	row = me.v1(wrong, "GET /connections", nil, 200)["items"].([]any)[0].(map[string]any)
	equal(t, "the key does not fit", []any{row["state"], strings.Contains(row["problem"].(string), "CONNECTIONS_KEY")}, "[waits true]")
	delete(other, "CONNECTIONS_KEY")
	none := restart(other)
	change(none, "change", object{"password": "x"}, 409)
	equal(t, "says that there is no key", me.v1(none, "GET /connections", nil, 200)["editing"].(map[string]any)["key"], false)

	// The new key with the old one beside it: the password is locked again, so that the old one can go.
	rotated := env(first)
	rotated["CONNECTIONS_KEY"], rotated["CONNECTIONS_KEY_OLD"] = randomKey(), key
	s := restart(rotated)
	equal(t, "opened with the old key", s.link("Main").reason == nil, true)
	eventually(t, "locked again", func() bool { mark, err := s.db.ConnectionsMark(t.Context()); return err == nil && mark != s.links.mark })
	delete(rotated, "CONNECTIONS_KEY_OLD")
	equal(t, "without the old key", restart(rotated).link("Main").reason == nil, true)

	// Only the configuration counts.
	rotated["CONNECTIONS_EDIT"] = "off"
	fixed := restart(rotated)
	me.use(fixed, "add", "", object{"kind": "toy-images", "values": object{"name": "x", "address": "y"}}, 409)
	me.use(fixed, "check", "", object{"kind": "toy-images", "values": object{"name": "x", "address": "y"}}, 409)
	editing := me.v1(fixed, "GET /connections", nil, 200)["editing"].(map[string]any)
	equal(t, "editing", []any{editing["on"], editing["ignored"]}, "[false 1]")
	password, err := fixed.link("Main").config.Password.Read()
	ok(t, err)
	equal(t, "the password of the configuration", password, "of-the-configuration")

	// It vanishes from the configuration: the changes stay, but do nothing.
	delete(rotated, "CONNECTIONS_EDIT")
	rotated["CONNECTIONS"] = "[]"
	gone := restart(rotated)
	row = me.v1(gone, "GET /connections", nil, 200)["items"].([]any)[0].(map[string]any)
	equal(t, "vanished", []any{row["name"], row["state"], row["configured"]}, "[Main vanished false]")
	me.use(gone, "check", "Main", object{}, 409)
	me.use(gone, "remove", "Main", object{"mark": markOf(me, gone, "Main"), "findings": "keep"}, 200)
	gone.finishAll(t)
	equal(t, "nothing is left", len(gone.allLinks()), 0)

	equal(t, "never sent", toyAt("over-evil").sent, "[]")
	equal(t, "nor to the third", toyAt("over-third").sent, "[]")
	for _, x := range toyAt("over-first").sent {
		if x != "https://over-first.example.org of-the-configuration" && x != "https://over-first.example.org typed-here" {
			t.Error("sent to the first:", x)
		}
	}
	if slices.Contains(toyAt("over-second").sent, "https://over-second.example.org of-the-configuration") {
		t.Error("the password of the configuration went to an address of the page")
	}
}

func merge(a, b map[string]string) map[string]string { maps.Copy(a, b); return a }

// What was fetched with settings that somebody changed meanwhile is thrown away, on the same replica and on another.
func TestChangeWhileFetching(t *testing.T) {
	quiet := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	defer slog.SetDefault(quiet)
	key := randomKey()
	on := replicas(t, map[string]string{"CONNECTIONS_KEY": key}, map[string]string{"CONNECTIONS_KEY": key})
	me := &person{t: t}
	old := toyAt("while-old")
	old.units["a"] = &toyUnit{1, "p", "", []parser.Report{imageReport("while:1", "d", time.Now(), "CVE-1")}}
	id := me.use(on[0], "add", "", object{"kind": "toy-images", "values": object{"name": "W", "address": "while-old.example.org"}, "password": "x"}, 200)["id"].(string)
	ok(t, on[1].loadConnections(t.Context()))
	for i, changer := range []int{0, 1} {
		hold := make(chan struct{})
		old.mu.Lock()
		old.hold = hold
		lists := old.lists
		old.mu.Unlock()
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			fetchNow(t, on[0], id)
		}()
		eventually(t, "it is fetching", func() bool { old.mu.Lock(); defer old.mu.Unlock(); return old.lists > lists })
		me.use(on[changer], "change", id, object{"mark": markOf(me, on[changer], id), "values": object{"minutes": 30 + i}}, 200)
		close(hold)
		<-finished
		equal(t, fmt.Sprint("taken over although replica ", changer, " changed the settings"), on[0].asset("while:1") == nil, true)
		ok(t, on[0].loadConnections(t.Context()))
	}
	old.mu.Lock()
	old.hold = nil
	old.mu.Unlock()
	fetchNow(t, on[0], id)
	equal(t, "with the settings of now", on[0].openOn("while:1"), "[CVE-1]")
}

// An image that two connections have, when one of them is removed: what only that one found goes away without a fix, and
// later fixes count again.
func TestRemoveSharedConnection(t *testing.T) {
	quiet := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	defer slog.SetDefault(quiet)
	s := replicas(t, nil)[0]
	me := &person{t: t}
	add := func(name string, cves ...string) string {
		toyAt("shared-" + name).units["web"] = &toyUnit{1, name + "/Pod/web/c", "", []parser.Report{imageReport("shared:1", "build of "+name, time.Now(), cves...)}}
		id := me.use(s, "add", "", object{"kind": "toy-images", "values": object{"name": name, "address": "shared-" + name + ".example.org"}}, 200)["id"].(string)
		fetchNow(t, s, id)
		return id
	}
	east, west := add("east", "CVE-1", "CVE-2"), add("west", "CVE-2", "CVE-3")
	equal(t, "both", s.openOn("shared:1"), "[CVE-1 CVE-2 CVE-3]")
	me.use(s, "remove", west, object{"mark": markOf(me, s, west), "findings": "forget"}, 200)
	s.finishAll(t)
	fetchNow(t, s, east)
	equal(t, "what is left", []any{s.openOn("shared:1"), s.asset("shared:1").Used, s.asset("shared:1").From}, []any{"[CVE-1 CVE-2]", "[east/Pod/web/c]", "[" + east + "]"})
	equal(t, "no fix", s.fixes(t, "CVE-3"), 0)
	u := toyAt("shared-east").units["web"]
	u.version, u.list = 2, []parser.Report{imageReport("shared:1", "another build of east", time.Now(), "CVE-1")}
	fetchNow(t, s, east)
	equal(t, "a real fix", s.fixes(t, "CVE-2"), 1)
}
