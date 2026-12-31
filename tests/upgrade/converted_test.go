package upgrade

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

// converted are the rows as the first start of this version has to leave them: what it stores in another form has that form,
// and everything else is as it was. It goes when nothing is converted any more, like internal/store/once_*.go.
func (r rows) converted() rows {
	out := maps.Clone(r)
	change := func(table string, work func(row, payload object)) {
		out[table] = map[string]object{}
		for key, was := range r[table] {
			row := maps.Clone(was)
			payload, _ := was["payload"].(object)
			payload = maps.Clone(payload)
			if payload != nil {
				row["payload"] = payload
			}
			work(row, payload)
			out[table][key] = row
		}
	}
	change("triage_users", func(_, u object) {
		if u["mustChange"] == false { // a password that its owner has chosen is not one that was made here
			delete(u, "temporary")
		}
		if enabled, earlier := u["teamReaderEnabled"]; earlier {
			delete(u, "teamReaderEnabled")
			if u["role"] == "team-reader" && enabled == true {
				delete(u, "disabled")
			}
		}
	})
	change("triage_tokens", func(row, x object) {
		if maker := r["triage_token_makers"][fmt.Sprint(row["hash"])]; maker != nil {
			x["actor"] = maker["actor"]
		}
	})
	change("triage_token_makers", func(row, _ object) {
		if row["hash"] == "" { // it says when this was done
			row["actor"] = "converted"
			delete(row, "at")
		}
	})
	return out
}

// Accounts with every state, and tokens of which it is known, not known and confirmed who made them.
func TestAccountsAndTokensAtTheUpdate(t *testing.T) {
	each(t, func(t *testing.T, version string) {
		s := newSite(t)
		s.fill()
		p := s.start(version)
		var makers bool
		ok(t, s.db.QueryRow(t.Context(), "SELECT to_regclass('triage_token_makers') IS NOT NULL").Scan(&makers))
		if !makers {
			t.Skip("this version stores accounts and tokens as the one of today does")
		}
		all := s.people(p)
		ada := all.ada
		tess, tom := &person{t: t, name: "tess"}, &person{t: t, name: "tom"}
		for _, x := range []*person{tess, tom} {
			first := ada.call(p, "POST", "/api/v1/users", object{"username": x.name, "name": "Person " + x.name, "role": "team-reader", "groups": []string{"g-ot"}})["password"].(string)
			x.signIn(p, first)
			x.call(p, "PUT", "/api/v1/me/password", object{"current": first, "next": laterPassword})
			x.cookie = ""
			x.signIn(p, laterPassword)
		}
		ada.call(p, "PATCH", "/api/v1/users/tom", object{"disabled": true})

		scripts := map[string]*person{"script": all.script}
		for _, name := range []string{"unknown", "not confirmed", "confirmed"} {
			scripts[name] = &person{t: t, name: name, bearer: all.token(p, name, "")}
			// Versions before 23 December did not write who made a token, and one after them lost it.
			_, err := s.db.Exec(t.Context(), "DELETE FROM triage_token_makers WHERE hash IN (SELECT hash FROM triage_tokens WHERE payload::jsonb->>'name'=$1)", name)
			ok(t, err)
			_, err = s.db.Exec(t.Context(), "UPDATE triage_tokens SET payload=(payload::jsonb-'actor')::text WHERE payload::jsonb->>'name'=$1", name)
			ok(t, err)
		}
		_, err := s.db.Exec(t.Context(), `UPDATE triage_tokens SET payload=(payload::jsonb||'{"created":"2026-12-22T10:00:00.000Z"}')::text WHERE payload::jsonb->>'name'='unknown'`)
		ok(t, err)
		for _, x := range ada.call(p, "GET", "/api/v1/tokens", nil)["items"].([]any) {
			if x := x.(object); x["name"] == "confirmed" {
				ada.call(p, "POST", "/api/v1/tokens/"+x["id"].(string)+"/confirm", nil)
			}
		}
		works := func(p *program, name string, want int) {
			t.Helper()
			if n := status(scripts[name], p, "/api/v1/summary"); n != want {
				t.Errorf("%s: the token %q answers %d, not %d", p.version, name, n, want)
			}
		}
		works(p, "unknown", 200)
		works(p, "not confirmed", 401)
		works(p, "confirmed", 200)
		had := s.stored()
		p.stop()

		var first rows
		for i := range 2 {
			p = s.start(this)
			works(p, "script", 200)
			works(p, "confirmed", 200) // whoever is confirmed before the update goes on
			works(p, "unknown", 401)
			works(p, "not confirmed", 401)
			for _, x := range []*person{ada, all.bob, all.rita, tess} {
				if !x.signedIn(p) {
					t.Errorf("the session of %s ended", x.name)
				}
				again := &person{t: t, name: x.name}
				again.signIn(p, laterPassword)
			}
			var names []string
			for _, x := range ada.call(p, "GET", "/api/v1/tokens", nil)["items"].([]any) {
				names = append(names, x.(object)["name"].(string))
			}
			slices.Sort(names)
			if strings.Join(names, ", ") != "confirmed, script" {
				t.Errorf("the tokens after the update: %v", names)
			}
			is := s.stored()
			for _, row := range is["triage_users"] {
				if u := row["payload"].(object); (u["disabled"] == true) != (u["username"] == "tom" || u["username"] == "gone") {
					t.Errorf("%s is disabled: %v", u["username"], u["disabled"])
				}
			}
			ended := map[string]bool{}
			for _, row := range is["triage_records"] {
				if r := row["payload"].(object); r["kind"] == "token-deleted" {
					ended[r["subject"].(string)] = true
				}
			}
			if len(ended) != 2 || !ended["unknown"] || !ended["not confirmed"] {
				t.Errorf("the audit trail says that these tokens were deleted: %v", ended)
			}
			if i == 0 {
				first = is
				gone, _ := had.converted().compare(is)
				says(t, true, "lost in the database", slices.DeleteFunc(gone, func(line string) bool {
					return strings.HasPrefix(line, "triage_tokens ") && (strings.Contains(line, `"unknown"`) || strings.Contains(line, `"not confirmed"`))
				}))
			} else if n := len(first["triage_records"]); len(is["triage_records"]) != n {
				t.Errorf("a second start writes to the audit trail again: %d records and then %d", n, len(is["triage_records"]))
			}
			if tom.signedIn(p) { // this ends that session, so it comes after the comparison
				t.Error("a disabled account is signed in")
			}
			complains(p)
			p.stop()
		}
	})
}
