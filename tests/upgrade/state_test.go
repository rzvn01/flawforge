package upgrade

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// rows are the contents of all tables: by table and key, without what is only bytes.
type rows map[string]map[string]object

// stored reads the whole database.
func (s *site) stored() rows {
	s.t.Helper()
	ctx, out := s.t.Context(), rows{}
	keys := map[string][]string{}
	list, err := s.db.Query(ctx, `SELECT c.relname, COALESCE((SELECT array_agg(a.attname::text ORDER BY array_position(i.indkey::int[], a.attnum::int)) FROM pg_index i JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=ANY(i.indkey) WHERE i.indrelid=c.oid AND i.indisprimary), '{}')
		FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind='r' AND n.nspname=current_schema()`)
	ok(s.t, err)
	for list.Next() {
		var table string
		var key []string
		ok(s.t, list.Scan(&table, &key))
		keys[table] = key
	}
	ok(s.t, list.Err())
	for table, key := range keys {
		out[table] = map[string]object{}
		list, err := s.db.Query(ctx, "SELECT to_jsonb(t) FROM "+table+" t")
		ok(s.t, err)
		for list.Next() {
			var data []byte
			ok(s.t, list.Scan(&data))
			row := object{}
			ok(s.t, json.Unmarshal(data, &row))
			id := []string{}
			for _, k := range key {
				id = append(id, fmt.Sprint(row[k]))
			}
			for name, v := range row {
				text, _ := v.(string)
				if strings.HasPrefix(text, `\x`) && len(text) > 40 {
					row[name] = fmt.Sprintf("%d bytes", len(text)/2-1)
				} else if strings.HasPrefix(text, "{") {
					inside := object{}
					if json.Unmarshal([]byte(text), &inside) == nil {
						row[name] = inside
					}
				}
			}
			out[table][strings.Join(id, " ")] = row
		}
		ok(s.t, list.Err())
	}
	return out
}

func (r rows) counts() string {
	var out []string
	for _, table := range sorted(r) {
		out = append(out, fmt.Sprintf("%s %d", strings.TrimPrefix(table, "triage_"), len(r[table])))
	}
	return strings.Join(out, ", ")
}

// Kept for a while only, or written anew with every read or day.
var fleeting = []string{"triage_cache", "triage_cache_saved", "triage_refresh", "triage_blobs", "triage_trend", "triage_team_trend", "triage_days", "triage_hosts", "triage_packages", "triage_files"}

// compare says what is gone, and what is not as it was. Moved are the tables between which rows may move.
func (before rows) compare(after rows) (gone, changed []string) {
	for _, table := range sorted(before) {
		for _, key := range sorted(before[table]) {
			was, is := before[table][key], after[table][key]
			switch {
			case slices.Contains(fleeting, table):
			case is == nil && table == "triage_pending": // what waited is decided; what became of it is on the pages
			case is == nil:
				gone = append(gone, fmt.Sprintf("%s %s: %.200s", table, key, mustJSON(was)))
			default:
				for _, d := range differences("", was, is) {
					changed = append(changed, table+" "+key+d)
				}
			}
		}
	}
	return
}

func differences(at string, a, b any) (out []string) {
	x, isX := a.(object)
	y, isY := b.(object)
	if !isX || !isY {
		if !reflect.DeepEqual(a, b) {
			out = append(out, fmt.Sprintf("%s: %.120s is now %.120s", at, mustJSON(a), mustJSON(b)))
		}
		return
	}
	for _, name := range sorted(x) {
		if _, still := y[name]; !still && x[name] != nil {
			out = append(out, fmt.Sprintf("%s.%s: %.120s is gone", at, name, mustJSON(x[name])))
		} else {
			out = append(out, differences(at+"."+name, x[name], y[name])...)
		}
	}
	return
}

// finding is what the page of a CVE says about one host.
type finding struct {
	State, Seen, Due string
	Overdue          bool
	Severity         string
}

func (f finding) String() string {
	late := ""
	if f.Overdue {
		late = ", past due"
	}
	return fmt.Sprintf("%s, seen %s, due %s%s", f.State, f.Seen, f.Due, late)
}

// picture is what the pages show.
type picture struct {
	findings map[string]finding // by CVE and host
	changes  map[string]bool    // the history of what was fixed and came back
	summary  object
	numbers  map[string]float64
}

func (u *person) look(p *program) *picture {
	u.t.Helper()
	x := &picture{findings: map[string]finding{}, changes: map[string]bool{}, summary: u.call(p, "GET", "/api/v1/summary", nil), numbers: map[string]float64{}}
	for _, row := range u.call(p, "GET", "/api/v1/vulnerabilities?limit=500", nil)["items"].([]any) {
		id := row.(object)["id"].(string)
		status, data := u.do(p, "GET", "/api/v1/vulnerabilities/"+id, "", nil)
		got := struct {
			Hosts []struct {
				ID string
				finding
			}
		}{}
		if status != 200 || json.Unmarshal(data, &got) != nil {
			u.t.Fatalf("%s: %s: %d %.300s", p.version, id, status, data)
		}
		for _, h := range got.Hosts {
			x.findings[id+" "+h.ID] = h.finding
		}
	}
	for _, name := range []string{"total", "overdue", "activeDecisions", "waiting", "expiring", "hostRules", "contextRules", "revision", "hosts", "cves", "kevCVEs"} {
		if n, is := x.summary[name].(float64); is {
			x.numbers[name] = n
		}
	}
	for _, list := range []string{"decisions", "hosts", "packages", "assets", "tokens", "users", "views"} {
		if n, is := u.call(p, "GET", "/api/v1/"+list, nil)["total"].(float64); is {
			x.numbers["list of "+list] = n
		}
	}
	for _, f := range x.findings {
		if slices.Contains(open, f.State) {
			x.numbers["open findings"]++
			if f.Overdue {
				x.numbers["open findings past due"]++
			}
		}
	}
	x.numbers["comments"] = u.call(p, "GET", "/api/v1/vulnerabilities/"+cve(1)+"/comments", nil)["total"].(float64)
	for _, n := range []int{21, 22, 23, 24} {
		rows, _ := u.call(p, "GET", "/api/v1/vulnerabilities/"+cve(n)+"/changes", nil)["items"].([]any)
		for _, r := range rows {
			r := r.(object)
			x.changes[fmt.Sprintf("%s %s on %s, %s, after %v days", cve(n), r["kind"], r["host"], r["day"], r["days"])] = true
		}
	}
	return x
}

var open = []string{"needs-review", "investigating", "remediation-required"}

// against says what is different. Closed are faults: open findings that are closed or not there any more, that have a later
// first day, and changes that are gone from the history.
func (before *picture) against(after *picture, repaired ...string) (closed, other []string) {
	for _, f := range sorted(before.findings) {
		was := before.findings[f]
		is, there := after.findings[f]
		switch {
		case there && is == was:
			if slices.Contains(repaired, f) {
				closed = append(closed, f+" was repaired and is still open")
			}
		case !there && slices.Contains(repaired, f):
		case !there && slices.Contains(open, was.State):
			closed = append(closed, f+" ("+was.String()+") is not there any more")
		case !there:
			other = append(other, f+" ("+was.String()+") is not there any more")
		case slices.Contains(open, was.State) && !slices.Contains(open, is.State):
			closed = append(closed, f+" ("+was.String()+") is now "+is.String())
		case is.Seen > was.Seen:
			closed = append(closed, f+" has a later first day: ("+was.String()+") is now "+is.String())
		default:
			other = append(other, f+" ("+was.String()+") is now "+is.String())
		}
	}
	for _, f := range sorted(after.findings) {
		if _, there := before.findings[f]; !there {
			other = append(other, f+" is new: "+after.findings[f].String())
		}
	}
	for _, c := range sorted(before.changes) {
		if x, back := after.findings[strings.Replace(strings.SplitN(c, ",", 2)[0], " fixed on", "", 1)]; !after.changes[c] && back && slices.Contains(open, x.State) {
			other = append(other, "it was not fixed and is open again: "+c)
		} else if !after.changes[c] {
			closed = append(closed, "gone from the history: "+c)
		}
	}
	for _, c := range sorted(after.changes) {
		if !before.changes[c] {
			other = append(other, "new in the history: "+c)
		}
	}
	for _, name := range sorted(before.numbers) {
		if is, there := after.numbers[name]; !there || is != before.numbers[name] {
			other = append(other, fmt.Sprintf("%s: %v is now %v", name, before.numbers[name], is))
		}
	}
	return
}
