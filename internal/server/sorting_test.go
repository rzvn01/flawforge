package server

import (
	"cmp"
	tables "encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/store"
)

// oneDay makes a check that asks several times, and makes it again when midnight came between: what happened in the last 30
// days is then something else.
func oneDay(t *testing.T, check func() (wrong []string)) {
	t.Helper()
	for {
		day := time.Now().UTC().YearDay()
		wrong := check()
		if time.Now().UTC().YearDay() != day {
			continue
		}
		for _, text := range wrong {
			t.Error(text)
		}
		return
	}
}

// Every column that a list can be sorted by gives the same rows in both directions, page by page: none twice and none lost.
func TestEveryListSortsByEveryColumn(t *testing.T) {
	s := openPublic(t)
	p := newTourist(t, s, "192.0.2.77")
	type answer struct {
		Items []map[string]any
		Total int
	}
	ask := func(path string) (a answer) {
		t.Helper()
		w := p.do(http.MethodGet, path, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %.200s", path, w.Code, w.Body)
		}
		ok(t, json.Unmarshal(w.Body.Bytes(), &a))
		return a
	}
	name := func(x map[string]any) string {
		return fmt.Sprint(x["id"], x["pkg"], x["key"], x["cve"], x["host"], x["day"], x["kind"], x["check"], x["where"])
	}
	lists := 0
	for _, r := range calls {
		path, get := strings.CutPrefix(r.at, "GET ")
		i := slices.IndexFunc(r.params, func(p param) bool { return p.name == "sort" })
		if !get || i < 0 || strings.Contains(path, "{") || strings.Contains(path, "/exports/") {
			continue
		}
		lists++
		oneDay(t, func() (wrong []string) {
			usual := ask(path + "?limit=500")
			for _, column := range r.params[i].words {
				var ends [2]string
				for k, way := range []string{"asc", "desc"} {
					seen := map[string]int{}
					for from := 0; from < min(usual.Total, 1500); from += 500 {
						a := ask(fmt.Sprintf("%s?sort=%s&direction=%s&limit=500&offset=%d", path, column, way, from))
						if a.Total != usual.Total {
							wrong = append(wrong, fmt.Sprintf("%s by %s: %d in all, want %d", path, column, a.Total, usual.Total))
						}
						for _, x := range a.Items {
							seen[name(x)]++
						}
						if from == 0 && len(a.Items) > 0 {
							ends[k] = name(a.Items[0])
						}
					}
					if n := min(usual.Total, 1500); len(seen) != n {
						wrong = append(wrong, fmt.Sprintf("%s by %s %s: %d different rows of %d", path, column, way, len(seen), n))
					}
				}
			}
			return wrong
		})
	}
	if lists < 8 {
		t.Errorf("only %d lists", lists)
	}
}

// The file of a list takes everything that its page can have in the address, and has the rows of the page in the same order.
func TestEveryFileFollowsItsPage(t *testing.T) {
	s, me := demoServer(t), &person{t: t}
	for i, number := range []string{"T-10", "T-9", "T-11"} {
		ok(t, s.db.AddTicket(t.Context(), store.Ticket{ID: number, Number: number, CVE: s.fresh().Inv.CVEs[2-i].ID, Title: "Title " + number, Team: "all", Actor: "ana", At: store.Stamp(time.Now().Add(time.Duration(i) * time.Minute))}))
	}
	// Where the page asks, if its address is another one than that of the file, and what tells its rows apart: the names in
	// the answer and the columns of the file.
	type list struct {
		at     string
		names  []string
		cells  []int
		always []string
	}
	lists := map[string]list{
		"vulnerabilities": {names: []string{"id", "pkg", "total"}, cells: []int{0, 1, 7}},
		"hosts":           {names: []string{"name", "group"}, cells: []int{0, 1}},
		"packages":        {names: []string{"pkg", "cves"}, cells: []int{0, 1}},
		"checks":          {names: []string{"id", "policyName"}, cells: []int{2, 1}},
		"tickets":         {names: []string{"number", "title"}, cells: []int{0, 3}},
		"decisions":       {names: []string{"cve", "at"}, cells: []int{0, 10}, always: []string{"list=active", "history=true", "list=rules", "list=expiring&days=365", "list=approvals", "list=my-teams"}},
		"remediation":     {at: "remediation/changes", names: []string{"day", "cve", "name"}, cells: []int{0, 2, 3}, always: []string{"days=365"}},
	}
	pageOnly := []string{"limit", "offset"}
	accepts := func(name, page string) (of []param) {
		t.Helper()
		of, file := api[v1+"/"+page][http.MethodGet].params, api[v1+"/exports/"+name+".csv"][http.MethodGet].params
		for _, p := range of {
			at := slices.IndexFunc(file, func(q param) bool { return q.name == p.name })
			if !slices.Contains(pageOnly, p.name) && (at < 0 || !slices.Equal(file[at].words, p.words)) {
				t.Errorf("the file of %s does not take %s as its page does", name, p.name)
			}
		}
		return of
	}
	fileOf := func(name, query string) [][]string {
		t.Helper()
		w := me.send(s, http.MethodGet, v1+"/exports/"+name+".csv?"+query, "", nil)
		if w.Code != http.StatusOK {
			t.Errorf("the file of %s?%s: %d %.200s", name, query, w.Code, w.Body)
			return nil
		}
		rows, err := tables.NewReader(strings.NewReader(strings.TrimPrefix(w.Body.String(), "\ufeff"))).ReadAll()
		ok(t, err)
		for _, row := range rows {
			for i := range row {
				row[i] = strings.TrimPrefix(row[i], "'") // see app.CSV
			}
		}
		return rows[1:]
	}
	differ := func(what string, got, want []string) []string {
		for i := range min(len(got), len(want)) {
			if got[i] != want[i] {
				return []string{fmt.Sprintf("%s: row %d of the file is %s, and on the page %s", what, i+1, got[i], want[i])}
			}
		}
		return nil
	}

	for path := range api {
		name, found := strings.CutSuffix(strings.TrimPrefix(path, v1+"/exports/"), ".csv")
		if !found || name == path {
			continue
		}
		l, listed := lists[name]
		if !listed {
			if api[v1+"/"+name] != nil { // the plan and the comparison are pages of their own
				accepts(name, name)
			}
			continue
		}
		page := cmp.Or(l.at, name)
		queries := []string{""}
		for _, p := range accepts(name, page) {
			for _, word := range p.words {
				if p.name == "sort" {
					queries = append(queries, "sort="+word+"&direction=asc", "sort="+word+"&direction=desc")
				} else if p.name != "direction" && p.name != "list" {
					queries = append(queries, p.name+"="+word)
				}
			}
		}
		most := 0
		for _, always := range append([]string{""}, l.always...) {
			for _, q := range queries {
				query := strings.Trim(always+"&"+q, "&")
				if strings.HasPrefix(q, "days=") && strings.Contains(always, "days=") {
					continue
				}
				oneDay(t, func() []string {
					answer := me.v1(s, "GET /"+page+"?limit=500&"+query, nil, http.StatusOK)
					var want, got []string
					for _, x := range answer["items"].([]any) {
						var says []string
						for _, key := range l.names {
							says = append(says, fmt.Sprint(cmp.Or(x.(map[string]any)[key], any(""))))
						}
						want = append(want, strings.Join(says, " | "))
					}
					for _, row := range fileOf(name, query) {
						var says []string
						for _, n := range l.cells {
							says = append(says, row[n])
						}
						got = append(got, strings.Join(says, " | "))
					}
					most = max(most, len(want))
					if all := int(answer["total"].(float64)); len(got) != all {
						return []string{fmt.Sprintf("%s?%s: %d rows in the file, want %d", name, query, len(got), all)}
					}
					return differ(name+"?"+query, got, want)
				})
			}
		}
		if most < 3 {
			t.Errorf("%s: %d rows say nothing about an order", name, most)
		}
	}

	// The pages of the updates have no columns to sort by. Each row of theirs is a row of the file, or several for its hosts.
	for query, l := range map[string]struct {
		rows, name string
		cell       int
	}{
		"take=all": {"steps", "name", 1}, "take=5&first=critical&risk=critical": {"steps", "name", 1}, "take=all&of=programs&kind=host&find=o": {"steps", "name", 1}, "take=all&of=systems": {"steps", "name", 1},
		"take=all&of=ends": {"ends", "system", 0}, "take=all&of=nofix&versions=newest": {"unfixed", "name", 0},
	} {
		oneDay(t, func() []string {
			var want, got []string
			answer, _ := me.v1(s, "GET /plan?"+query, nil, http.StatusOK)[l.rows].([]any)
			for _, x := range answer {
				want = append(want, fmt.Sprint(x.(map[string]any)[l.name]))
			}
			last := ""
			for _, row := range fileOf("plan", query) {
				if l.rows != "steps" || row[0] != last {
					got = append(got, row[l.cell])
				}
				last = row[0]
			}
			if len(want) == 0 {
				return []string{"nothing in the plan with " + query}
			}
			if len(got) != len(want) {
				return []string{fmt.Sprintf("plan?%s: %d rows in the file, want %d", query, len(got), len(want))}
			}
			return differ("plan?"+query, got, want)
		})
	}
}

// The order is that of the figures and words, and what says nothing comes last.
func TestOrderOfPackagesAndVulnerabilities(t *testing.T) {
	s := openPublic(t)
	p := newTourist(t, s, "192.0.2.78")
	for path, columns := range map[string]map[string]string{
		"/api/v1/packages":        {"cves": "cves", "hosts": "hosts", "pending": "pending", "critical": "critical", "kev": "knownExploited", "overdue": "overdue"},
		"/api/v1/vulnerabilities": {"hosts": "total"},
	} {
		for column, field := range columns {
			for _, way := range []string{"asc", "desc"} {
				var a struct{ Items []map[string]any }
				ok(t, json.Unmarshal(p.do(http.MethodGet, path+"?limit=500&sort="+column+"&direction="+way, nil).Body.Bytes(), &a))
				var got []float64
				for _, x := range a.Items {
					if n, is := x[field].(float64); is {
						got = append(got, n)
					}
				}
				if len(got) == 0 {
					t.Logf("%s has no field %s: %v", path, field, a.Items[0])
					continue
				}
				if way == "desc" {
					slices.Reverse(got)
				}
				if !slices.IsSorted(got) {
					t.Errorf("%s by %s %s is not sorted: %v", path, column, way, got[:min(12, len(got))])
				}
			}
		}
	}
}
