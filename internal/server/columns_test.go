package server

import (
	csvfile "encoding/csv"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func jsonOf(t *testing.T, value any) string {
	t.Helper()
	text, err := json.Marshal(value)
	ok(t, err)
	return string(text)
}

// Every value that a column offers lists exactly the rows that it is said to have, in every list and for everybody.
func TestFiltersInTheHeadings(t *testing.T) {
	s, by := twoTeams(t, true)
	lists := map[string][]string{
		"vulnerabilities": {"id", "pkg", "scanner", "severity", "score", "hosts", "critical", "high", "medium", "low", "unknown", "epss", "due"},
		"hosts":           {"name", "group", "os", "kind", "reported", "team", "agent", "seen", "scanner", "total", "critical", "pending", "overdue", "unreported", "restart"},
		"packages":        {"pkg", "scanner", "version", "severity", "cves", "hosts", "pending", "critical", "kev", "overdue", "due"},
		"decisions":       {"cve", "scope", "state", "note", "owner", "saved", "hosts", "due", "expires"},
		"checks":          {"check", "policy", "failing", "compliance"},
		"tickets":         {"ticket", "cve", "title", "state", "team", "created", "by", "left"},
		"assets":          {"name", "address", "scanner", "joined", "findings", "scanned", "report"},
	}
	filter := func(column, how string, value any) string {
		return "columns=" + url.QueryEscape(fmt.Sprintf(`{%q:{%q:%s}}`, column, how, jsonOf(t, value)))
	}
	asked := 0
	for _, who := range []string{"ana", "tom"} {
		p := by[who]
		for list, columns := range lists {
			if who == "tom" && (list == "tickets" || list == "assets") {
				continue // not for people who see only the hosts of their teams
			}
			total := p.v1(s, "GET /"+list+"?limit=1", nil, 200)["total"].(float64)
			for _, column := range columns {
				all := p.v1(s, "GET /columns/"+list+"?column="+column, nil, 200)
				rows := 0.0
				for i, x := range all["items"].([]any) {
					v := x.(map[string]any)
					rows += v["rows"].(float64)
					if i >= 3 {
						continue
					}
					asked++
					only := p.v1(s, "GET /"+list+"?limit=1&"+filter(column, "only", []any{v["text"]}), nil, 200)["total"]
					equal(t, fmt.Sprint(who, list, column, v["text"]), only, v["rows"])
					not := p.v1(s, "GET /"+list+"?limit=1&"+filter(column, "not", []any{v["text"]}), nil, 200)["total"].(float64)
					equal(t, fmt.Sprint(who, list, column, "without", v["text"]), not, total-v["rows"].(float64))
				}
				if all["total"].(float64) <= 200 {
					equal(t, fmt.Sprint(who, list, column, "all rows"), rows, total)
				}
				equal(t, who+list+column+" nothing", p.v1(s, "GET /"+list+"?limit=1&"+filter(column, "only", []any{}), nil, 200)["total"], 0.0)
			}
			p.v1(s, "GET /"+list+"?"+filter("nothing", "text", "a"), nil, 400)
			p.v1(s, "GET /"+list+"?columns=x", nil, 400)
			p.v1(s, "GET /columns/"+list, nil, 400)
		}
	}
	if asked < 60 {
		t.Errorf("only %d values were tried", asked)
	}
}

// The filter of a column narrows the figures beside the list too, and its own text narrows the values that it offers.
func TestAFilterInAHeadingCounts(t *testing.T) {
	s, by := twoTeams(t, true)
	p := by["ana"]
	id := p.v1(s, "GET /vulnerabilities?limit=1", nil, 200)["items"].([]any)[0].(map[string]any)["id"].(string)
	one := "columns=" + url.QueryEscape(`{"id":{"only":["`+id+`"]}}`)
	page := p.v1(s, "GET /vulnerabilities?"+one, nil, 200)
	sum := 0.0
	for _, state := range page["scope"].([]any) {
		for _, n := range state.([]any) {
			sum += n.(float64)
		}
	}
	equal(t, "the figures by status", sum, page["findings"])
	// Another choice beside the list brings what its number says.
	for i, severity := range []string{"unknown", "low", "medium", "high", "critical"} {
		n := 0.0
		for _, state := range page["scope"].([]any) {
			n += state.([]any)[i].(float64)
		}
		equal(t, severity, p.v1(s, "GET /vulnerabilities?severity="+severity+"&"+one, nil, 200)["findings"], n)
	}
	own := p.v1(s, "GET /columns/vulnerabilities?column=id&columns="+url.QueryEscape(`{"id":{"text":"`+strings.ToLower(id)+`","only":[]}}`), nil, 200)
	equal(t, "its own text counts and its ticks do not", own["items"].([]any)[0].(map[string]any)["text"], any(id))
}

func TestTheFileOfFindings(t *testing.T) {
	s, by := twoTeams(t, true)
	for _, who := range []string{"ana", "tom"} {
		p := by[who]
		for _, query := range []string{"", "?severity=high", "?state=needs-review&kev=true", "?columns=" + url.QueryEscape(`{"hosts":{"text":"1"}}`)} {
			w := p.send(s, "GET", "/api/v1/exports/findings.csv"+query, "", nil)
			equal(t, "status", w.Code, 200)
			rows, err := csvfile.NewReader(strings.NewReader(strings.TrimPrefix(w.Body.String(), "\ufeff"))).ReadAll()
			ok(t, err)
			equal(t, who+query, float64(len(rows)-1), p.v1(s, "GET /vulnerabilities"+query, nil, 200)["findings"])
		}
	}
}
