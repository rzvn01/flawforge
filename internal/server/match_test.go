package server

import (
	"fmt"
	"testing"
)

// With match=any a finding needs one of the filters on risk, and the number beside each filter is what it lists alone.
// Without it a finding has to fit all of them.
func TestMatchAnyOfTheRisks(t *testing.T) {
	s, by := twoTeams(t, true)
	for _, who := range []string{"ana", "tom"} {
		p := by[who]
		on := func(query string) (map[string]bool, map[string]any) {
			found, risk := map[string]bool{}, map[string]any{}
			page := p.v1(s, "GET /vulnerabilities?limit=500&"+query, nil, 200)
			for _, row := range page["items"].([]any) {
				row := row.(map[string]any)
				found[fmt.Sprint(row["id"], row["counts"])] = true
			}
			if r, ok := page["risk"].(map[string]any); ok {
				risk = r
			}
			total := 0.0
			if n, ok := page["findings"].(float64); ok {
				total = n
			}
			risk["findings"] = total
			return found, risk
		}
		one := map[string]float64{}
		for _, name := range []string{"kev", "overdue", "mine"} {
			_, risk := on(name + "=true")
			one[name] = risk["findings"].(float64)
		}
		_, all := on("kev=true&overdue=true&mine=true&match=all")
		_, same := on("kev=true&overdue=true&mine=true")
		_, some := on("kev=true&overdue=true&mine=true&match=any")
		n := some["findings"].(float64)
		equal(t, who+": all is the default", same["findings"], all["findings"])
		if n < max(one["kev"], one["overdue"], one["mine"]) || n > one["kev"]+one["overdue"]+one["mine"] || n < all["findings"].(float64) {
			t.Errorf("%s: any lists %v, alone %v, all %v", who, n, one, all["findings"])
		}
		equal(t, who+": beside the filters", []any{some["overdue"], some["mine"]}, fmt.Sprint([]any{one["overdue"], one["mine"]}))
		t.Log(who, one, "any", n, "all", all["findings"])
		p.v1(s, "GET /vulnerabilities?match=some", nil, 400)
	}
}
