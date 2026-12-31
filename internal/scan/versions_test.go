package scan

import (
	"fmt"
	"strings"
	"testing"
)

// A host with more programs than anybody installs is as one that was not asked. The others are not concerned.
func TestAHostWithTooManyPrograms(t *testing.T) {
	for what, say := range map[string]func(v *versions){
		"versions": func(v *versions) {
			for i := range 2 * mostVersions {
				v.add("1", "tool", fmt.Sprint(i))
			}
		},
		"bytes": func(v *versions) {
			for i := range 20 {
				v.add("1", "tool", fmt.Sprint(i, strings.Repeat("x", mostOfHost/10)))
			}
		},
	} {
		v := &versions{map[string]map[string][]string{"1": {}, "2": {}}, map[string]int{}, map[string]int{}, 0, nil}
		for range 3 {
			v.add("2", "tool", "1.0")
		}
		say(v)
		v.add("2", "tool", "2.0")
		if v.of["1"] != nil || fmt.Sprint(v.of["2"]) != "map[tool:[1.0 2.0]]" || v.all > 200 {
			t.Error(what, len(v.of), v.of["2"], v.all)
		}
	}
	all := &versions{map[string]map[string][]string{}, map[string]int{}, map[string]int{}, 0, nil}
	for host := range 100 {
		id := fmt.Sprint(host)
		all.of[id] = map[string][]string{}
		for i := range 9 {
			all.add(id, "tool", fmt.Sprint(i, strings.Repeat("x", mostOfHost/10)))
		}
	}
	if all.all > mostOfHosts || len(all.of) < 60 || len(all.of) == 100 {
		t.Error(all.all, len(all.of))
	}
}
