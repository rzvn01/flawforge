package person

import "testing"

func TestNameHasNoMailAddress(t *testing.T) {
	for _, c := range [][2]string{
		{"", ""},
		{"Kim Kay", "Kim Kay"},
		{"kim@example.org", "kim"},
		{"kim.kay@example", "kim.kay"},
		{"Kim Kay (kim@example.org)", "Kim Kay (kim)"},
		{"Kim Kay <kim@example.org>", "Kim Kay <kim>"},
		{"API token ci (made by kim@example.org)", "API token ci (made by kim)"},
		{"kim@example.org@login.example.com", "kim"},
		{"kim@example.org, ann@example.org", "kim, ann"},
		{"Kim @ Home", "Kim @ Home"},
		{"@kim", "@kim"},
		{"$1@example.org", "$1"},
	} {
		if got := Name(c[0]); got != c[1] {
			t.Errorf("%q: %q", c[0], got)
		}
	}
}
