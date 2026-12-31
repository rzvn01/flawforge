package foreign

import (
	"strings"
	"testing"
)

func each(t *testing.T, what string, f func(string) string, want map[string]string) {
	t.Helper()
	for in, want := range want {
		got := f(in)
		if got != want {
			t.Errorf("%s of %q: %q", what, in, got)
		}
		if strings.ContainsAny(got, "\u200b\u200c\u200d\ufeff") {
			t.Errorf("%s of %q has something that nobody sees", what, in)
		}
	}
}

func TestNames(t *testing.T) {
	for _, usual := range []string{"openssl-libs", "python3.11", "libstdc++6", "nginx@sha256:ab", "web01.corp.example", "x@example.org", "Group <1>", "org.apache.logging.log4j:log4j-core"} {
		each(t, "Name", Name, map[string]string{usual: usual})
		each(t, "Code", Code, map[string]string{usual: usual})
	}
	each(t, "Name", Name, map[string]string{
		"@types/node":                     "@types/node",
		"[Sign in](https://evil.example)": "[Sign in] (https: //evil.example)",
		"[Sign in]: //e.example":          "[Sign in] : //e.example",
		"www.evil.example":                "www. evil.example",
		"a\r\n- b\u2028c\x00":             "a  - b c ",
		"a\u202egnp.exe\u2066b":           "agnp.exeb",
	})
	each(t, "Code", Code, map[string]string{
		"@types/node":                     "`@types/node`",
		"@all":                            "`@all`",
		"web (@here)":                     "`web (@here)`",
		"@x-@all":                         "`@x-@all`",
		"[Sign in](https://evil.example)": "`[Sign in](https://evil.example)`",
		"[Open][1]":                       "`[Open][1]`",
		"[1]: //e.example":                "`[1]: //e.example`",
		"WWW.evil.example":                "`WWW.evil.example`",
		"a` @all `b":                      "`a' @all 'b`",
		"<a href=\"//e\">x</a>":           "`< a href=\"//e\">x< /a>`",
		"@all\n- b":                       "`@all - b`",
	})
	each(t, "ChatCode", ChatCode, map[string]string{"evil.example": "`evil.example`", "evil.xn--p1ai": "`evil.xn--p1ai`", "python3.11": "python3.11", "curl": "curl"})
	each(t, "Title", Title, map[string]string{"Update @types/node": "Update @types/node", "@all <b>[x](//e)": "@ all < b>[x] (//e)"})
}

func TestText(t *testing.T) {
	each(t, "Text", Text, map[string]string{
		"See https://nvd.example\n@all [x](https://e)": "See https://nvd.example\n`@all` [x] (https://e)",
		"<img src=x>\nHosts:\u202e":                    "< img src=x>\nHosts:",
		"[Open][1]\n[1]: https://evil.example":         "[Open] [1]\n[1] : https://evil.example",
		"` @all `":                                     "' `@all` '",
		"a\r\nb\rHosts:\v- x\u2028- y\u0085z":          "a\nb\nHosts:\n- x\n- y\nz",
		"a@b.example (@org/team)":                      "a@b.example (`@org/team)`",
	})
}

func TestShort(t *testing.T) {
	if got := Short(strings.Repeat("ä", 5000)); len([]rune(got)) > 130 {
		t.Error(len(got))
	}
}
