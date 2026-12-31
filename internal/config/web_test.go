package config

import "testing"

func TestIsLink(t *testing.T) {
	for _, good := range []string{"https://nvd.example/vuln?id=1#x", "http://a.example:8080/", "https://10.1.2.3/x", "https://[2001:db8::1]/", "https://müller.example/", "https://a_b.example/%7E"} {
		if !IsLink(good) {
			t.Error("refused:", good)
		}
	}
	for _, bad := range []string{"", "https://", "https:///x", "https://a:99999/", "https://a:-1/", "https://a b/", "https://a%20b/", "https://1.2.3.999/", "https://1.2.3.4.5/", "https://0x100000000/", "https://[::zz]/", "https://a<b>/", "https://a^b/", "https://a|b/", "javascript:alert(1)", "//a.example/", "ftp://a.example/", "https://a.example\n/", "https://user:x@a.example/"} {
		if IsLink(bad) {
			t.Error("accepted:", bad)
		}
	}
}
