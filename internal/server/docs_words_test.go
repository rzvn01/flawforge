package server

import (
	"os"
	"strings"
	"testing"
)

// The documents name texts of the program: lines of the log that somebody searches for, and labels of the pages. Each of
// them stands in the program as well, so whoever rewords one changes both.
func TestDocumentsNameWhatTheProgramSays(t *testing.T) {
	read := func(name string) string {
		data, err := os.ReadFile("../../" + name)
		ok(t, err)
		return string(data)
	}
	notes := read("docs/technical.md")
	for _, x := range []struct{ said, file, code string }{
		{`"Report imported"`, "internal/server/reports.go", `"Report imported"`},
		{`"Report imported"`, "internal/server/connections.go", `"Report imported"`},
		{"`UNABLE_TO_VERIFY_LEAF_SIGNATURE`", "internal/server/log.go", `"UNABLE_TO_VERIFY_LEAF_SIGNATURE"`},
		{"`ENOTFOUND`", "internal/server/log.go", `"ENOTFOUND"`},
		{"`ECONNREFUSED`", "internal/server/log.go", `"ECONNREFUSED"`},
		{"*Start tour*", "ui/src/parts/shell/DemoBar.tsx", "<link>Start tour</link>"},
		{"*Possible duplicate host*", "ui/src/pages/Scanners.tsx", `text={tr('Possible duplicate host')}`},
		{`"Medium, custom rating: High"`, "ui/src/panels/cve/HostTable.tsx", "rich(', custom rating: {rated}', { rated: nameOf(h.rated) })"},
		{"*Gone with its Wazuh server*", "internal/app/many_life.go", `"Gone with its Wazuh server, `},
	} {
		if !strings.Contains(notes, x.said) {
			t.Error("docs/technical.md does not name", x.said)
		}
		if !strings.Contains(read(x.file), x.code) {
			t.Errorf("%s does not say %s, which docs/technical.md names", x.file, x.said)
		}
	}
	// The documents say what was tried, not what is still to come.
	for _, x := range []struct{ file, said string }{
		{"README.md", "| yes, tested with Linux hosts and with records of Windows hosts |"},
		{"docs/technical.md", "Tried with files made by hand after the format of these scanners, not with their own output."},
	} {
		if !strings.Contains(read(x.file), x.said) {
			t.Errorf("%s does not say %q", x.file, x.said)
		}
	}
}

// The addresses of the pages are a promise to whoever links to them, so the document has every one.
func TestEveryPageIsInTheDocument(t *testing.T) {
	data, err := os.ReadFile("../../docs/api.md")
	ok(t, err)
	_, text, found := strings.Cut(string(data), "\n## Pages\n")
	if !found {
		t.Fatal("docs/api.md has no section about the pages")
	}
	text, _, _ = strings.Cut(text, "\n## ")
	for _, p := range pages {
		path := strings.Replace(p, "{cve}", "CVE-2027-1", 1)
		// The tabs of the settings share a line, which has only the end of most of them.
		if !strings.Contains(text, "`"+path+"`") && !strings.Contains(text, "`"+strings.TrimPrefix(path, "/settings")+"`") {
			t.Error("docs/api.md does not name", p)
		}
	}
}
