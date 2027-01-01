package server

import (
	"net/url"
	"strings"
)

// pages are the addresses of the pages. Each of them gets the same file; ui/src/address.ts has the same list and shows
// what belongs there.
var pages = []string{
	"/overview",
	"/vulnerabilities", "/vulnerabilities/{cve}",
	"/packages",
	"/hosts", "/hosts/{id}",
	"/configuration",
	"/other-results",
	"/scanners", "/scanners/reports", "/scanners/hand-in",
	"/plan",
	"/updates/systems", "/updates/end-of-life", "/updates/no-fix", "/updates/maintenance",
	"/decisions", "/decisions/rules", "/decisions/expiring", "/decisions/approvals", "/decisions/my-teams", "/decisions/many", "/decisions/many/{id}", "/decisions/requests",
	"/tickets",
	"/reports", "/reports/summary", "/reports/fixes", "/reports/evidence",
	"/teams", "/teams/{id}",
	"/settings", "/settings/teams", "/settings/host-facts", "/settings/notifications", "/settings/ticket-systems", "/settings/appearance", "/settings/access", "/settings/history",
	"/profile", "/profile/appearance", "/profile/password",
	"/about",
}

// segment writes an ID as one part of a path. IDs of images have slashes, and many proxies refuse an encoded slash, so
// that is written like in a JSON pointer: ~1, and ~0 for the ~ itself.
func segment(id string) string {
	return url.PathEscape(strings.NewReplacer("~", "~0", "/", "~1").Replace(id))
}

// idIn reads such a part. An ID that was only encoded in the usual way is right too.
func idIn(text string, known func(id string) bool) string {
	// The right way of writing comes first, or an ID with a real ~1 would take the place of another one.
	if id := strings.NewReplacer("~1", "/", "~0", "~").Replace(text); known(id) {
		return id
	}
	return text
}

// viewPath is where a saved view leads. One that names no page leads to the overview.
func viewPath(page, query string) string {
	if !isPage(page) {
		return "/overview"
	}
	if query != "" {
		return page + "?" + query
	}
	return page
}
