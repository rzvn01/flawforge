package store

import (
	"context"
	"net/url"
	"strconv"
	"strings"

	"github.com/rzvn01/flawforge/internal/triage"
)

// What is stored in a form that the program does not read any more gets the form of today here, when the database is opened.
// Each function can run again and in two replicas at once. The files once_*.go go when every installation has been updated.

// convertViews gives saved views and start pages that were stored with the name of a page, such as Vulnerabilities, its
// address. One that names no page stays as it is.
func (s *Store) convertViews(ctx context.Context) error {
	type row struct{ owner, name, payload string }
	rows, err := list(ctx, s, "SELECT owner,name,payload FROM triage_views", func(r *row) []any { return []any{&r.owner, &r.name, &r.payload} })
	if err != nil {
		return err
	}
	for _, r := range rows {
		var v View
		if unpack(r.payload, &v) != nil {
			continue
		}
		page, query := viewAddress(v.Page, v.Query)
		if page == "" || page == v.Page && query == v.Query {
			continue
		}
		v.Page, v.Query = page, query
		text, err := pack(v)
		if err != nil {
			return err
		}
		// Only what was read here: the person can change or delete it at the same moment on another replica.
		if err := s.exec(ctx, "UPDATE triage_views SET payload=$1 WHERE owner=$2 AND name=$3 AND payload=$4", text, r.owner, r.name, r.payload); err != nil {
			return err
		}
	}
	return nil
}

var viewPages = map[string]string{
	"Overview": "/overview", "Vulnerabilities": "/vulnerabilities", "Packages": "/packages", "Hosts": "/hosts", "Assets": "/hosts", "Host": "/hosts", "Configuration": "/configuration",
	"Scanners": "/scanners", "HandIn": "/scanners/hand-in", "Plan": "/plan", "Exceptions": "/decisions", "Rules": "/decisions/rules", "Expiring": "/decisions/expiring", "Approvals": "/decisions/approvals", "Mine": "/decisions/my-teams",
	"Tickets": "/tickets", "Dashboard": "/reports", "Summary": "/reports/summary", "Teams": "/teams", "Settings": "/settings", "Profile": "/profile", "Password": "/profile/password", "About": "/about",
}

// The names of filters and of some of their values.
var (
	viewFilters = map[string]string{"source": "scanner", "asset": "kind", "approve": "approvable", "audit": "history"}
	viewWork    = map[string]string{"yes": "open", "late": "overdue"}
	viewAgents  = map[string]string{"never_connected": "never-connected", "nodata": "no-data"}
	viewTabs    = map[string]string{"teams": "/teams", "hosts": "/host-facts", "notify": "/notifications", "access": "/access", "history": "/history"}
)

// viewAddress is the path and the query of today for a stored view, or nothing when it names no page.
func viewAddress(name, query string) (path, filters string) {
	if name == "/scanners" && query != "" { // the list of reports has an address of its own
		return "/scanners/reports", query
	}
	if strings.HasPrefix(name, "/") {
		return name, query
	}
	path = viewPages[name]
	if path == "" {
		return "", ""
	}
	part := func(id string) string { // an ID as a part of a path, as the addresses have it
		return "/" + url.PathEscape(strings.NewReplacer("~", "~0", "/", "~1").Replace(id))
	}
	var out []string
	own := ""
	for pair := range strings.SplitSeq(query, "&") {
		key, value, _ := strings.Cut(pair, "=")
		key, _ = url.QueryUnescape(key)
		value, _ = url.QueryUnescape(value)
		switch {
		case value == "" || key == "":
			continue
		case key == "name" && name == "Vulnerabilities": // of the host: the list says it itself
			continue
		case key == "state" || key == "severity":
			value = triage.Word(value)
		case key == "agent" && viewAgents[value] != "":
			value = viewAgents[value]
		case key == "open" && name == "Mine":
			if key, value = "work", viewWork[value]; value == "" {
				continue
			}
		case key == "level":
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 || n >= len(triage.Levels) {
				continue
			}
			value = triage.Word(triage.Levels[n])
		case key == "tab" && name == "Settings":
			own = viewTabs[value]
			continue
		case key == "id" && (name == "Host" || name == "Teams"), key == "cve" && name == "Vulnerabilities":
			own = part(value)
			continue
		}
		if now := viewFilters[key]; now != "" {
			key = now
		}
		out = append(out, url.QueryEscape(key)+"="+strings.ReplaceAll(url.QueryEscape(value), "%2C", ","))
	}
	switch {
	case name == "Host" && own == "": // without its ID
		return path, ""
	case name == "Scanners" && len(out) > 0:
		path = "/scanners/reports"
	}
	return path + own, strings.Join(out, "&")
}
