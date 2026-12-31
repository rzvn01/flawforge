package store

import (
	"path/filepath"
	"strings"
	"testing"
)

// storedViews has a line for each view: the name of a page with its filters as it was stored, and the address that it gets.
const storedViews = `
Overview /overview
Vulnerabilities /vulnerabilities
Vulnerabilities?state=Needs+review /vulnerabilities?state=needs-review
Vulnerabilities?state=Needs%20review&severity=Critical&team=g-ot /vulnerabilities?state=needs-review&severity=critical&team=g-ot
Vulnerabilities?state=&overdue=yes&team=none /vulnerabilities?overdue=yes&team=none
Vulnerabilities?state=&sort=due&direction=asc /vulnerabilities?sort=due&direction=asc
Vulnerabilities?state=Open&kev=yes /vulnerabilities?state=open&kev=yes
Vulnerabilities?state=In+progress /vulnerabilities?state=in-progress
Vulnerabilities?state=&q=CVE-2027-1 /vulnerabilities?q=CVE-2027-1
Vulnerabilities?q=a%26b+c /vulnerabilities?q=a%26b+c
Vulnerabilities?source=Trivy&asset=image /vulnerabilities?scanner=Trivy&kind=image
Vulnerabilities?host=001%40web&name=web /vulnerabilities?host=001%40web
Vulnerabilities?state=Remediation+required&page=2&cve=CVE-2027-1&level=3&hosts=all /vulnerabilities/CVE-2027-1?state=remediation-required&page=2&level=high&hosts=all
Hosts?cve=CVE-2027-1&level=0 /hosts?cve=CVE-2027-1&level=unknown
Assets?group=Kiosks /hosts?group=Kiosks
Hosts?agent=never_connected /hosts?agent=never-connected
Hosts?agent=nodata&page=3 /hosts?agent=no-data&page=3
Host?id=001%40web-1 /hosts/001@web-1
Host?id=image%3Aregistry.example.org%2Fshop%2Fweb%3A3.4 /hosts/image:registry.example.org~1shop~1web:3.4
Host?id=app%3Aa~2%20b /hosts/app:a~02%20b
Host?id=001%40web&state=False+positive /hosts/001@web?state=false-positive
Host /hosts
Packages?sort=pkg&direction=asc /packages?sort=pkg&direction=asc
Configuration?policy=cis /configuration?policy=cis
Scanners?source=Trivy&old=yes /scanners/reports?scanner=Trivy&old=yes
HandIn /scanners/hand-in
Plan?take=75%25&asset=image /plan?take=75%25&kind=image
Exceptions?audit=yes /decisions?history=yes
Rules /decisions/rules
Expiring?days=30 /decisions/expiring?days=30
Approvals?approve=yes /decisions/approvals?approvable=yes
Mine?open=late /decisions/my-teams?work=overdue
Mine?open=yes /decisions/my-teams?work=open
Tickets?open=yes /tickets?open=yes
Dashboard /reports
Summary?period=month&team=none /reports/summary?period=month&team=none
Teams /teams
Teams?id=g-ot /teams/g-ot
Settings /settings
Settings?tab=hosts /settings/host-facts
Settings?tab=notify /settings/notifications
Settings?tab=access&token=reports /settings/access?token=reports
Profile /profile
Password /profile/password
About /about
Vulnerabilities?cve=CVE-1&cve=CVE-2 /vulnerabilities/CVE-2
Mine?open=whatever /decisions/my-teams
Hosts?level=9&=x&y= /hosts
Host?state=Open /hosts
/hosts?agent=stale /hosts?agent=stale
/scanners /scanners
/scanners?scanner=Trivy&old=yes /scanners/reports?scanner=Trivy&old=yes
/vulnerabilities?state=open&q=a+b /vulnerabilities?state=open&q=a+b
Nowhere?x=1 Nowhere?x=1
`

// viewLines calls do for every line.
func viewLines(do func(stored, want string)) (n int) {
	for line := range strings.Lines(strings.TrimSpace(storedViews)) {
		stored, want, _ := strings.Cut(strings.TrimSpace(line), " ")
		do(stored, want)
		n++
	}
	return n
}

// fillViews stores each of them under its own text, and one that cannot be read.
func fillViews(t *testing.T, s *Store) {
	t.Helper()
	add := func(owner, name, payload string) {
		ok(t, s.exec(t.Context(), "INSERT INTO triage_views(owner,name,payload) VALUES ($1,$2,$3)", owner, name, payload))
	}
	viewLines(func(stored, _ string) {
		page, query, _ := strings.Cut(stored, "?")
		add("ana", stored, must(pack(map[string]any{"name": stored, "page": page, "query": query, "start": stored == "Teams", "later": "kept"}))(t))
	})
	add("ben", "broken", "{")
}

func viewsAreAddresses(t *testing.T, s *Store) {
	t.Helper()
	got := map[string]View{}
	for _, v := range must(s.Views(t.Context(), "ana"))(t) {
		got[v.Name] = v
	}
	n := viewLines(func(stored, want string) {
		v := got[stored]
		address := v.Page
		if v.Query != "" {
			address += "?" + v.Query
		}
		if address != want {
			t.Errorf("%s: %s, want %s", stored, address, want)
		}
		equal(t, stored+" opens first", v.Start, stored == "Teams")
		equal(t, stored+" keeps the rest", string(v.Unknown["later"]), `"kept"`)
	})
	equal(t, "views", len(got), n)
	equal(t, "the broken one", must(texts(t.Context(), s, "SELECT payload FROM triage_views WHERE owner='ben'"))(t), []string{"{"})
}

func TestStoredViewsBecomeAddresses(t *testing.T) {
	file := filepath.Join(t.TempDir(), "views.db")
	s := must(OpenSQLite(t.Context(), file))(t)
	fillViews(t, s)
	s.Close()
	for range 2 { // the second time there is nothing to do
		s = must(OpenSQLite(t.Context(), file))(t)
		viewsAreAddresses(t, s)
		s.Close()
	}
}

// Two replicas that start together convert the same rows.
func TestReplicasConvertViewsTogether(t *testing.T) {
	a, b := two(t)
	fillViews(t, a)
	errs := make([]error, 2)
	both(func() { errs[0] = a.convertViews(t.Context()) }, func() { errs[1] = b.convertViews(t.Context()) })
	for i, s := range []*Store{a, b} {
		ok(t, errs[i])
		viewsAreAddresses(t, s)
	}
}
