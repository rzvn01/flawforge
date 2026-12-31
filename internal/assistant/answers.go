package assistant

// The answers. Each type that reads an answer of the API names only what may be passed on: there is no field for people,
// comments, notes, reasons, tickets, settings or IP addresses, so they cannot leave by mistake.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type named struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type summary struct {
	Hosts             int            `json:"hosts"`
	Kinds             map[string]int `json:"kinds"`
	CVEs              *int           `json:"cves"`
	Total             int            `json:"total"`
	OpenBySeverity    []int          `json:"openBySeverity"`
	OverdueBySeverity []int          `json:"overdueBySeverity"`
	Overdue           int            `json:"overdue"`
	LateHosts         int            `json:"lateHosts"`
	CriticalHosts     int            `json:"criticalHosts"`
	KEVCVEs           int            `json:"kevCVEs"`
	KEVPending        int            `json:"kevPending"`
	KEVOverdue        int            `json:"kevOverdue"`
	PendingCVEs       int            `json:"pendingCVEs"`
	Unreported        int            `json:"unreported"`
	Unconfirmed       int            `json:"unconfirmed"`
	Fixed30           *int           `json:"fixed30"`
	NoLists           bool           `json:"noLists"`
	SystemsUnknown    bool           `json:"systemsUnknown"`
	Groups            []string       `json:"groups"`
	Owners            []named        `json:"owners"`
	Scanners          []string       `json:"scanners"`
	Levels            []string       `json:"levels"`
}

func (s *session) summary(ctx context.Context) (*summary, error) {
	var out summary
	if err := s.client.get(ctx, "/summary", nil, &out); err != nil {
		return nil, err
	}
	if out.CVEs == nil || len(out.Levels) != 5 || len(out.OpenBySeverity) != 5 || len(out.OverdueBySeverity) != 5 {
		return nil, errNotFlawForge
	}
	return &out, nil
}

func (s *session) figures(ctx context.Context, _ values) (object, string, error) {
	f, err := s.summary(ctx)
	if err != nil {
		return nil, "", err
	}
	bySeverity := func(numbers []int) object {
		out := object{}
		for i, level := range f.Levels {
			out[outside(level)] = numbers[i]
		}
		return out
	}
	teams := []string{}
	for _, t := range f.Owners {
		teams = append(teams, t.Name)
	}
	teams, moreTeams := outsideAll(teams, 30)
	groups, moreGroups := outsideAll(f.Groups, 30)
	scanners, _ := outsideAll(f.Scanners, 10)
	out := object{
		"inventory":                       object{"hostsImagesAndApps": f.Hosts, "byKind": f.Kinds, "vulnerabilities": *f.CVEs, "findings": f.Total},
		"openFindings":                    bySeverity(f.OpenBySeverity),
		"pastDue":                         object{"findings": f.Overdue, "hosts": f.LateHosts, "bySeverity": bySeverity(f.OverdueBySeverity)},
		"hostsWithCriticalAwaitingReview": f.CriticalHosts,
		"knownExploited":                  object{"vulnerabilities": f.KEVCVEs, "awaitingReview": f.KEVPending, "findingsPastDue": f.KEVOverdue},
		"awaitingReviewCVEs":              f.PendingCVEs,
		"openButNotReported":              f.Unreported,
		"fixNotConfirmed":                 f.Unconfirmed,
		"fixedInLast30Days":               f.Fixed30,
		"teams":                           teams,
		"groups":                          groups,
		"teamsNotListed":                  moreTeams,
		"groupsNotListed":                 moreGroups,
		"scannersThatReported":            scanners,
	}
	limits := []string{}
	if f.Hosts == 0 {
		limits = append(limits, "FlawForge has no hosts: nothing has been read or uploaded. The zeros do not mean that all is well.")
	}
	if f.NoLists {
		limits = append(limits, "Wazuh shows no installed programs, so nothing can prove that something was fixed.")
	}
	if f.SystemsUnknown {
		limits = append(limits, "It is not known whether Wazuh checks the operating systems of these hosts.")
	}
	if len(limits) > 0 {
		out["limits"] = limits
	}
	return out, "/overview", nil
}

// scope turns team and group into what the server knows them as. A name that it does not know is an error, never an
// empty answer.
func (s *session) scope(ctx context.Context, v values, q url.Values) error {
	team, group := v.text("team"), v.text("group")
	if team == "" && group == "" {
		return nil
	}
	f, err := s.summary(ctx)
	if err != nil {
		return err
	}
	if group != "" {
		if !slices.Contains(f.Groups, group) {
			known, more := outsideAll(f.Groups, 30)
			return fmt.Errorf("there is no group of this name. Groups: %s (and %d more)", strings.Join(known, ", "), more)
		}
		q.Set("group", group)
	}
	if team != "" {
		i := slices.IndexFunc(f.Owners, func(t named) bool { return strings.EqualFold(t.Name, team) || t.ID == team })
		switch {
		case i >= 0:
			q.Set("team", f.Owners[i].ID)
		case team == "none":
			q.Set("team", team)
		default:
			var all []string
			for _, t := range f.Owners {
				all = append(all, t.Name)
			}
			known, more := outsideAll(all, 30)
			return fmt.Errorf("there is no team of this name. Teams: %s (and %d more), or none", strings.Join(known, ", "), more)
		}
	}
	return nil
}

func pageOf(path string, q url.Values) string {
	if len(q) == 0 {
		return path
	}
	return path + "?" + q.Encode()
}

type tally struct {
	Findings  int `json:"findings"`
	Critical  int `json:"critical"`
	Exploited int `json:"exploited"`
	Late      int `json:"late"`
}

type plan struct {
	Kind  string `json:"kind"`
	Hosts int    `json:"hosts"`
	All   tally  `json:"all"`
	Steps []struct {
		tally
		Name        string            `json:"name"`
		Packages    []string          `json:"packages"`
		FixVersions map[string]string `json:"fixVersions"`
		Hosts       int               `json:"hosts"`
		CVEs        int               `json:"cves"`
		First       []string          `json:"first"`
	} `json:"steps"`
	Possible tally `json:"possible"`
	Updates  int   `json:"updates"`
	NoFix    *struct {
		tally
		Hosts    int            `json:"hosts"`
		Why      map[string]int `json:"why"`
		Packages []struct {
			tally
			Name string `json:"name"`
		} `json:"packages"`
		More int `json:"more"`
	} `json:"noFix"`
	Unsupported []struct {
		Name  string `json:"name"`
		Ended string `json:"ended"`
		Hosts int    `json:"hosts"`
	} `json:"unsupported"`
}

func (s *session) thePlan(ctx context.Context, v values, take int) (*plan, url.Values, error) {
	q := url.Values{}
	if err := s.scope(ctx, v, q); err != nil {
		return nil, nil, err
	}
	if kind := v.text("kind"); kind != "" {
		q.Set("kind", kind)
	}
	if take > 0 {
		q.Set("take", strconv.Itoa(take))
	}
	var p plan
	if err := s.client.get(ctx, "/plan", q, &p); err != nil {
		return nil, nil, err
	}
	if p.Steps == nil || p.NoFix == nil {
		return nil, nil, errNotFlawForge
	}
	return &p, q, nil
}

// versions says which versions repair something. The families of systems are told only with the names.
func (s *session) versions(byFamily map[string]string) any {
	if s.names {
		out := map[string]string{}
		for family, version := range byFamily {
			if len(out) < 8 {
				out[outside(family)] = outside(version)
			}
		}
		return out
	}
	all := []string{}
	for _, version := range byFamily {
		all = append(all, version)
	}
	slices.Sort(all)
	out, _ := outsideAll(all, 5)
	return out
}

func (s *session) plan(ctx context.Context, v values) (object, string, error) {
	p, q, err := s.thePlan(ctx, v, v.number("take", 5))
	if err != nil {
		return nil, "", err
	}
	steps := []object{}
	for _, x := range p.Steps {
		step := object{"update": outside(x.Name), "repairedByVersion": s.versions(x.FixVersions), "hosts": x.Hosts, "vulnerabilities": x.CVEs,
			"removes": x.tally}
		if len(x.Packages) > 1 {
			packages, more := outsideAll(x.Packages, 6)
			step["packages"], step["packagesNotListed"] = packages, more
		}
		if s.names {
			first, _ := outsideAll(x.First, 5)
			step["someOfTheHosts"] = first
		}
		steps = append(steps, step)
	}
	removed := tally{}
	for _, x := range p.Steps {
		removed.Findings += x.Findings
		removed.Critical += x.Critical
		removed.Exploited += x.Exploited
		removed.Late += x.Late
	}
	return object{"planFor": outside(p.Kind), "hostsInScope": p.Hosts, "openFindings": p.All, "updatesInOrder": steps,
		"theseRemoveTogether": removed, "allKnownUpdatesRemove": p.Possible, "updatesNotListed": max(p.Updates-len(p.Steps), 0),
		"noUpdateKnownFor": p.NoFix.tally, "meaningOfLate": "past the due date"}, pageOf("/plan", q), nil
}

func (s *session) noFix(ctx context.Context, v values) (object, string, error) {
	p, q, err := s.thePlan(ctx, v, 0)
	if err != nil {
		return nil, "", err
	}
	limit := v.number("limit", 10)
	packages, more := []object{}, p.NoFix.More
	for _, x := range p.NoFix.Packages {
		if len(packages) < limit {
			packages = append(packages, object{"package": outside(x.Name), "counts": x.tally})
		} else {
			more++
		}
	}
	why := object{}
	for reason, n := range p.NoFix.Why {
		why[outside(reason)] = n
	}
	ended := 0
	systems := []object{}
	for _, x := range p.Unsupported {
		ended += x.Hosts
		if s.names && len(systems) < 10 {
			systems = append(systems, object{"system": outside(x.Name), "supportEnded": outside(x.Ended), "hosts": x.Hosts})
		}
	}
	out := object{"planFor": outside(p.Kind), "noUpdateKnownFor": p.NoFix.tally, "hostsWithSuchFindings": p.NoFix.Hosts, "reasonsOfScanners": why,
		"packages": packages, "packagesNotListed": more, "systemsPastEndOfSupport": object{"systems": len(p.Unsupported), "hosts": ended}}
	if s.names {
		out["unsupportedSystems"] = systems
	}
	return out, pageOf("/plan", q), nil
}

var cveID = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*(-[A-Za-z0-9]+){1,5}$`)

var openStates = []string{"needs-review", "investigating", "remediation-required"}

type cveHost struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	OS       string   `json:"os"`
	Group    string   `json:"group"`
	Team     *string  `json:"team"`
	Severity string   `json:"severity"`
	CVSS     *float64 `json:"cvss"`
	State    string   `json:"state"`
	Overdue  bool     `json:"overdue"`
	Due      *string  `json:"due"`
	NoFix    string   `json:"noFix"`
}

type fixed struct {
	Version string `json:"version"`
	Exact   bool   `json:"exact"`
}

func (s *session) vulnerability(ctx context.Context, v values) (object, string, error) {
	id := strings.TrimSpace(v.text("id"))
	if len(id) > 40 || !cveID.MatchString(id) {
		return nil, "", errors.New("id is such as CVE-2026-1000")
	}
	if strings.HasPrefix(strings.ToUpper(id), "CVE-") {
		id = strings.ToUpper(id)
	}
	var d struct {
		ID    string    `json:"id"`
		Pkg   string    `json:"pkg"`
		Hosts []cveHost `json:"hosts"`
		KEV   *struct {
			Added      string `json:"added"`
			Ransomware bool   `json:"ransomware"`
		} `json:"kev"`
		EPSS *struct {
			Score float64 `json:"score"`
		} `json:"epss"`
	}
	path := "/vulnerabilities/" + url.PathEscape(id)
	if err := s.client.get(ctx, path, nil, &d); errors.Is(err, notThere) {
		return object{"id": id, "found": false, "meaning": "No scanner that FlawForge reads reports this vulnerability on any host now. That is not proof that no host has it."}, "/vulnerabilities", nil
	} else if err != nil {
		return nil, "", err
	}
	if d.ID == "" || d.Hosts == nil {
		return nil, "", errNotFlawForge
	}
	f, err := s.summary(ctx)
	if err != nil {
		return nil, "", err
	}
	teamName := map[string]string{}
	for _, t := range f.Owners {
		teamName[t.ID] = t.Name
	}
	states, severities, groups, teams := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	openHosts := map[string]bool{}
	open, overdue, noFix := 0, 0, 0
	worst, cvss, due := -1, (*float64)(nil), ""
	for _, h := range d.Hosts {
		states[outside(h.State)]++
		if !slices.Contains(openStates, h.State) {
			continue
		}
		open++
		openHosts[h.ID] = true
		severities[outside(h.Severity)]++
		if rank := slices.IndexFunc(f.Levels, func(l string) bool { return strings.EqualFold(l, h.Severity) }); rank > worst {
			worst = rank
		}
		if h.CVSS != nil && (cvss == nil || *h.CVSS > *cvss) {
			cvss = h.CVSS
		}
		groups[cmp.Or(outside(h.Group), "(no group)")]++
		if h.Team == nil {
			teams["(no team)"]++
		} else {
			teams[cmp.Or(outside(teamName[*h.Team]), "(unknown team)")]++
		}
		if h.Overdue {
			overdue++
		}
		if h.NoFix != "" {
			noFix++
		}
		if h.Due != nil && (due == "" || *h.Due < due) {
			due = *h.Due
		}
	}
	out := object{"id": outside(d.ID), "found": true, "package": outside(d.Pkg), "hosts": len(d.Hosts), "hostsOpen": open, "hostsByState": states,
		"openHostsBySeverity": severities, "openHostsByGroup": most(groups, 15), "openHostsByTeam": most(teams, 15), "openHostsPastDue": overdue,
		"openHostsWithoutKnownUpdate": noFix, "knownExploited": d.KEV != nil}
	if worst >= 0 {
		out["highestSeverity"] = outside(f.Levels[worst])
	}
	if cvss != nil {
		out["highestCvss"] = *cvss
	}
	if due != "" {
		out["earliestDueDate"] = outside(due)
	}
	if d.KEV != nil {
		out["onExploitedListSince"], out["usedByRansomware"] = outside(d.KEV.Added), d.KEV.Ransomware
	}
	if d.EPSS != nil {
		out["chanceOfExploitationEPSS"] = d.EPSS.Score
	}
	if open > 0 {
		out["repairedBy"] = s.repairs(ctx, path, openHosts)
	}
	if s.names {
		rows := slices.DeleteFunc(slices.Clone(d.Hosts), func(h cveHost) bool { return !slices.Contains(openStates, h.State) })
		hosts := []object{}
		for _, h := range rows[:min(len(rows), 20)] {
			hosts = append(hosts, object{"name": outside(h.Name), "system": outside(h.OS), "severity": outside(h.Severity), "pastDue": h.Overdue})
		}
		out["openHosts"], out["openHostsNotListed"] = hosts, len(rows)-len(hosts)
	}
	return out, path, nil
}

// most keeps the largest counts and adds the others up.
func most(counts map[string]int, keep int) object {
	names := make([]string, 0, len(counts))
	for name := range counts {
		names = append(names, name)
	}
	slices.SortFunc(names, func(a, b string) int { return cmp.Or(counts[b]-counts[a], strings.Compare(a, b)) })
	out := object{}
	for i, name := range names {
		if i < keep {
			out[name] = counts[name]
		} else {
			others, _ := out["(others)"].(int)
			out["(others)"] = others + counts[name]
		}
	}
	return out
}

// repairs says which package and version repairs a vulnerability, from the installed packages of the open hosts.
func (s *session) repairs(ctx context.Context, path string, open map[string]bool) any {
	var d struct {
		Info *struct {
			Truncated bool `json:"truncated"`
		} `json:"info"`
		Installed map[string][]struct {
			Pkg string `json:"pkg"`
			Fix *fixed `json:"fix"`
		} `json:"installed"`
	}
	if err := s.client.get(ctx, path+"/details", nil, &d); err != nil || d.Installed == nil {
		return "not known: the details could not be read"
	}
	hosts := map[[2]string]map[string]bool{}
	named := map[string]bool{}
	for host, packages := range d.Installed {
		if !open[host] {
			continue
		}
		for _, p := range packages {
			named[host] = true
			version := "no version named"
			if p.Fix != nil {
				if version = outside(p.Fix.Version); p.Fix.Exact {
					version = "update to " + version + " or newer"
				} else {
					version = "update to newer than " + version
				}
			}
			key := [2]string{outside(p.Pkg), version}
			if hosts[key] == nil {
				hosts[key] = map[string]bool{}
			}
			hosts[key][host] = true
		}
	}
	keys := make([][2]string, 0, len(hosts))
	for key := range hosts {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b [2]string) int {
		return cmp.Or(len(hosts[b])-len(hosts[a]), strings.Compare(a[0], b[0]), strings.Compare(a[1], b[1]))
	})
	list := []object{}
	for _, key := range keys[:min(len(keys), 12)] {
		list = append(list, object{"package": key[0], "version": key[1], "hosts": len(hosts[key])})
	}
	out := object{"updates": list, "notListed": len(keys) - len(list), "openHostsWithoutNamedPackage": len(open) - len(named)}
	if len(keys) == 0 {
		out["meaning"] = "No scanner names the installed package, so which version fixes it is not known."
	}
	if d.Info != nil && d.Info.Truncated {
		out["incomplete"] = "The scanner sent only a part of a long list, so there can be more."
	}
	return out
}

func (s *session) findings(ctx context.Context, v values) (object, string, error) {
	q := url.Values{}
	if err := s.scope(ctx, v, q); err != nil {
		return nil, "", err
	}
	if kind := v.text("kind"); kind != "" {
		q.Set("kind", kind)
	}
	q.Set("state", cmp.Or(v.text("status"), "open"))
	for name, as := range map[string]string{"severity": "severity", "package": "pkg"} {
		if text := v.text(name); text != "" {
			q.Set(as, text)
		}
	}
	for name, as := range map[string]string{"exploited": "kev", "past_due": "overdue"} {
		if yes, _ := v[name].(bool); yes {
			q.Set(as, "yes")
		}
	}
	if yes, has := v["update_available"].(bool); has {
		q.Set("fix", map[bool]string{true: "yes", false: "no"}[yes])
	}
	page := pageOf("/vulnerabilities", q)
	limit := v.number("limit", 10)
	q.Set("limit", strconv.Itoa(limit))
	var list struct {
		Items []struct {
			ID       string           `json:"id"`
			Pkg      string           `json:"pkg"`
			Multiple bool             `json:"multiple"`
			Severity string           `json:"severity"`
			CVSS     *float64         `json:"cvss"`
			Total    int              `json:"total"`
			Overdue  int              `json:"overdue"`
			Due      *string          `json:"due"`
			KEV      bool             `json:"kev"`
			Fixes    map[string]fixed `json:"fixes"`
			NoFix    int              `json:"noFix"`
		} `json:"items"`
		Total    *int `json:"total"`
		Findings int  `json:"findings"`
	}
	if err := s.client.get(ctx, "/vulnerabilities", q, &list); err != nil {
		return nil, "", err
	}
	if list.Items == nil || list.Total == nil {
		return nil, "", errNotFlawForge
	}
	items := []object{}
	for _, x := range list.Items[:min(len(list.Items), limit)] {
		versions := map[string]string{}
		for family, fix := range x.Fixes {
			versions[family] = fix.Version
		}
		item := object{"id": outside(x.ID), "package": outside(x.Pkg), "severity": outside(x.Severity), "cvss": x.CVSS, "hosts": x.Total, "hostsPastDue": x.Overdue,
			"knownExploited": x.KEV, "repairedByVersion": s.versions(versions), "hostsWithoutKnownUpdate": x.NoFix}
		if x.Multiple {
			item["morePackages"] = true
		}
		if x.Due != nil {
			item["due"] = outside(*x.Due)
		}
		items = append(items, item)
	}
	out := object{"vulnerabilities": *list.Total, "findings": list.Findings, "listed": items, "notListed": *list.Total - len(items)}
	if *list.Total == 0 {
		out["meaning"] = "Nothing that FlawForge knows passes this filter. A package is found by its exact name only."
	}
	return out, page, nil
}

func (s *session) host(ctx context.Context, v values) (object, string, error) {
	name := strings.TrimSpace(v.text("name"))
	var list struct {
		Items []struct {
			ID    string `json:"id"`
			Name  string `json:"name"`
			Group string `json:"group"`
		} `json:"items"`
		Total *int `json:"total"`
	}
	if err := s.client.get(ctx, "/hosts", url.Values{"q": {name}, "limit": {"200"}}, &list); err != nil {
		return nil, "", err
	}
	if list.Items == nil || list.Total == nil {
		return nil, "", errNotFlawForge
	}
	var ids, similar []string
	for _, h := range list.Items {
		if strings.EqualFold(h.Name, name) {
			ids = append(ids, h.ID)
		} else {
			similar = append(similar, h.Name)
		}
	}
	search := pageOf("/hosts", url.Values{"q": {name}})
	if len(ids) == 0 {
		similar, _ = outsideAll(similar, 10)
		meaning := "FlawForge has no host of exactly this name."
		if *list.Total > len(list.Items) {
			meaning = "So many hosts have this in their name that not all were looked at. Look at the page."
		}
		return object{"found": false, "similarNames": similar, "meaning": meaning}, search, nil
	}
	var h struct {
		Name     string  `json:"name"`
		Kind     string  `json:"kind"`
		Group    string  `json:"group"`
		OS       string  `json:"os"`
		TeamName *string `json:"teamName"`
		Total    int     `json:"total"`
		Open     int     `json:"open"`
		Critical int     `json:"critical"`
		Overdue  int     `json:"overdue"`
		Reported *string `json:"reported"`
		Support  []struct {
			Name  string `json:"name"`
			Ends  string `json:"ends"`
			State string `json:"state"`
		} `json:"support"`
		CVEs []struct {
			ID       string  `json:"id"`
			Severity string  `json:"severity"`
			State    string  `json:"state"`
			Overdue  bool    `json:"overdue"`
			KEV      bool    `json:"kev"`
			Due      *string `json:"due"`
			Packages []struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"packages"`
		} `json:"cves"`
	}
	path := "/hosts/" + url.PathEscape(strings.NewReplacer("~", "~0", "/", "~1").Replace(ids[0]))
	if err := s.client.get(ctx, path, nil, &h); err != nil {
		return nil, "", err
	}
	if h.CVEs == nil {
		return nil, "", errNotFlawForge
	}
	levels := []string{"unknown", "low", "medium", "high", "critical"}
	rows := h.CVEs[:0]
	for _, x := range h.CVEs {
		if slices.Contains(openStates, x.State) {
			rows = append(rows, x)
		}
	}
	yes := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	open := len(rows)
	order := make([]int, open)
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		x, y := rows[a], rows[b]
		return cmp.Or(yes(y.KEV)-yes(x.KEV), slices.Index(levels, y.Severity)-slices.Index(levels, x.Severity), yes(y.Overdue)-yes(x.Overdue), strings.Compare(x.ID, y.ID))
	})
	items := []object{}
	for _, i := range order[:min(open, v.number("limit", 15))] {
		x := rows[i]
		var packages []string
		for _, p := range x.Packages {
			packages = append(packages, strings.TrimSpace(p.Name+" "+p.Version))
		}
		installed, _ := outsideAll(packages, 3)
		items = append(items, object{"id": outside(x.ID), "severity": outside(x.Severity), "state": outside(x.State), "pastDue": x.Overdue, "knownExploited": x.KEV, "installed": installed})
	}
	support := []object{}
	for _, x := range h.Support {
		if len(support) < 5 && x.State != "later" {
			support = append(support, object{"name": outside(x.Name), "ends": outside(x.Ends), "state": outside(x.State)})
		}
	}
	out := object{"found": true, "name": outside(h.Name), "kind": outside(h.Kind), "system": outside(h.OS), "group": outside(h.Group),
		"openFindings": open, "criticalAwaitingReview": h.Critical, "pastDue": h.Overdue, "support": support, "worstFirst": items, "openNotListed": open - len(items)}
	if h.TeamName != nil {
		out["team"] = outside(*h.TeamName)
	}
	if h.Reported != nil {
		out["lastReport"] = outside(*h.Reported)
	}
	if len(ids) > 1 {
		out["warning"] = fmt.Sprintf("%d hosts have this name. This is one of them; see the page for the others.", len(ids))
		return out, search, nil
	}
	return out, path, nil
}

type compared struct {
	Then *int `json:"then"`
	Now  *int `json:"now"`
}

type causes struct {
	Packages []struct {
		Pkg      string `json:"pkg"`
		Hosts    int    `json:"hosts"`
		Findings int    `json:"findings"`
		Critical int    `json:"critical"`
	} `json:"packages"`
	Findings int `json:"findings"`
	Critical int `json:"critical"`
}

func (c *causes) said() object {
	packages := []object{}
	for _, p := range c.Packages[:min(len(c.Packages), 5)] {
		packages = append(packages, object{"package": outside(p.Pkg), "findings": p.Findings, "critical": p.Critical, "hosts": p.Hosts})
	}
	return object{"findings": c.Findings, "critical": c.Critical, "mostFromPackages": packages}
}

func (s *session) changed(ctx context.Context, v values) (object, string, error) {
	days := v.number("days", 7)
	now := time.Now().UTC()
	q := url.Values{"period": {"dates"}, "from": {now.AddDate(0, 0, 1-days).Format(time.DateOnly)}, "to": {now.Format(time.DateOnly)}}
	var m struct {
		Period *struct {
			First string `json:"first"`
			Last  string `json:"last"`
		} `json:"period"`
		Since     *string  `json:"since"`
		Open      compared `json:"open"`
		Critical  compared `json:"critical"`
		Exploited compared `json:"exploited"`
		Overdue   compared `json:"overdue"`
		Fixes     struct {
			Fixed      int  `json:"fixed"`
			OnTime     int  `json:"ontime"`
			MedianDays *int `json:"medianDays"`
			Reopened   int  `json:"reopened"`
		} `json:"fixes"`
		Repairs struct {
			CameBack int `json:"cameBack"`
			Unproven int `json:"unproven"`
		} `json:"repairs"`
		Fixed causes `json:"fixed"`
		New   causes `json:"new"`
		Hosts struct {
			compared
			Joined int `json:"joinedCount"`
			Left   int `json:"leftCount"`
		} `json:"hosts"`
	}
	if err := s.client.get(ctx, "/comparison", q, &m); err != nil {
		return nil, "", err
	}
	if m.Period == nil {
		return nil, "", errNotFlawForge
	}
	out := object{"from": outside(m.Period.First), "to": outside(m.Period.Last), "open": m.Open, "critical": m.Critical, "knownExploited": m.Exploited,
		"pastDue": m.Overdue, "fixed": m.Fixes.Fixed, "fixedInTime": m.Fixes.OnTime, "medianDaysToFix": m.Fixes.MedianDays, "cameBack": m.Fixes.Reopened,
		"newFindings": m.New.said(), "fixedByPackage": m.Fixed.said(),
		"hosts":   object{"then": m.Hosts.Then, "now": m.Hosts.Now, "joined": m.Hosts.Joined, "left": m.Hosts.Left},
		"meaning": "null means that it is not known, not zero. fixed are only fixes with a proof whose finding did not come back in this time. Findings that left without proof of a repair do not count as fixed."}
	out["notCountedAsFixed"] = object{"foundAgainLater": m.Repairs.CameBack, "withoutRecordOfWhatWasSeen": m.Repairs.Unproven}
	if m.Since != nil {
		out["historyBeginsOn"] = outside(*m.Since)
	}
	return out, pageOf("/reports/summary", q), nil
}
