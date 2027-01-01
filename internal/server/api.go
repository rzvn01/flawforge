package server

import (
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/columns"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
	"github.com/rzvn01/flawforge/internal/vex"
	"github.com/rzvn01/flawforge/internal/xlsx"
)

// This is the whole API: one line for each thing that can be asked or changed. Who gets through to it stands in the same
// line and nowhere else, see admit in http.go; docs/api.md explains the form, and /api/v1/openapi.json is made of it.
// Everything is for the people who are signed in unless the line says more or less.

const v1 = "/api/v1"

// who may do something. A token that reads is a reader, and only for GET.
type who int

const (
	readers who = iota
	analysts
	admins
	accountAdmins // where FlawForge has accounts of its own
	anybody       // also strangers: there is nothing in it about this installation
)

// entry is one line.
type entry struct {
	at   string // method and path
	does route
	who  who
	team forTeam // what somebody gets who sees only the hosts of some teams

	page    bool // a page for people: strangers get the sign-in
	early   bool // also with a temporary password that is not replaced yet
	scripts bool // also a token for reports, which leads to nothing else
	decides bool // also a token that decides
	// Only the token of a calendar, in the address.
	calendar bool
	free     bool // is not counted as a change, because it is none
	upload   bool // takes a file as it is
	nothing  bool // is not there, and only says so

	// The public demo.
	off    string // why it is not there
	shared bool   // what all visitors share can answer, so it needs no copy
	export bool   // takes long
	bySelf bool   // a page that is only open asks for it

	// What the description says, and what is checked before the work begins.
	about  string
	params []param
	takes  reflect.Type // the body
	gives  reflect.Type // the answer; nil for none
	kind   string       // of an answer that is not JSON
	status int          // 200 unless it says something else
	codes  []int        // errors besides those that everything can have
}

func (e *entry) method() string { method, _, _ := strings.Cut(e.at, " "); return method }
func (e *entry) path() string   { _, path, _ := strings.Cut(e.at, " "); return path }

// changes tells whether it changes something, or could.
func (e *entry) changes() bool { return e.method() != http.MethodGet }

func of[T any]() reflect.Type { return reflect.TypeFor[T]() }

// param is a parameter behind the question mark. Others are refused, so that a typing error does not list everything.
type param struct {
	name, about string
	words       []string // the only values
	many        bool     // several of them, with commas
	yes         bool     // true or false
	from, to    int      // a whole number
	day         bool
	needed      bool
	as          string   // its name inside of the program
	columns     []string // filters for these columns
}

func (p param) with(change func(*param)) param { change(&p); return p }

// inColumns is the parameter with the filters in the headings of a list.
func inColumns(names []string) param {
	return param{name: "columns", columns: names, about: "What the rows say in single columns, as JSON: {\"" + names[0] + "\":{\"text\":\"part of it\"}}. Instead of text, or with it, only has a list of whole texts and not has those to leave out. The texts are those of the page. Columns: " + strings.Join(names, ", ") + "."}
}

func wordsOf[T ~string](all []T, more ...string) (out []string) {
	for _, text := range all {
		out = append(out, triage.Word(text))
	}
	return append(out, more...)
}

func sorts(names ...string) []param {
	return []param{{name: "sort", words: names, about: "What the list is sorted by."}, {name: "direction", words: []string{"asc", "desc"}, about: "The default is desc."}}
}

var (
	kinds = []string{"host", "image", "app"}

	pLimit     = param{name: "limit", from: 1, to: 500, about: "How many items."}
	pOffset    = param{name: "offset", from: 0, to: 1 << 30, about: "How many to leave out at the start."}
	paged      = []param{pLimit, pOffset}
	pSearch    = param{name: "q", about: "Part of a name. Upper and lower case are the same."}
	pState     = param{name: "state", words: wordsOf(triage.States, "open", "in-progress"), many: true, about: "Review status. open is needs-review, investigating and remediation-required together; in-progress is the last two."}
	pSeverity  = param{name: "severity", words: wordsOf(triage.Levels), many: true, about: "Severity."}
	pKEV       = param{name: "kev", yes: true, about: "Only known exploited vulnerabilities."}
	pOverdue   = param{name: "overdue", yes: true, about: "Only findings past their due date."}
	pFix       = param{name: "fix", words: append([]string{"yes", "no"}, triage.NoFixes...), about: "yes: only findings that an update removes. no: only those that none removes. The other words are the reasons a scanner gives for having no fix."}
	pDoubt     = param{name: "unconfirmed", yes: true, about: "Only findings that were marked as fixed and are still reported."}
	pGone      = param{name: "unreported", yes: true, about: "Only findings that nobody reports any more and that are not proven to be fixed."}
	pWhy       = param{name: "why", words: triage.Whys, about: "Only findings that nobody reports any more, for this reason: too-much-gone says that so much was gone at once that the scanner may have left it out."}
	pTaken     = param{name: "taken", words: app.HeldWords, about: "Only findings that the person who asks has taken, that somebody has, or that nobody has."}
	pMatch     = param{name: "match", words: []string{"any", "all"}, about: "How kev, overdue and mine go together: all, which is the default, lists what fits each of those that are set, and any what fits one of them."}
	pMine      = param{name: "mine", yes: true, about: "Only hosts of the teams of the person who asks."}
	pGroup     = param{name: "group", about: "Host group."}
	pTeam      = param{name: "team", about: "ID of the owner team, or none for hosts without one."}
	pPackage   = param{name: "pkg", about: "Package."}
	pHost      = param{name: "host", about: "ID of a host."}
	pScanner   = param{name: "scanner", as: "source", about: "Name of the scanner that reports it."}
	pKind      = param{name: "kind", as: "asset", words: kinds, about: "What it is."}
	pVersions  = param{name: "versions", words: []string{"newest"}, about: "Leaves out images that a newer version has replaced and that nothing is known to run, and all but one tag of the same build."}
	pUpdate    = param{name: "update", about: "The key of a step of the plan."}
	pOnly      = param{name: "update", about: "Only this update, by its key or another of its packages, wherever it is in the plan and with the figures that it has there. There is no step when no open finding needs it."}
	pWindow    = param{name: "window", about: "Maintenance window, as it is written for the hosts."}
	pSystem    = param{name: "system", about: "The full name of an operating system with its edition and version, as the plan has them: Windows 10 Pro 22H2 (build 19045)."}
	pCritical  = param{name: "critical", yes: true, about: "Only business-critical hosts."}
	pExposed   = param{name: "exposed", yes: true, about: "Only hosts that can be reached from the internet, as the host facts say."}
	pFirst     = param{name: "first", words: []string{"critical"}, about: "Critical findings before known exploited ones."}
	pTake      = param{name: "take", about: "How many updates: 1 to 50, a share of the critical findings such as 90%, or all. The default is 5. With of=systems it is always all, because every system is listed with all of its findings."}
	pOf        = param{name: "of", words: []string{"programs", "systems", "ends", "nofix"}, about: "Only updates of programs, or only those of operating systems and kernels. ends: no updates, but what has no support for long. nofix: no updates, but what no update removes."}
	pFind      = param{name: "find", about: "Only updates or systems with this in their name. Upper and lower case are the same."}
	pRisk      = param{name: "risk", words: []string{"exploited", "critical", "late"}, about: "Only updates or systems with known exploited, critical or past due findings."}
	pSupport   = param{name: "support", words: []string{"ended", "soon", "depends", "paid", "stays", "unknown"}, about: "Hosts with a system or program whose support has ended, ends soon, depends on an edition that no scanner names, is paid for, or that stays without it on purpose. unknown: there is no date for the system."}
	pStep      = []param{{name: "update", about: "Only what this update removes: its key. first, take, of, kind, versions, group, team, window, system and critical say which plan."}, {name: "unfixed", about: "Only what no update of that plan removes, for this package, or with operating-system for the systems themselves."}, pFirst, pTake, pOf, pFind, pRisk}
	pNarrow    = slices.Concat([]param{pState, pSeverity, pKEV, pOverdue, pMatch, pFix, pDoubt, pGone, pWhy, pMine, pTaken, pGroup, pTeam, pPackage, pHost, pScanner, pKind, pVersions, pWindow, pSystem, pCritical, pExposed}, pStep)
	pCVEs      = slices.Concat([]param{pSearch, inColumns(app.ColumnNames(""))}, pNarrow, sorts("id", "pkg", "scanner", "severity", "score", "hosts", "critical", "high", "medium", "low", "unknown", "epss", "due"))
	pHosts     = slices.Concat([]param{pSearch, inColumns(app.ColumnNames("assets")), pGroup, pTeam, pMine, pGone, pRestart, pScanner, pKind, pVersions, pWindow, pSystem, {name: "software", about: "The key of an update of the plan: only hosts that need it."}, {name: "version", about: "Only with software: those with this installed version."}, {name: "agent", words: []string{"active", "disconnected", "never-connected", "pending", "removed", "stale", "no-data", "system-unchecked", "list-incomplete", "findings-old", "not-judged", "kernel-gap"}, about: "kernel-gap: Wazuh can lack flaws of the kernel, on Red Hat Enterprise Linux 9 and CentOS Stream 9. findings-old: Wazuh reports findings about versions that are not installed any more. not-judged: Wazuh reports nothing for a version that has findings on most other hosts with the same system. list-incomplete: packages that every system needs are missing in the list of its programs. State of the Wazuh agent. stale: out of date. no-data: Wazuh has no vulnerability data. system-unchecked: Wazuh reports no flaw of the system itself on any host with this system."}, {name: "product", about: "Hosts with this system or program, by the name that it has in ends of the plan. With support, in that state."}, pSupport, {name: "scan", words: []string{"not", "unknown"}, about: "not: no scanner looked at the host in the last scanDays days. unknown: it is not known whether one did."}, {name: "context", words: []string{"critical", "exposed", "control", "window"}, about: "Business-critical, reachable from the internet, with a compensating control, or with a maintenance window."}}, sorts("name", "group", "os", "kind", "reported", "team", "agent", "seen", "total", "critical", "pending", "overdue", "unreported", "scanner", "restart"))
	pPackages  = slices.Concat([]param{pSearch, inColumns(app.ColumnNames("packages")), pScanner, pKind, pVersions}, sorts("pkg", "scanner", "version", "severity", "overdue", "pending", "critical", "hosts", "cves", "kev", "due"))
	pOthers    = slices.Concat([]param{pSearch, inColumns(app.ColumnNames("others")), {name: "host", about: "Only this host, by its ID."}, pScanner, pSeverity}, sorts("result", "severity", "scanner", "host", "where", "scanned"))
	pChecks    = slices.Concat([]param{pSearch, inColumns(app.ColumnNames("sca")), {name: "policy", about: "ID of a policy."}}, sorts("check", "policy", "failing", "compliance"))
	pTickets   = slices.Concat([]param{pSearch, inColumns(app.ColumnNames("tickets")), {name: "open", yes: true, about: "Only tickets with a host that still has the vulnerability."}, {name: "update", about: "Only tickets for a step of the plan, by its key."}}, sorts("ticket", "cve", "title", "state", "team", "created", "by", "left"))
	pAssets    = slices.Concat([]param{pSearch, inColumns(slices.Sorted(maps.Keys(reportedSays))), pScanner, pKind, {name: "old", yes: true, about: "Only assets without a new report for a long time."}, {name: "connection", about: "ID of the connection that fetched the report."}, {name: "handed", yes: true, about: "Only what people and scripts uploaded."}, {name: "perhaps", yes: true, about: "Only hosts that may be the same machine as another one, or that were joined although something contradicts."}}, sorts("name", "address", "scanner", "joined", "findings", "scanned", "report"))
	pPlan      = []param{{name: "host", about: "Only what this host needs, by its ID."}, pKind, pVersions, pGroup, pTeam, pWindow, pSystem, pCritical, pFirst, pTake, pOf, pFind, pRisk, pSupport}
	pDays      = param{name: "days", words: []string{"30", "90", "365"}, about: "The default is 30."}
	pChange    = param{name: "change", words: []string{store.Fixed, store.Reopened}, about: "Only the fixes that count, or only what came back."}
	pPeriod    = []param{{name: "period", words: []string{"30", "month", "quarter", "dates"}, about: "The last 30 days, the last whole month or quarter, or from and to."}, {name: "from", day: true, about: "First day."}, {name: "to", day: true, about: "Last day."}, pTeam, pGroup}
	pChanges   = slices.Concat([]param{pDays, pChange, pTeam, inColumns(store.ChangeColumns)}, sorts("day", "kind", "cve", "host", "severity", "days"))
	pDecisions = slices.Concat([]param{inColumns(app.ColumnNames("events")), {name: "q", about: "Part of a vulnerability, an owner, a note or the name of a host. A whole host name also finds what holds there because of a group or a rule. Upper and lower case are the same."},
		{name: "list", as: "kind", words: []string{"active", "rules", "expiring", "approvals", "my-teams"}, about: "Which decisions: in force for a fixed set of hosts (the default), rules that also cover future hosts, those that end soon, those that wait for approval, or those of the own teams."},
		{name: "history", as: "audit", yes: true, about: "With active: everything that was ever saved, also what is over."},
		{name: "days", from: 1, to: 365, about: "With expiring: how soon. The default is 14."},
		{name: "work", as: "open", words: []string{"open", "overdue"}, about: "With my-teams: only open work, or only with hosts that are past due."},
		{name: "approvable", as: "approve", yes: true, about: "With approvals: only what the person who asks can approve."},
		{name: "covers", words: []string{"nothing"}, about: "Only decisions in force that cover no finding now. empty says why. None of them goes by itself."}}, sorts("cve", "scope", "state", "note", "owner", "saved", "hosts", "due", "expires"))
)

const (
	noUploads  = "Uploads are off in this demo."
	noAssets   = "Changing the reports is off in this demo."
	noTokens   = "API tokens are off in this demo."
	noChecks   = "Accepting an insecure setting is off in this demo."
	noRatings  = "Ratings of your own are off in this demo."
	noAccounts = "Accounts are off in this demo."
)

var calls = []entry{
	{at: "GET /api/v1/calendar.ics", team: closed, does: (*Server).calendar, calendar: true, off: noTokens, kind: "text/calendar", params: []param{{name: "token", about: "The token of a calendar. It makes the address a secret."}}, about: "Deadlines as a calendar (iCalendar): numbers only, no hosts and no CVEs. Only the token of a calendar gets it"},
	{at: "GET /api/v1/summary", team: sorted, does: (*Server).summary, early: true, bySelf: true, gives: of[summary](), about: "The figures and settings that every page needs"},
	{at: "GET /api/v1/me", team: ownOnly, does: (*Server).me, early: true, gives: of[auth.User](), about: "Who is asking"},
	{at: "PUT /api/v1/me/password", team: ownOnly, does: (*Server).password, early: true, off: noAccounts, takes: of[passwordChange](), status: 204, about: "Change the own password", codes: []int{409}},
	{at: "PUT /api/v1/me/start-page", team: ownOnly, does: (*Server).startPage, takes: of[startPage](), status: 204, about: "Choose the page that opens first"},
	{at: "GET /api/v1/me/appearance", team: ownOnly, does: (*Server).showLook, early: true, gives: of[currentLook](), about: "How the pages look for the person who asks, and for everybody"},
	{at: "PUT /api/v1/me/appearance", team: ownOnly, does: (*Server).chooseLook, takes: of[ownLook](), gives: of[currentLook](), about: "Choose how the pages look. What is null or missing is as for everybody"},
	{at: "GET /api/v1/about", team: sorted, does: (*Server).about, gives: of[about](), about: "Version, sources and how old the data is"},
	{at: "GET /api/v1/sync", team: sorted, does: (*Server).syncNow, bySelf: true, gives: of[syncing](), about: "When Wazuh and the other connected scanners were read, and when they are read again"},
	{at: "POST /api/v1/sync", team: closed, does: (*Server).startSync, who: analysts, shared: true, gives: of[syncing](), status: 202, about: "Have Wazuh and the other connected scanners read now", codes: []int{409}},

	{at: "GET /api/v1/vulnerabilities", team: inView, does: (*Server).vulnerabilities, params: slices.Concat(pCVEs, paged), gives: of[vulnerabilityPage](), about: "Vulnerabilities, each with the figures of the hosts that the filters let through"},
	{at: "GET /api/v1/vulnerabilities/{cve}", team: inView, does: (*Server).vulnerability, params: slices.Concat([]param{pSearch, pPackage, pFix, pKind, pVersions, pGroup, pTeam, pWindow, pSystem, pCritical, pExposed}, pStep), gives: of[vulnerabilityDetail](), about: "One vulnerability with all hosts that have it and its decisions"},
	{at: "GET /api/v1/vulnerabilities/{cve}/details", team: closed, does: (*Server).cveInfo, gives: of[scannerDetails](), about: "What the scanners say about it: description, links, and the installed packages of each host"},
	{at: "GET /api/v1/vulnerabilities/{cve}/hosts", team: inView, does: (*Server).hostsWith, params: slices.Concat([]param{pSearch, pState, pSeverity, pOverdue, pFix, pGroup, pTeam, pScanner, pKind}, paged), gives: of[page[hostWith]](), about: "The hosts that have it"},
	{at: "GET /api/v1/vulnerabilities/{cve}/hosts/{id}", team: closed, does: (*Server).whyHere, gives: of[app.Because](), about: "Why one host has it: the packages and versions, the limit and who says it, where it was found, when each scanner last looked, and what would close it"},
	{at: "GET /api/v1/vulnerabilities/{cve}/changes", team: closed, does: (*Server).changesOfCVE, params: paged, gives: of[page[change]](), about: "Where it was fixed and where it came back, the latest 200"},
	{at: "GET /api/v1/vulnerabilities/{cve}/comments", team: closed, does: (*Server).comments, params: paged, gives: of[page[comment]](), about: "The discussion"},
	{at: "POST /api/v1/vulnerabilities/{cve}/comments", team: closed, does: (*Server).addComment, who: analysts, takes: of[newComment](), gives: of[comment](), status: 201, about: "Add a comment"},
	{at: "GET /api/v1/vulnerabilities/{cve}/comments/{id}", team: closed, does: (*Server).showComment, gives: of[comment](), about: "One comment"},
	{at: "DELETE /api/v1/vulnerabilities/{cve}/comments/{id}", team: closed, does: (*Server).deleteComment, who: analysts, status: 204, about: "Delete a comment, by its author or an administrator. Its text is gone for good, and an entry says who deleted it"},
	{at: "PUT /api/v1/vulnerabilities/{cve}/taken", team: closed, does: (*Server).takeIt, who: analysts, takes: of[taking](), gives: of[app.Held](), about: "Assign yourself to some of its hosts. It is no decision: state, deadline and approval stay. What somebody else has taken stays with them unless over says otherwise", codes: []int{409}},
	{at: "DELETE /api/v1/vulnerabilities/{cve}/taken", team: closed, does: (*Server).giveItBack, who: analysts, takes: of[givingBack](), gives: of[app.Held](), about: "Give back what one has taken oneself", codes: []int{409}},
	{at: "POST /api/v1/vulnerabilities/{cve}/ratings", team: closed, does: (*Server).rate, who: analysts, off: noRatings, takes: of[app.Rate](), gives: of[ratings](), about: "Rate it higher than the scanner reports, for all hosts, a host group or some hosts, with a reason. It is no decision: the rating of the scanner stays and is shown beside it, and only the deadline follows the higher one. API tokens cannot do this", codes: []int{409}},
	{at: "DELETE /api/v1/vulnerabilities/{cve}/ratings/{id}", team: closed, does: (*Server).unrate, who: analysts, off: noRatings, gives: of[ratings](), about: "Take a rating of your own back. The audit trail keeps it", codes: []int{409}},
	{at: "GET /api/v1/vulnerabilities/{cve}/tickets", team: closed, does: (*Server).ticketsOf, params: paged, gives: of[page[ticket]](), about: "Its tickets"},
	{at: "POST /api/v1/vulnerabilities/{cve}/tickets", team: closed, does: (*Server).createTicket, who: analysts, takes: of[newTicket](), gives: of[ticket](), status: 201, about: "Create a ticket in the ticket system for its open findings", codes: []int{409, 502}},

	{at: "GET /api/v1/hosts", team: inView, does: (*Server).hosts, params: slices.Concat(pHosts, paged), gives: of[page[host]](), about: "Hosts, images and apps"},
	{at: "GET /api/v1/hosts/{id}", team: inView, does: (*Server).host, gives: of[hostDetail](), about: "One of them with its vulnerabilities"},
	{at: "GET /api/v1/hosts/{id}/installed", team: sorted, does: (*Server).hostInstalled, gives: of[hostPackages](), about: "The installed packages behind the vulnerabilities of a host, and the versions that fix them"},
	{at: "GET /api/v1/hosts/{id}/changes", team: closed, does: (*Server).changesOfHost, params: paged, gives: of[page[change]](), about: "What was fixed on it and what came back, the latest 200"},
	{at: "GET /api/v1/hosts/{id}/report-changes", team: closed, does: (*Server).reportsOfHost, params: paged, gives: of[page[reportTaken]](), about: "Which reports opened or closed findings on it, and who brought them, the latest 200. Not the reads of Wazuh"},
	{at: "POST /api/v1/hosts/{id}/decisions/preview", team: onOwn, does: (*Server).previewBulk, who: analysts, takes: of[hostDecisions](), gives: of[bulkPreview](), about: "What deciding on several of its vulnerabilities would do", codes: []int{409}},
	{at: "POST /api/v1/hosts/{id}/decisions", team: onOwn, does: again((*Server).bulk), who: analysts, takes: of[hostDecisions](), gives: of[saved](), status: 201, about: "Decide on several of its vulnerabilities at once", codes: []int{409}},

	{at: "GET /api/v1/packages", team: inView, does: (*Server).packages, params: slices.Concat(pPackages, paged), gives: of[page[pack]](), about: "Packages with a vulnerability, and what an update would fix"},
	{at: "GET /api/v1/checks", team: inView, does: (*Server).checkList, params: slices.Concat(pChecks, paged), gives: of[page[*app.CheckRow]](), about: "Failed configuration checks of Wazuh"},
	{at: "GET /api/v1/other-results", team: inView, does: (*Server).otherList, params: slices.Concat(pOthers, paged), gives: of[page[app.OtherResult]](), about: "What scanners found besides vulnerabilities, such as an expired certificate. For reading only: at most 200 for each report"},
	{at: "GET /api/v1/checks/unread", team: closed, does: func(_ *Server, c *call) (any, error) { return listed(c, c.checks.UnreadHosts()), nil }, who: admins, params: paged, gives: of[page[app.UnreadHost]](), about: "Hosts whose configuration checks could not be read last time"},
	{at: "GET /api/v1/checks/accepted", team: closed, does: (*Server).acceptedChecks, params: paged, gives: of[page[acceptedCheck]](), about: "Insecure settings that stay as they are, with the reason, the newest first"},
	{at: "PUT /api/v1/checks/{key}/accepted", team: closed, does: (*Server).acceptCheck, who: analysts, off: noChecks, takes: of[checkAcceptance](), gives: of[acceptedCheck](), about: "Say that a setting stays as it is, for all hosts"},
	{at: "DELETE /api/v1/checks/{key}/accepted", team: closed, does: (*Server).returnCheck, who: analysts, off: noChecks, status: 204, about: "Take that back"},
	{at: "GET /api/v1/checks/{key}", team: inView, does: (*Server).showCheck, gives: of[app.CheckPage](), about: "One check with the hosts that fail it"},

	{at: "GET /api/v1/plan", team: inView, does: (*Server).plan, params: slices.Concat(pPlan, []param{pOnly}), gives: of[app.Plan](), about: "Patch plan: which updates to install first"},
	{at: "GET /api/v1/plan/hosts", team: inView, does: (*Server).planHosts, params: slices.Concat(pPlan, []param{pUpdate.with(func(p *param) { p.needed = true })}, paged), gives: of[page[stepHost]](), about: "The hosts that need the update of a step", codes: []int{409}},
	{at: "GET /api/v1/plan/commands", team: inView, does: (*Server).planCommands, params: slices.Concat(pPlan, []param{pUpdate}), gives: of[app.PlanCommands](), about: "Commands and an Ansible playbook for the hosts of one update, or without update for all updates of the plan, to run yourself", codes: []int{409}},
	{at: "POST /api/v1/plan/decisions/preview", team: closed, does: (*Server).previewMark, who: analysts, takes: of[stepDecisions](), gives: of[app.Marked](), about: "What deciding on a step would do", codes: []int{409}},
	{at: "POST /api/v1/plan/decisions", team: closed, does: again((*Server).markStep), who: analysts, takes: of[stepDecisions](), gives: of[saved](), status: 201, about: "Save \"Remediation required\" for what a step removes", codes: []int{409}},
	{at: "POST /api/v1/plan/tickets", team: closed, does: (*Server).createStepTicket, who: analysts, takes: of[newStepTicket](), gives: of[ticket](), status: 201, about: "Create a ticket for a step, for the hosts of the plan", codes: []int{409, 502}},

	{at: "GET /api/v1/decisions", team: inView, does: (*Server).decisions, params: slices.Concat(pDecisions, paged), gives: of[page[decision]](), about: "Decisions"},
	{at: "POST /api/v1/vex", team: closed, does: (*Server).readVEX, who: analysts, upload: true, off: noUploads, gives: of[vex.VEXFile](), about: "Read the VEX file of a vendor (OpenVEX or CycloneDX) and say which open findings its statements fit. Nothing is saved. The name of the file goes in the header X-File-Name, percent-encoded, so that it is in no address", codes: []int{409, 413}},
	{at: "POST /api/v1/decisions/preview", team: onOwn, does: byToken((*Server).preview), who: analysts, decides: true, free: true, shared: true, takes: of[newDecision](), gives: of[app.Preview](), about: "What a decision would do. Saving it needs the fingerprint of this answer", codes: []int{409, 422}},
	{at: "POST /api/v1/decisions", team: onOwn, does: byToken(again((*Server).decide)), who: analysts, decides: true, takes: of[newDecision](), gives: of[decision](), status: 201, about: "Decide on a vulnerability", codes: []int{409, 422, 429}},
	{at: "POST /api/v1/decisions/unreported/preview", team: closed, does: (*Server).previewCheck, who: analysts, takes: of[lostDecisions](), gives: of[app.Marked](), about: "What checking the findings that nobody reports any more would do", codes: []int{409}},
	{at: "POST /api/v1/decisions/unreported", team: closed, does: again((*Server).checkLost), who: analysts, takes: of[lostDecisions](), gives: of[saved](), status: 201, about: "Save \"No longer reported\" for the open findings of a list that nobody reports any more. It holds until somebody reports them again", codes: []int{409}},
	{at: "POST /api/v1/decisions/approve", team: closed, does: again((*Server).approveAll), who: analysts, takes: of[someIDs](), status: 204, about: "Approve up to 1,000 decisions at once", codes: []int{409}},
	{at: "POST /api/v1/decisions/undo", team: onOwn, does: again((*Server).undoAll), who: analysts, takes: of[someIDs](), status: 204, about: "Take back up to 1,000 own decisions of the last ten minutes at once", codes: []int{409}},
	{at: "GET /api/v1/decisions/{id}", team: inView, does: (*Server).showDecision, gives: of[decision](), about: "One decision"},
	{at: "PATCH /api/v1/decisions/{id}", team: onOwn, does: byToken(again((*Server).edit)), who: analysts, decides: true, takes: of[decisionChange](), gives: of[decision](), about: "Edit a decision. The new version has an ID of its own, and replaces names the old one", codes: []int{409, 422, 429}},
	{at: "DELETE /api/v1/decisions/{id}", team: onOwn, does: byToken(again((*Server).revoke)), who: analysts, decides: true, takes: of[revocation](), status: 204, about: "Revoke a decision, or reject one that waits for approval. It stays in the history", codes: []int{409, 422, 429}},
	{at: "POST /api/v1/decisions/{id}/approve", team: closed, does: again((*Server).approve), who: analysts, status: 204, about: "Approve the decision of somebody else", codes: []int{409}},
	{at: "POST /api/v1/decisions/{id}/undo", team: onOwn, does: again((*Server).undo), who: analysts, status: 204, about: "Take back an own decision of the last ten minutes", codes: []int{409}},

	{at: "GET /api/v1/decision-sets", team: closed, does: (*Server).listSets, params: paged, gives: of[page[app.ManySet]](), about: "Decisions for many findings, the newest first, also those that have ended"},
	{at: "POST /api/v1/decision-sets/preview", team: closed, does: (*Server).previewSet, who: analysts, free: true, shared: true, takes: of[newSet](), gives: of[app.ManyPreview](), about: "Which findings one decision would accept, and what it leaves out. Saving needs the fingerprint of this answer", codes: []int{409}},
	{at: "POST /api/v1/decision-sets", team: closed, does: again((*Server).saveSet), who: analysts, takes: of[newSet](), gives: of[app.ManySet](), status: 201, about: "Accept the findings of a list with one decision. It holds for these and for no others: what comes later awaits review", codes: []int{409}},
	{at: "GET /api/v1/decision-sets/{id}", team: closed, does: (*Server).showSet, gives: of[app.ManySet](), about: "One decision for many findings"},
	{at: "DELETE /api/v1/decision-sets/{id}", team: closed, does: again((*Server).endSet), who: analysts, takes: of[setEnding](), status: 204, about: "Revoke all of it, or reject it while it waits for approval", codes: []int{409}},
	{at: "POST /api/v1/decision-sets/{id}/approve", team: closed, does: again((*Server).approveSet), who: analysts, takes: of[setApproval](), gives: of[app.ManySet](), about: "Approve the decision of somebody else, without what does not qualify any more", codes: []int{409}},
	{at: "POST /api/v1/decision-sets/{id}/undo", team: closed, does: again((*Server).endSet), who: analysts, status: 204, about: "Take back an own one of the last ten minutes", codes: []int{409}},

	{at: "POST /api/v1/vulnerabilities/{cve}/requests", team: sorted, does: (*Server).askException, takes: of[newAsk](), gives: of[ask](), status: 201, about: "Request an exception on some of its hosts, as somebody who can only read, when an administrator has turned that on. It is no decision and changes nothing about a finding", codes: []int{409}},
	{at: "GET /api/v1/requests", team: sorted, does: (*Server).asks, params: paged, gives: of[page[ask]](), about: "Requests for an exception, those without an answer first: all of them for people who decide, and the own ones for everybody else"},
	{at: "POST /api/v1/requests/{id}/answer", team: closed, does: (*Server).answerAsk, who: analysts, takes: of[askReply](), gives: of[ask](), about: "Decline a request for an exception with a reason, or name the decision that was made after it", codes: []int{409}},

	{at: "GET /api/v1/tickets", team: closed, does: (*Server).tickets, params: slices.Concat(pTickets, paged), gives: of[page[ticket]](), about: "All tickets"},
	{at: "GET /api/v1/tickets/{id}", team: closed, does: (*Server).showTicket, gives: of[ticket](), about: "One ticket"},

	{at: "GET /api/v1/ticket-systems", team: closed, does: (*Server).listDesks, who: admins, gives: of[ticketSystemPage](), about: "The ticket systems, how it goes, and what else could be connected"},
	{at: "POST /api/v1/ticket-systems", team: closed, does: (*Server).addDesk, who: admins, off: noConnections, takes: of[newConnection](), gives: of[ticketSystem](), status: 201, about: "Set up a ticket system", codes: []int{409}},
	{at: "POST /api/v1/ticket-systems/check", team: closed, does: (*Server).checkDesk, who: admins, off: noConnections, takes: of[connectionCheck](), gives: of[connectionWorks](), about: "Try a new ticket system without saving it. No ticket is made", codes: []int{409}},
	{at: "GET /api/v1/ticket-systems/{id}", team: closed, does: (*Server).showDesk, who: admins, gives: of[ticketSystemDetail](), about: "One ticket system with its settings and their history. Of the token it says only whether there is one"},
	{at: "PATCH /api/v1/ticket-systems/{id}", team: closed, does: (*Server).changeDesk, who: admins, off: noConnections, takes: of[connectionEdit](), gives: of[ticketSystem](), about: "Change the settings of a ticket system", codes: []int{409}},
	{at: "DELETE /api/v1/ticket-systems/{id}", team: closed, does: (*Server).removeDesk, who: admins, off: noConnections, takes: of[deskRemoval](), status: 204, about: "Remove a ticket system. Its tickets stay in the list", codes: []int{409}},
	{at: "POST /api/v1/ticket-systems/{id}/check", team: closed, does: (*Server).checkDesk, who: admins, off: noConnections, takes: of[connectionCheck](), gives: of[connectionWorks](), about: "Try a ticket system, also with changes that are not saved. No ticket is made", codes: []int{409}},

	{at: "GET /api/v1/scanners", team: closed, does: (*Server).scanners, gives: of[scannerPage](), about: "Where the findings come from"},
	{at: "POST /api/v1/reports", team: closed, does: (*Server).handIn, who: analysts, scripts: true, upload: true, off: noUploads, params: []param{{name: "name", about: "Name of the asset, when the report does not have it."}, {name: "group", about: "Group for the asset."}, {name: "complete", yes: true, about: "What the report does not have is really gone."}}, gives: of[taken](), about: "Upload the report of a scanner, as the file that it writes", codes: []int{409, 413}},
	{at: "GET /api/v1/assets", team: closed, does: (*Server).assets, params: slices.Concat(pAssets, paged), gives: of[page[reported]](), about: "What the reports are about: one item for each asset and scanner"},
	{at: "DELETE /api/v1/assets", team: closed, does: (*Server).removeAssets, who: admins, off: noAssets, takes: of[someIDs](), status: 204, about: "Remove several assets with their findings. That is no fix"},
	{at: "GET /api/v1/assets/{id}", team: closed, does: (*Server).showAsset, gives: of[reported](), about: "One asset"},
	{at: "DELETE /api/v1/assets/{id}", team: closed, does: (*Server).removeAsset, who: admins, off: noAssets, status: 204, about: "Remove an asset with its findings. That is no fix", codes: []int{409}},
	{at: "PUT /api/v1/assets/{id}/host", team: closed, does: (*Server).joinAsset, who: admins, off: noAssets, takes: of[joined](), status: 204, about: "Join it with a host that is the same machine", codes: []int{409}},
	{at: "DELETE /api/v1/assets/{id}/host", team: closed, does: (*Server).separateAsset, who: admins, off: noAssets, status: 204, about: "Separate it from the host it is joined with", codes: []int{409}},

	{at: "GET /api/v1/connections", team: closed, does: (*Server).listConnections, gives: of[connectionPage](), about: "The scanners that are asked, how it goes, and what else could be connected"},
	{at: "POST /api/v1/connections", team: closed, does: (*Server).addConnection, who: admins, off: noConnections, takes: of[newConnection](), gives: of[connection](), status: 201, about: "Connect to a scanner", codes: []int{409}},
	{at: "POST /api/v1/connections/check", team: closed, does: (*Server).checkConnection, who: admins, off: noConnections, takes: of[connectionCheck](), gives: of[connectionWorks](), about: "Try a new connection without saving it", codes: []int{409}},
	{at: "GET /api/v1/connections/{id}", team: closed, does: (*Server).showConnection, who: admins, gives: of[connectionDetail](), about: "One connection with its settings and their history. Of the password it says only whether there is one"},
	{at: "PATCH /api/v1/connections/{id}", team: closed, does: (*Server).changeConnection, who: admins, off: noConnections, takes: of[connectionEdit](), gives: of[connection](), about: "Change the settings of a connection", codes: []int{409}},
	{at: "DELETE /api/v1/connections/{id}", team: closed, does: (*Server).removeConnection, who: admins, off: noConnections, takes: of[connectionRemoval](), status: 204, about: "Remove a connection", codes: []int{409}},
	{at: "POST /api/v1/connections/{id}/check", team: closed, does: (*Server).checkConnection, who: admins, off: noConnections, takes: of[connectionCheck](), gives: of[connectionWorks](), about: "Try a connection, also with changes that are not saved", codes: []int{409}},
	{at: "POST /api/v1/connections/{id}/confirm", team: closed, does: (*Server).confirmDoubt, who: admins, off: noConnections, takes: of[confirmation](), gives: of[connection](), status: 202, about: "Say that findings which are gone all at once are really gone, and were not left out by a filter", codes: []int{409}},
	{at: "POST /api/v1/connections/{id}/fetch", team: closed, does: (*Server).fetchConnection, who: admins, off: noConnections, gives: of[connection](), status: 202, about: "Ask the scanner now. The work goes on after the answer", codes: []int{409}},

	{at: "GET /api/v1/teams", team: sorted, does: (*Server).teams, params: paged, gives: of[teamPage](), about: "The owner teams with their figures"},
	{at: "GET /api/v1/teams/{id}", team: sorted, does: (*Server).team, gives: of[teamDetail](), about: "One team. none is the hosts without a team"},
	{at: "GET /api/v1/remediation", team: closed, does: (*Server).remediated, params: []param{pDays, pTeam}, gives: of[remediation](), about: "What was fixed, how fast, and what came back"},
	{at: "GET /api/v1/remediation/changes", team: closed, does: (*Server).everyChange, params: slices.Concat(pChanges, paged), gives: of[page[change]](), about: "Every fix and every return, the newest first"},
	{at: "GET /api/v1/comparison", team: closed, does: (*Server).management, params: pPeriod, gives: of[comparison](), codes: []int{404}, about: "The report that compares two dates"},

	{at: "GET /api/v1/views", team: ownOnly, does: (*Server).views, params: paged, gives: of[viewPage](), about: "The saved views of the person who asks"},
	{at: "POST /api/v1/views", team: ownOnly, does: (*Server).addView, takes: of[newView](), gives: of[view](), status: 201, about: "Save a view", codes: []int{409}},
	{at: "GET /api/v1/views/{id}", team: ownOnly, does: (*Server).showView, gives: of[view](), about: "One saved view"},
	{at: "PATCH /api/v1/views/{id}", team: ownOnly, does: (*Server).changeView, takes: of[viewChange](), gives: of[view](), about: "Change a saved view"},
	{at: "DELETE /api/v1/views/{id}", team: ownOnly, does: (*Server).deleteView, status: 204, about: "Delete a saved view"},

	{at: "GET /api/v1/tokens", team: closed, does: (*Server).tokens, who: admins, params: paged, gives: of[page[token]](), about: "API tokens"},
	{at: "POST /api/v1/tokens", team: closed, does: (*Server).createToken, who: admins, off: noTokens, takes: of[newToken](), gives: of[createdToken](), status: 201, about: "Create an API token. This answer is the only one with its secret", codes: []int{409}},
	{at: "GET /api/v1/tokens/{id}", team: closed, does: (*Server).showToken, who: admins, gives: of[token](), about: "One API token"},
	{at: "DELETE /api/v1/tokens/{id}", team: closed, does: (*Server).deleteToken, who: admins, off: noTokens, status: 204, about: "Delete an API token"},
	{at: "GET /api/v1/users", team: closed, does: (*Server).users, who: accountAdmins, params: paged, gives: of[page[localUser]](), about: "FlawForge accounts. People from single sign-on are not among them"},
	{at: "POST /api/v1/users", team: closed, does: (*Server).createUser, who: accountAdmins, off: noAccounts, takes: of[newUser](), gives: of[createdUser](), status: 201, about: "Create an account. The answer has its temporary password", codes: []int{409}},
	{at: "GET /api/v1/users/{username}", team: closed, does: (*Server).showUser, who: accountAdmins, gives: of[localUser](), about: "One account"},
	{at: "PATCH /api/v1/users/{username}", team: closed, does: (*Server).changeUser, who: accountAdmins, off: noAccounts, takes: of[userChange](), gives: of[localUser](), about: "Change an account", codes: []int{409}},
	{at: "DELETE /api/v1/users/{username}", team: closed, does: (*Server).deleteUser, who: accountAdmins, off: noAccounts, status: 204, about: "Delete an account"},
	{at: "POST /api/v1/users/{username}/password", team: closed, does: (*Server).resetPassword, who: accountAdmins, off: noAccounts, gives: of[temporaryPassword](), about: "Give an account a new temporary password"},

	{at: "GET /api/v1/settings", team: closed, does: (*Server).showSettings, who: admins, gives: of[currentSettings](), about: "What administrators can change in the app"},
	{at: "PATCH /api/v1/settings", team: closed, does: (*Server).changeSettings, who: admins, takes: of[settingsChange](), gives: of[currentSettings](), about: "Change settings. null goes back to the configured value", codes: []int{409}},
	{at: "PUT /api/v1/settings/logo", team: closed, does: (*Server).uploadLogo, who: admins, upload: true, off: noUploads, gives: of[currentLook](), about: "Upload the logo of the organization, a PNG or an SVG of up to 100 KB", codes: []int{409, 413}},
	{at: "DELETE /api/v1/settings/logo", team: closed, does: (*Server).removeLogo, who: admins, off: noUploads, status: 204, about: "Remove the logo", codes: []int{409}},
	{at: "POST /api/v1/settings/test-message", team: closed, does: (*Server).testMessage, who: admins, takes: of[testMessage](), gives: of[sentMessage](), about: "Send the digest, the weekly or the monthly report to one address", codes: []int{409, 502}},
	{at: "PUT /api/v1/exploit-data", team: closed, does: (*Server).uploadFeeds, who: admins, upload: true, off: noUploads, gives: of[loadedFeeds](), about: "Upload the KEV catalog or the EPSS scores, or both in one zip", codes: []int{409, 413}},
	{at: "DELETE /api/v1/demo/copy", team: closed, does: (*Server).startOver, who: analysts, shared: true, status: 204, about: "Public demo only: throw the own copy away"},
	{at: "GET /api/v1/columns/vulnerabilities", team: inView, does: columnValues(""), params: ofColumn(pCVEs), gives: of[columnPage](), about: whatColumns},
	{at: "GET /api/v1/columns/hosts", team: inView, does: columnValues("assets"), params: ofColumn(pHosts), gives: of[columnPage](), about: whatColumns},
	{at: "GET /api/v1/columns/packages", team: inView, does: columnValues("packages"), params: ofColumn(pPackages), gives: of[columnPage](), about: whatColumns},
	{at: "GET /api/v1/columns/other-results", team: inView, does: columnValues("others"), params: ofColumn(pOthers), gives: of[columnPage](), about: whatColumns},
	{at: "GET /api/v1/columns/checks", team: inView, does: columnValues("sca"), params: ofColumn(pChecks), gives: of[columnPage](), about: whatColumns},
	{at: "GET /api/v1/columns/decisions", team: inView, does: columnValues("decisions"), params: ofColumn(pDecisions), gives: of[columnPage](), about: whatColumns},
	{at: "GET /api/v1/columns/tickets", team: closed, does: ownValues("tickets"), params: ofColumn(pTickets), gives: of[columnPage](), about: whatColumns},
	{at: "GET /api/v1/columns/assets", team: closed, does: ownValues("reports"), params: ofColumn(pAssets), gives: of[columnPage](), about: whatColumns},
	{at: "GET /api/v1/columns/remediation", team: closed, does: ownValues("changes"), params: ofColumn(pChanges), gives: of[columnPage](), about: whatColumns},
	{at: "GET /api/v1/openapi.json", team: general, does: (*Server).describe, who: anybody, kind: "application/json", about: "This description"},
	{at: "POST /api/v1/settings/teams/check", team: closed, does: (*Server).checkDraft, who: admins, free: true, takes: of[draftRules](), gives: of[teamCheck](), about: "Which hosts each team would have with these teams and rules. Nothing is saved"},
	{at: "GET /api/v1/settings/teams", team: closed, does: (*Server).checkTeams, who: admins, gives: of[teamCheck](), about: "Which hosts belong to which team, and which rule says so"},
}

const csv = "text/csv; charset=utf-8"

// exports are lists as files, with every row. Those in CSV have a twin in the format of Excel, see everything.
var exports = []entry{
	{at: "GET /api/v1/exports/vulnerabilities.csv", team: inView, does: exportView("cves"), params: pCVEs, about: "The list of vulnerabilities"},
	{at: "GET /api/v1/exports/findings.csv", team: inView, does: exportView("findings"), params: pCVEs, codes: []int{409}, about: "The same list with one row for each finding: a vulnerability on one host, with its state, dates and decision"},
	{at: "GET /api/v1/exports/hosts.csv", team: inView, does: exportView("assets"), params: pHosts, about: "The list of hosts"},
	{at: "GET /api/v1/exports/vulnerability-hosts.csv", team: sorted, does: (*Server).exportCVEHosts, params: []param{{name: "cve", about: "ID of a vulnerability."}}, codes: []int{404}, about: "The hosts of one vulnerability with what is decided there"},
	{at: "GET /api/v1/exports/packages.csv", team: inView, does: exportView("packages"), params: pPackages, about: "The list of packages"},
	{at: "GET /api/v1/exports/other-results.csv", team: inView, does: exportView("others"), params: pOthers, about: "The list of other results"},
	{at: "GET /api/v1/exports/checks.csv", team: inView, does: exportView("sca"), params: pChecks, about: "The list of configuration checks"},
	{at: "GET /api/v1/exports/decisions.csv", team: inView, does: exportDecisions, params: pDecisions, about: "One of the lists of decisions"},
	{at: "GET /api/v1/exports/decision-set.csv", team: closed, does: (*Server).exportSet, params: []param{{name: "id", needed: true, about: "ID of a decision set."}}, codes: []int{404}, about: "Every finding of one decision for many findings, as it was when that was saved, and what became of it"},
	{at: "GET /api/v1/exports/findings-to-accept.csv", team: closed, does: (*Server).exportChoice, params: pChoice, codes: []int{409}, about: "The findings that one decision with this choice would accept now, to read before it is saved"},
	{at: "GET /api/v1/exports/tickets.csv", team: closed, does: export("tickets"), params: pTickets, about: "The list of tickets"},
	{at: "GET /api/v1/exports/plan.csv", team: inView, does: exportView("plan"), params: slices.Concat(pPlan, []param{pUpdate}), codes: []int{409}, about: "The patch plan, one row for each host of each step"},
	{at: "GET /api/v1/exports/remediation.csv", team: closed, does: export("changes"), params: pChanges, about: "Every fix and every return, the newest first"},
	{at: "GET /api/v1/exports/comparison.csv", team: closed, does: export("report"), params: pPeriod, codes: []int{404}, about: "The report that compares two dates"},
	{at: "GET /api/v1/exports/evidence.zip", team: closed, does: (*Server).evidence, kind: "application/zip", params: pPeriod[:3], about: "Evidence for an auditor about a period: a page to read, and the CSV files behind it with their checksums. What was scanned, what was found and fixed, and who decided what; for administrators also the rules, the accounts and their changes"},
	{at: "GET /api/v1/exports/audit-trail.csv", team: closed, does: export("audit"), about: "Every decision, edit, approval and revocation, tickets, deleted comments, and for administrators changes of accounts, API tokens, assets, connections and ticket systems, and whose word that a report is complete let critical or exploited findings go"},
	{at: "GET /api/v1/exports/openvex.json", team: inView, does: exportView("openvex"), kind: "application/json; charset=utf-8", about: "Decisions in force as OpenVEX"},
	{at: "GET /api/v1/exports/csaf.json", team: inView, does: exportView("csaf"), kind: "application/json; charset=utf-8", about: "Decisions in force as a CSAF 2.0 document of the profile VEX"},
	{at: "GET /api/v1/exports/cyclonedx.json", team: inView, does: exportView("cyclonedx"), kind: "application/json; charset=utf-8", about: "Decisions in force as CycloneDX VEX"},
}

var pChoice = []param{{name: "package", about: "One package, by its whole name. Either this or noFix."}, {name: "noFix", yes: true, about: "Findings for which no version is known that fixes them."}, {name: "severity", words: []string{"low", "medium", "high"}, about: "The highest severity. It has to be there."},
	pGroup, pTeam, {name: "system", about: "A family of operating systems, such as Ubuntu 22.04."}, {name: "kind", words: kinds, about: "host, image or app."}}

// api is every address there is, by its path and then by its method.
var api map[string]map[string]*entry

func init() { api = everything() } // the description of the API is one of the answers, so this has to come later

func everything() map[string]map[string]*entry {
	all := map[string]map[string]*entry{}
	add := func(e entry) {
		at := &e
		if all[at.path()] == nil {
			all[at.path()] = map[string]*entry{}
		}
		all[at.path()][at.method()] = at
	}
	for _, e := range calls {
		add(e)
	}
	for _, e := range exports {
		e.export = true
		if e.kind != "" {
			add(e)
			continue
		}
		e.kind = csv
		add(e)
		// Every list is also a file of Excel: the same route, so the same rights and rows.
		e.at, e.kind, e.about = strings.TrimSuffix(e.at, ".csv")+".xlsx", xlsx.Type, e.about+", as a file of Excel"
		if strings.HasSuffix(e.at, "/comparison.xlsx") {
			e.about = "The report that compares two dates, as a file of Excel with a sheet for each table"
		}
		add(e)
		if strings.HasSuffix(e.at, "/comparison.xlsx") {
			e.at, e.kind, e.about = strings.TrimSuffix(e.at, ".xlsx")+".pdf", pdfType, "The report that compares two dates, as a PDF file"
			add(e)
		}
	}
	add(entry{at: "GET /{$}", does: showPage, page: true})
	// Package auth answers these, unless somebody is signed in already or signs in another way.
	add(entry{at: "GET /login", does: func(*Server, *call) (any, error) { return elsewhere("/"), nil }, page: true})
	for _, at := range []string{"POST /login", "GET /login/sso", "GET /callback", "POST /logout"} {
		add(entry{at: at, does: missingRoute.does, nothing: true})
	}
	for _, p := range pages {
		add(entry{at: "GET " + p, does: showPage, page: true})
	}
	return all
}

// allowed names the methods of a path for the header Allow.
func allowed(methods map[string]*entry) string {
	var out []string
	for m := range methods {
		if out = append(out, m); m == http.MethodGet {
			out = append(out, http.MethodHead)
		}
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

// check looks at the parameters of a request and gives them the names and values that the program works with.
func (e *entry) check(q url.Values) (url.Values, error) {
	out := url.Values{}
	for name, values := range q {
		i := slices.IndexFunc(e.params, func(p param) bool { return p.name == name })
		if i < 0 {
			return nil, errorf(bad, "Unknown parameter: %.60q", name)
		}
		if len(values) > 1 {
			return nil, errorf(bad, "%s is given more than once", name)
		}
		if values[0] == "" { // the same as without it
			continue
		}
		value, err := e.params[i].read(values[0])
		if err != nil {
			return nil, err
		}
		if as := e.params[i].as; as != "" {
			name = as
		}
		out.Set(name, value)
	}
	for _, p := range e.params {
		if p.needed && out.Get(p.name) == "" {
			return nil, errorf(bad, "%s is missing", p.name)
		}
	}
	return out, nil
}

func (p *param) read(value string) (string, error) {
	switch {
	case p.yes:
		// The addresses of the pages say yes.
		switch value {
		case "true", "yes":
			return "yes", nil
		case "false":
			return "", nil
		}
		return "", errorf(bad, "%s is true or false", p.name)
	case p.words != nil:
		values := []string{value}
		if p.many {
			values = strings.Split(value, ",")
		}
		for _, one := range values {
			if !slices.Contains(p.words, one) {
				return "", errorf(bad, "%s is one of %s", p.name, strings.Join(p.words, ", "))
			}
		}
	case p.columns != nil:
		if _, err := columns.Read(value, p.columns); err != nil {
			return "", errorf(bad, "%s", err)
		}
	case p.day:
		if _, err := time.Parse(time.DateOnly, value); err != nil {
			return "", errorf(bad, "%s is a day such as 2027-01-31", p.name)
		}
	case p.to > 0:
		if n, err := strconv.Atoi(value); err != nil || n < p.from || n > p.to {
			return "", errorf(bad, "%s is a whole number from %d to %d", p.name, p.from, p.to)
		}
	}
	return value, nil
}
