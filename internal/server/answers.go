package server

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/assets"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// The answers of the API. Package app works with texts for people and with severities packed into numbers; here they
// get the form for programs.

// inWords writes severities, decisions and states as words with hyphens, wherever they are in an answer, and an empty
// list as one.
var inWords = jsonv2.JoinOptions(json.DefaultOptionsV1(), jsontext.EscapeForHTML(false), jsonv2.FormatNilSliceAsNull(false), jsonv2.FormatNilMapAsNull(false), jsonv2.WithMarshalers(jsonv2.JoinMarshalers(
	word[triage.Level](), word[triage.State](), word[triage.Status](), word[triage.AgentStatus]())))

func word[T ~string]() *jsonv2.Marshalers {
	return jsonv2.MarshalFunc(func(text T) ([]byte, error) { return json.Marshal(triage.Word(text)) })
}

// fromWords reads them.
var fromWords = jsonv2.JoinOptions(jsonv2.RejectUnknownMembers(true), jsonv2.WithUnmarshalers(jsonv2.JoinUnmarshalers(named(triage.Levels, "all"), named(triage.States))))

func named[T ~string](all []T, more ...T) *jsonv2.Unmarshalers {
	return jsonv2.UnmarshalFunc(func(data []byte, into *T) error {
		var text string
		if err := json.Unmarshal(data, &text); err != nil {
			return err
		}
		for _, one := range append(more, all...) {
			if triage.Word(one) == text {
				*into = one
				return nil
			}
		}
		return notOneOf(strings.Join(append(wordsOf(more), wordsOf(all)...), ", "))
	})
}

type notOneOf string

func (e notOneOf) Error() string { return "is one of " + string(e) }

// problem is an error as RFC 9457 has it. Detail is a sentence for people.
type problem struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail"`
	Code   string `json:"code,omitempty" about:"starting: the server has just started and has no data yet. Ask again in some seconds."`
}

const starting = "Inventory is starting"

func problemOf(status int, text string) problem {
	p := problem{Type: "about:blank", Title: http.StatusText(status), Status: status, Detail: text}
	if text == starting {
		p.Code = "starting"
	}
	return p
}

// readBody reads the JSON object of a request into the type that the route takes.
func readBody(raw []byte, into any) error {
	if !bytes.HasPrefix(bytes.TrimLeft(raw, " \t\r\n"), []byte("{")) {
		return errorf(bad, "Send a JSON object")
	}
	err := jsonv2.Unmarshal(raw, into, fromWords)
	if err == nil {
		return nil
	}
	e, ok := errors.AsType[*jsonv2.SemanticError](err)
	if !ok {
		return errorf(bad, "Invalid JSON")
	}
	field := strings.ReplaceAll(strings.TrimPrefix(string(e.JSONPointer), "/"), "/", ".")
	if choice, ok := errors.AsType[notOneOf](err); ok {
		return errorf(bad, "%s %s", field, choice.Error())
	}
	if e.Err != nil && strings.Contains(e.Err.Error(), "unknown object member") {
		return errorf(bad, "Unknown field: %.60q", field)
	}
	return errorf(bad, "The value of %q has the wrong type", field)
}

// made is the answer after something new was saved; at is its address.
type made struct {
	at    string
	value any
}

// page is a part of a list.
type page[T any] struct {
	Items  []T  `json:"items"`
	Total  int  `json:"total" about:"How many there are."`
	Limit  *int `json:"limit" about:"null when everything is here."`
	Offset int  `json:"offset"`
}

// usualLimit is how many items of a long list come without a limit.
const usualLimit = 25

// number reads a parameter that was checked before.
func (c *call) number(name string, usual int) int {
	if n, err := strconv.Atoi(c.q.Get(name)); err == nil {
		return n
	}
	return usual
}

// partOf wraps a page of a long list that package app has cut out.
func partOf[T any](c *call, list *app.List, each func(any) T) page[T] {
	limit := c.number("limit", usualLimit)
	out := page[T]{Items: make([]T, len(list.Items)), Total: list.Total, Limit: &limit, Offset: c.number("offset", 0)}
	for i, x := range list.Items {
		out.Items[i] = each(x)
	}
	return out
}

func as[T any](x any) T { return x.(T) }

// longList cuts a page out of a list that can be long.
func longList[T any](c *call, rows []T) page[T] {
	return partOf(c, app.Page(rows, c.q), as[T])
}

// listed wraps a short list. All of it comes unless there is a limit.
func listed[T any](c *call, rows []T) page[T] {
	out := page[T]{Items: rows, Total: len(rows), Offset: c.number("offset", 0)}
	out.Items = rows[min(out.Offset, len(rows)):]
	if n := c.number("limit", 0); n > 0 {
		out.Limit = &n
		out.Items = out.Items[:min(n, len(out.Items))]
	}
	if out.Items == nil {
		out.Items = []T{}
	}
	return out
}

// none hides a field of an embedded answer.
type none struct{}

// rating is a severity with its CVSS score.
type rating struct {
	Severity triage.Level `json:"severity"`
	CVSS     *float64     `json:"cvss" about:"The CVSS score, or null when there is none."`
}

func ratingOf(code int) rating {
	r := rating{Severity: triage.Levels[code>>7]}
	if n := code & 127; n > 0 {
		score := float64(n-1) / 10
		r.CVSS = &score
	}
	return r
}

func kindOr(kind string) string {
	if kind == "" {
		return kinds[0]
	}
	return kind
}

type vulnerability struct {
	ID       string `json:"id"`
	Pkg      string `json:"pkg" about:"The package it is in, or one of them."`
	Multiple bool   `json:"multiple" about:"It is in more than one package."`
	rating
	Total      int                    `json:"total" about:"Hosts that have it. In a list with filters: those that the filters let through."`
	AllHosts   int                    `json:"allHosts" about:"All hosts that have it, whatever the filters are."`
	Pending    int                    `json:"pending" about:"Hosts that await review."`
	Critical   int                    `json:"critical" about:"Hosts that await review and where it is critical."`
	Overdue    int                    `json:"overdue" about:"Hosts where it is past due."`
	Due        *string                `json:"due"`
	KEV        bool                   `json:"kev" about:"It is on a list of known exploited vulnerabilities that counts here: that of CISA, of the EU, or both."`
	EPSS       *app.EPSS              `json:"epss"`
	Fixes      map[string]*triage.Fix `json:"fixes" about:"The version with the fix, for each family of operating systems."`
	Evaluating int                    `json:"evaluating" about:"Records that the scanner has not finished."`
	Counts     *[5]int                `json:"counts,omitempty" about:"Hosts by severity: unknown, low, medium, high, critical."`
	Scanners   []string               `json:"scanners,omitempty"`
	Kinds      map[string]int         `json:"kinds,omitempty" about:"How many hosts, images and apps."`
	NoFix      int                    `json:"noFix,omitempty" about:"In lists: on how many of the hosts no update removes it."`
	NoFixWhy   string                 `json:"noFixWhy,omitempty" about:"The reason a scanner gives for that."`
	Rated      triage.Level           `json:"rated,omitempty" about:"The highest rating of your own on an open finding, where somebody rated it higher than the scanner. The deadline follows it."`
	Taken      *app.HeldBy            `json:"taken,omitempty" about:"Who takes care of it. Missing when nobody does."`
}

func vulnerabilityOf(v app.Vulnerability) vulnerability {
	return vulnerability{ID: v.ID, Pkg: v.Pkg, Multiple: v.Multiple, rating: ratingOf(v.Top), Total: v.Total, AllHosts: v.AllHosts, Pending: v.Pending, Critical: v.Critical, Overdue: v.Overdue, Due: v.Due, KEV: v.KEV, EPSS: v.EPSS,
		Fixes: v.Fixes, Evaluating: v.Evaluating, Counts: v.Counts, Scanners: v.Scanners, Kinds: v.Kinds, NoFix: v.NoFix, NoFixWhy: v.NoFixWhy, Taken: v.Taken, Rated: v.Rated}
}

type vulnerabilityPage struct {
	page[vulnerability]
	Host     string     `json:"host,omitempty" about:"With the filter host: its name."`
	Findings int        `json:"findings" about:"The hosts of all vulnerabilities on the list added up."`
	Scope    *[9][5]int `json:"scope,omitempty" about:"With a filter: findings by state and severity under every filter but these two."`
	Risk     *app.Risk  `json:"risk"`
}

type hostWith struct {
	app.CVEHost
	N    *none  `json:"n,omitempty"`
	Code *none  `json:"code,omitempty"`
	Kind string `json:"kind"`
	rating
	Listed *bool `json:"listed,omitempty" about:"Whether pkg, fix, q, update and unfixed let it through, when one of them is asked for and makes a difference."`
}

func hostWithOf(h app.CVEHost) hostWith {
	return hostWith{CVEHost: h, Kind: kindOr(h.Kind), rating: ratingOf(h.Code)}
}

// record is a decision, or what happened to one, in the history of a vulnerability.
type record struct {
	app.Record
	Hosts *none        `json:"hosts,omitempty"`
	State triage.State `json:"state,omitempty" also:"revoked rejected withdrawn approved"`
}

type vulnerabilityDetail struct {
	*app.Detail
	Hosts   []hostWith `json:"hosts"`
	History []record   `json:"history"`
}

type scannerDetails struct {
	Info      *scannerInfo           `json:"info" about:"null when no scanner says anything."`
	Installed map[string][]installed `json:"installed" about:"The packages with the flaw, by the ID of the host."`
}

type hostPackages struct {
	Installed map[string][]installed       `json:"installed" about:"The packages with the flaw, by the ID of the vulnerability. Missing where no scanner says it."`
	Partial   bool                         `json:"partial,omitempty" about:"Wazuh did not answer, or not with everything that it has about this host. So a package that is missing here can be installed all the same."`
	Kernels   map[string]triage.KernelMark `json:"kernels,omitempty" about:"Of the versions of kernel packages among them, by name, a space and the version: running when it is the kernel that the host runs, not-running when it is installed and another one runs, unknown when nobody can tell which one runs."`
}

type scannerInfo struct {
	*scan.Detail
	Hosts *none `json:"hosts,omitempty"` // they are in "installed"
}

type installed struct {
	Pkg     string      `json:"pkg"`
	Version string      `json:"version"`
	Fix     *triage.Fix `json:"fix"`
	Scanner string      `json:"scanner"`
	Fixed   string      `json:"fixed,omitempty" about:"The fixed version as the scanner writes it."`
	Where   []string    `json:"where,omitempty"`
	NoFix   string      `json:"noFix,omitempty" about:"The reason the scanner gives for having no fixed version."`
	Update  *string     `json:"windowsUpdate,omitempty" about:"Only with the list of Windows updates, where the package is the Windows of the host: the number of the update that brings the fixed build, in digits. Empty when the list does not have the build: the update is not known."`
}

func installedOf(p *scan.Reported) installed {
	out := installed{p.Pkg, p.Version, triage.FixedIn(p.Condition), p.Scanner, p.Fixed, p.Where, "", nil}
	if p.Fixed == "" && p.NoFix != triage.Unexplained {
		out.NoFix = p.NoFix.String()
	}
	return out
}

type change struct {
	Day      string       `json:"day"`
	CVE      string       `json:"cve"`
	Host     string       `json:"host" about:"ID of the host."`
	Name     string       `json:"name" about:"Name of the host."`
	Kind     string       `json:"kind" about:"fixed or reopened. In the fixes of a time also what does not count as fixed: found-again, a fix after which the finding came back, and no-record, a fix without a record of what was seen. In the history of a CVE or host also unreported: no longer reported, but nothing proves a fix"`
	Severity triage.Level `json:"severity"`
	Pkg      string       `json:"pkg,omitempty" about:"The package of this host. Missing when it was not recorded, or when it could be one of several."`
	Days     *int         `json:"days" about:"From the first detection to the fix."`
	OnTime   *bool        `json:"ontime" about:"Fixed before it was due."`
	By       string       `json:"by,omitempty" about:"Of reopened: the scanner that found it again. Missing when it was not recorded."`
	Why      string       `json:"why,omitempty" about:"Of unreported: ignored, same-version, same-build, other-platform, other-settings, settings (of the connection) or unproven."`
	Proof    string       `json:"proof,omitempty" about:"What was seen when it counted as fixed, or left."`
}

type reportTaken struct {
	At      string `json:"at"`
	Name    string `json:"name" about:"Who brought the report: a person, a token or the connections that fetched it."`
	Actor   string `json:"actor" about:"The account or the token, or connection: and the IDs of the connections."`
	Scanner string `json:"scanner"`
	Asset   string `json:"asset" about:"What the report calls it."`
	New     int    `json:"new" about:"Findings that the report before did not have."`
	Gone    int    `json:"gone" about:"Findings that are gone from the reports of this scanner. Another one can still have them."`
	Left    int    `json:"left" about:"Of those that are gone: nothing shows that they were repaired."`
	Why     string `json:"why,omitempty" about:"Why a whole image or app is gone: not-listed by its source any more, left-out by the settings of its connection, or renamed because it had a wrong name."`
}

func changesOf(rows []store.Change) []change {
	out := make([]change, len(rows))
	for i, r := range rows {
		out[i] = change{Day: r.Day, CVE: r.CVE, Host: r.Host, Name: r.Name, Kind: r.Kind, Severity: triage.Levels[r.Severity], Pkg: r.Pkg, Days: r.Days, By: r.By, Why: r.Why, Proof: r.Proof.String()}
		if r.OnTime != nil && r.Kind == store.Fixed {
			in := *r.OnTime == 1
			out[i].OnTime = &in
		}
	}
	return out
}

type comment struct {
	store.Comment
	Own     bool      `json:"own" about:"The person who asks wrote it."`
	Deleted *deletion `json:"deleted,omitempty" about:"Somebody deleted the comment. Its text is gone."`
}

type deletion struct {
	At    string `json:"at"`
	Actor string `json:"actor"`
	Name  string `json:"name"`
}

type newComment struct {
	Text string `json:"text" about:"Up to 2,000 characters."`
}

// taking names the hosts on which somebody takes a vulnerability.
type taking struct {
	Hosts []string `json:"hosts,omitempty" about:"IDs of up to 5,000 hosts. Without them, all hosts that have it."`
	Over  bool     `json:"over,omitempty" about:"Also what somebody else has taken."`
}

type givingBack struct {
	Hosts []string `json:"hosts,omitempty" about:"IDs of up to 5,000 hosts. Without them, all of one's own."`
}

type ticket struct {
	app.TicketRow
	Hosts *none `json:"hosts,omitempty"`
	CVEs  *none `json:"cves,omitempty"`
	On    *none `json:"on,omitempty"`
	Ref   *none `json:"ref,omitempty"`
}

type newTicket struct {
	Title string  `json:"title"`
	Note  string  `json:"note,omitempty"`
	Team  *string `json:"team,omitempty" about:"ID of a team, none for hosts without one, or all, which is the default."`
	ticketChoice
}

type ticketChoice struct {
	System string `json:"system,omitempty" about:"ID of a ticket system. Without it, the one of the team."`
	Again  bool   `json:"again,omitempty" about:"Also for findings that have a ticket already, when nobody can say whether that is still open."`
}

type newStepTicket struct {
	Plan   string `json:"plan" about:"The parameters of the plan, as in its address: take=5&team=none."`
	Update string `json:"update" about:"The key of the step."`
	Title  string `json:"title"`
	Note   string `json:"note,omitempty"`
	ticketChoice
}

type host struct {
	app.HostRow
	N    *none  `json:"n,omitempty"`
	Top  *none  `json:"top,omitempty"`
	Kind string `json:"kind"`
}

type hostCVE struct {
	app.HostCVE
	Code *none `json:"code,omitempty"`
	rating
}

type hostDetail struct {
	*app.HostPage
	N      *none            `json:"n,omitempty"`
	Top    *none            `json:"top,omitempty"`
	Kind   string           `json:"kind"`
	CVEs   []hostCVE        `json:"cves"`
	Checks []app.HostPolicy `json:"checks" about:"Configuration assessment of Wazuh, one item for each policy."`

	InWazuh string `json:"inWazuh,omitempty" about:"Address of this host in the Wazuh dashboard, when that is known."`

	Perhaps []assets.Double `json:"perhaps,omitempty" about:"Hosts that may be the same machine. Only a person can say so, because something contradicts."`
}

type pack struct {
	*app.Package
	Top *none `json:"top,omitempty"`
	rating
}

func packOf(p *app.Package) pack { return pack{Package: p, rating: ratingOf(p.Top)} }

type stepHost struct {
	app.StepHost
}

type decision struct {
	app.Decision
	Hosts *none        `json:"hosts,omitempty"`
	State triage.State `json:"state,omitempty" also:"revoked rejected withdrawn approved"`

	Unchanged bool `json:"unchanged,omitempty" about:"The same decision was there already. Nothing was saved, and this is that one."`
}

// newDecision is what an analyst sends to decide.
type newDecision struct {
	CVE         string       `json:"cve"`
	Scope       string       `json:"scope" about:"host, selection, image, group, os or all. image is any version of an image, also those that come later: the value is its name without the tag."`
	Value       string       `json:"value" about:"ID of the host, name of the group or operating system, \"Selected hosts\", or * for all."`
	Severity    triage.Level `json:"severity" also:"all" about:"The highest severity that it covers, or all."`
	Hosts       []string     `json:"hosts,omitempty" about:"With the scope selection: IDs of up to 5,000 hosts."`
	Future      bool         `json:"future,omitempty" about:"A rule, which also covers hosts that appear later."`
	Fingerprint string       `json:"fingerprint,omitempty" about:"From the preview. The decision is refused when something changed since."`
	terms
}

func (d *newDecision) request() *app.Request {
	return &app.Request{Terms: d.terms.app(), CVE: d.CVE, Scope: d.Scope, Value: d.Value, Severity: d.Severity, Hosts: d.Hosts, Future: d.Future, Fingerprint: d.Fingerprint}
}

// terms are what can be edited later.
type terms struct {
	State         *triage.State `json:"state,omitempty"`
	Owner         *string       `json:"owner,omitempty" about:"ID of an owner team, or a name when there are no teams."`
	Expires       *string       `json:"expires,omitempty" about:"Last day, such as 2027-01-31. An accepted risk needs one, or never for no end date; then it needs a reason, too."`
	Reason        *string       `json:"reason,omitempty"`
	Justification *string       `json:"justification,omitempty" about:"For not-affected, in the words of VEX documents, such as component_not_present."`
}

func (t terms) app() app.Terms { return app.Terms(t) }

// revision is the number of entries in the history that somebody has seen: a change is refused when something that it is
// about has changed since.
type revision struct {
	Revision *int `json:"revision" about:"The revision in the summary that the change was made from. The answer is 409 when something was decided since about the same findings, or, for settings, when any were saved."`
}

func (r revision) number() (int, error) {
	if r.Revision == nil {
		return 0, errorf(bad, "revision is missing. It is in the summary, and in the settings for a change of the settings")
	}
	return *r.Revision, nil
}

type decisionChange struct {
	terms
	revision
}

type revocation struct {
	Reason string `json:"reason,omitempty"`
	revision
}

type hostDecisions struct {
	CVEs        []string `json:"cves" about:"Up to 1,000."`
	AnyVersion  bool     `json:"anyVersion,omitempty" about:"For an image: the decisions are for any version of it, also those that come later."`
	Severities  []string `json:"severities,omitempty" about:"What the page shows for each of them. Nothing is saved when one is rated higher now."`
	Fingerprint string   `json:"fingerprint,omitempty" about:"From the preview. With it, nothing is saved when a severity has changed since."`
	terms
	revision
}

type bulkPreview struct {
	Count    int `json:"count"`
	Replaced int `json:"replaced" about:"Decisions that would be replaced."`

	Fingerprint string `json:"fingerprint" about:"Of the vulnerabilities and their severities on this host."`
}

type stepDecisions struct {
	Plan        string `json:"plan" about:"The parameters of the plan, as in its address: take=5&team=none."`
	Update      string `json:"update" about:"The key of the step."`
	State       string `json:"state,omitempty" about:"remediation-required, which is the default, for what awaits review, or fixed for all that is open: the update is installed. Fixed holds until a scanner contradicts it."`
	Owner       string `json:"owner"`
	Reason      string `json:"reason,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty" about:"From the preview. With it, nothing is saved when the findings have changed since."`
	revision
}

type lostDecisions struct {
	List        string `json:"list" about:"The filters of the list of vulnerabilities, as in its address: group=Web&severity=high."`
	Owner       string `json:"owner"`
	Reason      string `json:"reason,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty" about:"From the preview. With it, nothing is saved when the findings have changed since."`
	revision
}

type someIDs struct {
	IDs []string `json:"ids"`
}

// saved names several decisions that were saved at once.
type saved struct {
	IDs     []string `json:"ids"`
	Waiting bool     `json:"waiting" about:"Somebody else has to approve them."`

	Unchanged int `json:"unchanged,omitempty" about:"How many were there already, with the same words. Nothing was saved for them, and ids does not name them."`
}

type scannerPage struct {
	page[source]
	Wazuh   bool      `json:"wazuh" about:"FlawForge reads Wazuh by itself."`
	Days    int       `json:"days" about:"A report is old after so many days."`
	Address string    `json:"address" about:"Where scripts upload reports."`
	Example string    `json:"example"`
	Perhaps int       `json:"perhaps" about:"So many reports are about hosts that may be the same machine as another one."`
	Limits  limits    `json:"limits"`
	Blocked *obstacle `json:"blocked,omitempty" about:"Something keeps reports from being imported, and it does not pass by itself."`

	Unreadable []unreadable `json:"unreadable,omitempty" about:"For administrators: stored reports that cannot be read. They stay in the database, and nothing in them counts as fixed."`

	Refused []refusedAsset `json:"refused,omitempty" about:"For administrators: assets whose reports were refused today because they changed more findings than fit into the history of a day. Nothing of a refused report is stored."`
}

type limits struct {
	Assets   int `json:"assets"`
	Scanners int `json:"scanners"`
	Bytes    int `json:"bytes"`
}

type joined struct {
	Host string `json:"host" about:"ID of the host."`
}

type teamPage struct {
	page[*app.TeamFigures]
	Days int `json:"days" about:"The time that fixed and reopened are about."`
}

type topHost struct {
	app.TopHost
	Kind string `json:"kind"`
}

func topHostsOf(rows []app.TopHost) []topHost {
	out := make([]topHost, len(rows))
	for i, h := range rows {
		out[i] = topHost{h, kindOr(h.Kind)}
	}
	return out
}

func packsOf(rows []*app.Package) []pack {
	out := make([]pack, len(rows))
	for i, p := range rows {
		out[i] = packOf(p)
	}
	return out
}

type teamDetail struct {
	*app.TeamPage
	TopHosts []topHost `json:"topHosts"`
}

type remediation struct {
	*app.Remediation
	Recent []change `json:"recent"`
}

type comparison struct {
	*app.Management
	Next comparisonNext `json:"next"`
}

type comparisonNext struct {
	app.Next
	Updates  []pack    `json:"updates"`
	TopHosts []topHost `json:"topHosts"`
}

type view struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Path  string `json:"path" about:"Address of the page with its filters, such as /hosts?agent=stale."`
	Start bool   `json:"start" about:"It opens first."`
}

type viewPage struct {
	page[view]
	StartPage *string `json:"startPage" about:"The page that opens first, when that is not a saved view and not the overview."`
}

type newView struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Start bool   `json:"start,omitempty"`
}

type viewChange struct {
	Path  *string `json:"path,omitempty"`
	Start *bool   `json:"start,omitempty"`
}

type startPage struct {
	Path string `json:"path" about:"Such as /teams. /overview is what everybody has at the start."`
}

type passwordChange struct {
	Current string `json:"current"`
	Next    string `json:"next"`
}

type token struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	Kind    string  `json:"kind" about:"read, reports for one that can only upload reports, or decisions for one that reads and decides, or calendar for one that fetches the calendar of deadlines and nothing else."`
	By      string  `json:"by"`
	Created string  `json:"created"`
	Expires string  `json:"expires"`
	Used    *string `json:"used"`
	Ended   bool    `json:"ended" about:"It does not work any more: the account that made it was deleted or disabled, or is no administrator now. For people from single sign-on, the role at their last sign-in counts, and their tokens end when single sign-on is switched off."`

	MakerSignIn *makerSignIn `json:"makerSignIn,omitempty" about:"Only for a token that somebody from single sign-on made."`

	Team string `json:"team,omitempty" about:"Of a calendar: the ID of its owner team. Without it, all teams."`
}

type makerSignIn struct {
	Last      *string `json:"last" about:"The last sign-in of who made the token. null: it is not known, and the days count from when the token was made."`
	Suspends  string  `json:"suspends" about:"When the token stops, unless this person signs in again before."`
	Suspended bool    `json:"suspended" about:"It does not work until this person signs in again as an administrator."`
}

type newToken struct {
	Name string `json:"name"`
	Days int    `json:"days" about:"1 to 730."`
	Kind string `json:"kind,omitempty" about:"read, which is the default, reports, decisions, or calendar."`
	Team string `json:"team,omitempty" about:"Only with calendar: the ID of the owner team whose numbers it shows. Without it, all teams."`
}

type createdToken struct {
	token
	Token string `json:"token" about:"The secret. It is not kept and cannot be shown again."`
}

type localUser struct {
	Username   string   `json:"username"`
	Name       string   `json:"name"`
	Role       string   `json:"role" about:"reader, analyst, admin, or team-reader, who sees only the hosts of the own teams."`
	Groups     []string `json:"groups" about:"IDs of owner teams."`
	Disabled   bool     `json:"disabled"`
	Locked     bool     `json:"locked" about:"After many wrong passwords from many places: only browsers and addresses from which the person signed in before can sign in for now."`
	MustChange bool     `json:"mustChange" about:"The password is a temporary one."`
	Created    string   `json:"created"`
	LastLogin  *string  `json:"lastLogin"`
}

func userOf(u *store.User) localUser {
	return localUser{u.Username, u.Name, u.Role, append([]string{}, u.Groups...), u.Disabled, account(u).Locked(time.Now()), u.MustChange, u.Created, optional(u.LastLogin)}
}

type newUser struct {
	Username string   `json:"username"`
	Name     string   `json:"name,omitempty"`
	Role     string   `json:"role"`
	Groups   []string `json:"groups,omitempty"`
}

type createdUser struct {
	localUser
	Password string `json:"password" about:"A temporary password. The person chooses another one at the first sign-in."`
}

type temporaryPassword struct {
	Password string `json:"password"`
}

// userChange leaves out what stays as it is.
type userChange struct {
	Name     *string  `json:"name,omitempty"`
	Role     *string  `json:"role,omitempty"`
	Groups   []string `json:"groups,omitempty"`
	Disabled *bool    `json:"disabled,omitempty"`
	Locked   *bool    `json:"locked,omitempty" about:"false lets everybody try the password again."`
}

type currentSettings struct {
	Values    *config.Settings `json:"values"`
	Defaults  config.Settings  `json:"defaults" about:"What applies when nothing was changed in the app."`
	Overrides []string         `json:"overrides" about:"The names of the settings that were changed in the app."`
	Channels  channels         `json:"channels"`
	Revision  int              `json:"revision"`
	History   []settingsSave   `json:"history"`
}

type channels struct {
	Mail    bool         `json:"mail"`
	Webhook bool         `json:"webhook"`
	Events  *eventsState `json:"events,omitempty" about:"How the sending to the SIEM goes. Missing without EVENTS."`
}

type settingsSave struct {
	At      string   `json:"at"`
	Actor   string   `json:"actor"`
	Name    string   `json:"name"`
	Changed []string `json:"changed"`
	Text    string   `json:"text" about:"The changes with the earlier and the new values."`
}

type settingsChange struct {
	Values map[string]jsontext.Value `json:"values" like:"settings" about:"By the name of the setting. null goes back to the configured value."`
	revision
}

type testMessage struct {
	Email string `json:"email"`
	Kind  string `json:"kind,omitempty" about:"digest, which is the default, weekly or monthly."`
	Team  string `json:"team,omitempty" about:"ID of a team, none or all."`
}

type sentMessage struct {
	Shown *string `json:"shown" about:"The text, in the public demo, which sends nothing."`
}

type loadedFeed struct {
	Kind  string `json:"kind" about:"kev or epss"`
	Count int    `json:"count"`
	Date  string `json:"date"`
}

type loadedFeeds struct {
	Loaded []loadedFeed `json:"loaded"`
}
