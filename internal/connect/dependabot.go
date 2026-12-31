package connect

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// dependabotKind reads the Dependabot alerts of GitHub with the REST API, as described at
// https://docs.github.com/en/rest/dependabot/alerts, and its limits as at
// https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api. It was not tried on GitHub yet.
var dependabotKind = &Kind{
	ID: "dependabot", Title: "GitHub Dependabot", Scanner: "dependabot", Assets: []string{"app"}, About: "Reads the Dependabot alerts of repositories on GitHub or GitHub Enterprise Server." + standIn,
	Every: 6 * time.Hour, Schemes: []string{"https"},
	Address: Field{Label: "Address of the API", Example: "https://api.github.com", Hint: "For GitHub Enterprise Server the address of the server, such as https://github.example.org."},
	Secret:  Field{Label: "Token", Needed: true, Hint: `A fine-grained personal access token with the repository permission "Dependabot alerts: Read-only" and nothing else.`},
	Options: []Field{
		{ID: "organization", Label: "Organization", Type: "text", Hint: "All its repositories that have alerts. Empty: only the repositories below."},
		{ID: "repositories", Label: "Repositories", Type: "list", Hint: "As owner/name. With an organization: only these of its repositories, * for any characters."},
		{ID: "judged", Label: "Leave out what was dismissed there", Type: "switch", More: true, Hides: true, Hint: "What is dismissed there later is gone here, but not fixed. Off: dismissed alerts are listed like all others, because FlawForge has decisions of its own."},
	},
	Check: func(c *Config) (wrong []Wrong) {
		org, list := strings.TrimSpace(c.values.text("organization")), c.Items("repositories")
		if org != "" && !githubName(org) {
			wrong = append(wrong, Wrong{"organization", "must be the name of an organization, not an address"})
		}
		if org == "" && len(list) == 0 {
			wrong = append(wrong, Wrong{"organization", "is needed, or name repositories"})
		}
		if org == "" && slices.ContainsFunc(list, func(s string) bool { _, _, ok := repoName(s); return !ok }) {
			wrong = append(wrong, Wrong{"repositories", "must each be owner/name, without *"})
		}
		return wrong
	},
	Open: func(c *Config, t Tools) (Connector, error) {
		if !c.Password.Given() {
			return nil, &Problem{Text: "It needs a token."}
		}
		w, err := t.Web(githubAPI(c.Address))
		if err != nil {
			return nil, err
		}
		w.Sign = func(r *http.Request) error {
			token, err := c.Password.Read()
			if err != nil {
				return err
			}
			r.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
			r.Header.Set("Accept", "application/vnd.github+json")
			r.Header.Set("X-GitHub-Api-Version", "2022-11-28")
			return nil
		}
		w.Busy, w.Explain = githubBusy, explainGitHub
		return &dependabot{web: w, org: strings.TrimSpace(c.values.text("organization")), repos: c.Items("repositories"), judged: c.On("judged")}, nil
	},
}

var githubNames = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)

func githubName(s string) bool { return githubNames.MatchString(s) && s != "." && s != ".." }

func repoName(s string) (owner, name string, ok bool) {
	owner, name, ok = strings.Cut(strings.TrimSpace(s), "/")
	return owner, name, ok && githubName(owner) && githubName(name)
}

// githubAPI is where the API is below what somebody typed. GitHub Enterprise Server has it under /api/v3.
func githubAPI(address string) string {
	u, err := url.Parse(strings.TrimSuffix(address, "/"))
	if err != nil {
		return address
	}
	switch host := strings.ToLower(u.Hostname()); {
	case host == "github.com" || host == "www.github.com":
		u.Host, u.Path = "api.github.com", ""
	case u.Path == "" && !strings.HasPrefix(host, "api."):
		u.Path = "/api/v3"
	}
	return u.String()
}

const githubPatience = 10 * time.Minute

// githubBusy reads the limits of GitHub, which answers 403 or 429 and says when to come back. -1: too long to wait now.
func githubBusy(status int, h http.Header) time.Duration {
	if status != http.StatusForbidden && status != http.StatusTooManyRequests {
		return 0
	}
	var wait time.Duration
	if s, err := strconv.Atoi(h.Get("Retry-After")); err == nil && s > 0 {
		wait = time.Duration(min(s, 86400)) * time.Second
	} else if h.Get("X-RateLimit-Remaining") == "0" {
		reset, _ := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64)
		wait = max(time.Until(time.Unix(reset, 0))+time.Second, time.Second)
	} else if status == http.StatusTooManyRequests {
		wait = time.Minute // as GitHub says for an answer without a time
	}
	if wait > githubPatience {
		return -1
	}
	return wait
}

var errAlertsOff = errors.New("there are no Dependabot alerts for this repository")

func explainGitHub(status int, body []byte) *Problem {
	text := strings.ToLower(string(body))
	switch {
	case status == http.StatusUnauthorized:
		return &Problem{Text: "GitHub refused the token (401).", Do: "Check it, and whether it has expired.", Wait: true}
	case status == http.StatusTooManyRequests || status == http.StatusForbidden && strings.Contains(text, "rate limit"):
		return &Problem{Text: "GitHub gets too many requests of this token.", Do: "It is tried again later. Fetch less often if it stays.", Wait: true}
	case status == http.StatusForbidden && (strings.Contains(text, "disabled") || strings.Contains(text, "archived")):
		return &Problem{Text: "Dependabot alerts are off for this repository (403).", Do: "Switch them on there, or take it out of the list.", Err: errors.Join(&StatusError{status}, errAlertsOff)}
	case status == http.StatusForbidden:
		return &Problem{Text: "The token may not read Dependabot alerts (403).", Do: `Give it the permission "Dependabot alerts: Read-only". An organization may have to approve it.`}
	case status == http.StatusNotFound:
		return &Problem{Text: "GitHub does not show this to the token (404).", Do: "Check the names and the address, and which repositories the token is for."}
	}
	return nil
}

type dependabot struct {
	web    *Web
	org    string
	repos  []string
	judged bool
}

func (d *dependabot) client() *Web { return d.web }

type alert struct {
	Number     int64
	State      string
	Updated    string `json:"updated_at"`
	HTMLURL    string `json:"html_url"`
	Repository struct {
		FullName string `json:"full_name"`
	}
	Dependency struct {
		Package struct{ Ecosystem, Name string }
		Path    string `json:"manifest_path"`
	}
	Advisory struct {
		CVE                  string `json:"cve_id"`
		Summary, Description string
		Severity             string
		CVSS                 struct{ Score float64 }
		Scores               struct {
			V3 struct{ Score float64 } `json:"cvss_v3"`
			V4 struct{ Score float64 } `json:"cvss_v4"`
		} `json:"cvss_severities"`
		Identifiers []struct{ Type, Value string }
		References  []struct{ URL string }
		Published   time.Time `json:"published_at"`
	} `json:"security_advisory"`
	Vulnerability struct {
		Severity string
		Patched  struct{ Identifier string } `json:"first_patched_version"`
	} `json:"security_vulnerability"`
}

func (a *alert) cve() string {
	if a.Advisory.CVE != "" {
		return a.Advisory.CVE
	}
	for _, x := range a.Advisory.Identifiers {
		if x.Type == "CVE" {
			return x.Value
		}
	}
	return ""
}

// name is what GitHub calls an advisory, for one that has no CVE.
func (a *alert) name() string {
	for _, x := range a.Advisory.Identifiers {
		if x.Type == "GHSA" {
			return x.Value
		}
	}
	return ""
}

// alerts reads every page of a list. The pages are named by a cursor in the header Link, or by a number on an older
// server; only that is taken from it, so no answer can send the token somewhere else.
func (d *dependabot) alerts(ctx context.Context, path string, each func(*alert) error) error {
	q, seen := url.Values{"per_page": {"100"}}, map[string]bool{}
	w := *d.web
	for range mostPages {
		name, next, more := "", "", false
		w.Answered = func(h http.Header) { name, next, more = nextPage(h) }
		err := w.Get(ctx, path, q, nil, MostList, listing("GitHub", func(l *lister) error {
			return rows(l, func(a *alert) error { return each(a) })
		}))
		if err != nil || !more {
			return err
		}
		if next == "" { // the list goes on, and nobody knows where: it must not look complete
			return &Problem{Text: "GitHub names the next page of its alerts in a way that FlawForge does not know.", Do: "Please report it, with the version of GitHub Enterprise Server."}
		}
		if seen[name+" "+next] {
			break
		}
		seen[name+" "+next] = true
		q.Del("after")
		q.Del("page")
		q.Set(name, next)
	}
	return errTooMany
}

var nextLink = regexp.MustCompile(`<([^<>]+)>\s*;[^,<]*rel="next"`)

// nextPage tells whether an answer names a next page, and how to ask for it: with a cursor, or with a number.
func nextPage(h http.Header) (name, value string, more bool) {
	m := nextLink.FindStringSubmatch(strings.Join(h.Values("Link"), ", "))
	if m == nil {
		return "", "", false
	}
	if u, err := url.Parse(m[1]); err == nil {
		for _, name := range []string{"after", "page"} {
			if v := u.Query().Get(name); v != "" && len(v) <= 1000 {
				return name, v, true
			}
		}
	}
	return "", "", true
}

func repoPath(owner, name string) string {
	return "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(name) + "/dependabot/alerts"
}

func (d *dependabot) wanted(full string) bool {
	_, name, ok := repoName(full)
	return ok && (len(d.repos) == 0 || fits(d.repos, full) || fits(d.repos, name))
}

type found struct {
	states map[string][]string // by repository: what its alerts are
	unread map[string]error
}

// see asks for all alerts, the fixed ones too: a repository whose alerts are all fixed still has to be read.
func (d *dependabot) see(ctx context.Context) (*found, error) {
	f, kept := &found{states: map[string][]string{}, unread: map[string]error{}}, room{}
	note := func(repo string, a *alert) error {
		state := fmt.Sprint(a.Number, " ", clip(a.State, 20), " ", clip(a.Updated, 40))
		f.states[repo] = append(f.states[repo], state)
		return kept.take(repo, state)
	}
	if d.org != "" {
		err := d.alerts(ctx, "/orgs/"+url.PathEscape(d.org)+"/dependabot/alerts", func(a *alert) error {
			if !d.wanted(a.Repository.FullName) {
				return nil
			}
			return note(a.Repository.FullName, a)
		})
		return f, err
	}
	for _, one := range d.repos {
		owner, name, _ := repoName(one)
		repo := owner + "/" + name
		if _, ok := f.states[repo]; ok {
			continue
		}
		var list []*alert
		err := d.alerts(ctx, repoPath(owner, name), func(a *alert) error {
			list = append(list, &alert{Number: a.Number, State: clip(a.State, 20), Updated: clip(a.Updated, 40)})
			return kept.take(repo)
		})
		if p, ok := errors.AsType[*Problem](err); closed(err) && !(ok && p.Wait) { // a limit is about all of them
			f.unread[repo] = within(repo, err)
			continue
		}
		if err != nil {
			return nil, err
		}
		f.states[repo] = []string{}
		for _, a := range list {
			if err := note(repo, a); err != nil {
				return nil, err
			}
		}
	}
	return f, nil
}

type dependabotUnit struct {
	Repo string `json:"r"`
	Sum  string `json:"s"`
}

func (d *dependabot) List(ctx context.Context, _ string) (*Listing, error) {
	f, err := d.see(ctx)
	if err != nil {
		return nil, err
	}
	out := &Listing{Unread: f.unread}
	for _, repo := range slices.Sorted(maps.Keys(f.states)) {
		states := f.states[repo]
		slices.Sort(states)
		sum := sha256.Sum256(fmt.Appendf(nil, "%t %s", d.judged, strings.Join(states, "\n")))
		version, err := json.Marshal(dependabotUnit{repo, hex.EncodeToString(sum[:12])})
		if err != nil {
			return nil, err
		}
		out.Units = append(out.Units, Unit{Key: repo, Name: repo, Scope: repo, Version: string(version)})
	}
	var notes notes
	for _, repo := range slices.Sorted(maps.Keys(f.unread)) {
		if len(notes) < 3 {
			notes = append(notes, f.unread[repo].Error())
		}
	}
	notes.say(len(f.unread)-3, "1 more repository cannot be read.", "%d more repositories cannot be read.")
	out.Note = notes.text()
	return out, nil
}

func (d *dependabot) Get(ctx context.Context, u *Unit) ([]report.Report, error) {
	var about dependabotUnit
	_ = json.Unmarshal([]byte(u.Version), &about)
	owner, name, ok := repoName(about.Repo)
	if !ok {
		return nil, ErrGone
	}
	r, size := report.NewAlerted(about.Repo), 0
	err := d.alerts(ctx, repoPath(owner, name), func(a *alert) error {
		pkg, x := a.Dependency.Package.Name, &a.Advisory
		if size += len(x.Description) + len(x.Summary) + 1000; size > MostReport {
			return &report.Error{Text: "The alerts of this repository are more than FlawForge reads."}
		}
		switch {
		case a.State == "fixed":
			r.Closed(cmp.Or(a.cve(), a.name()), pkg)
			return nil
		case d.judged && (a.State == "dismissed" || a.State == "auto_dismissed"):
			r.Dismissed(cmp.Or(a.cve(), a.name()), pkg)
			return nil
		}
		flaw := report.Advisory{CVE: a.cve(), Name: a.name(), Package: pkg, Fixed: a.Vulnerability.Patched.Identifier, Manifest: a.Dependency.Path, Title: x.Summary, Description: x.Description,
			Severity: x.Severity, Published: x.Published, Links: []string{a.HTMLURL}}
		if a.Vulnerability.Severity != "" {
			flaw.Severity = a.Vulnerability.Severity
		}
		for _, score := range []float64{x.Scores.V4.Score, x.Scores.V3.Score, x.CVSS.Score} {
			if flaw.Score == 0 {
				flaw.Score = score
			}
		}
		for _, ref := range x.References {
			flaw.Links = append(flaw.Links, ref.URL)
		}
		return r.Flaw(flaw)
	})
	switch {
	case StatusOf(err) == http.StatusNotFound:
		return nil, ErrGone
	case errors.Is(err, errAlertsOff):
		return nil, ErrLater
	case err != nil:
		return nil, err
	}
	out, err := r.Report()
	if err != nil {
		return nil, err
	}
	return []report.Report{*out}, nil
}

func (d *dependabot) Check(ctx context.Context) (string, error) {
	f, err := d.see(ctx)
	if err != nil {
		return "", err
	}
	if len(f.states) == 0 {
		for _, repo := range slices.Sorted(maps.Keys(f.unread)) {
			return "", f.unread[repo]
		}
		return "The token works, but no repository with alerts fits.", nil
	}
	alerts := 0
	for _, list := range f.states {
		alerts += len(list)
	}
	text := fmt.Sprintf("Works. Sees %s in %d repositories.", count(alerts, "alert"), len(f.states))
	if len(f.states) == 1 {
		text = fmt.Sprintf("Works. Sees 1 repository with %s.", count(alerts, "alert"))
	}
	if len(f.unread) > 0 {
		text += fmt.Sprintf(" %d cannot be read.", len(f.unread))
	}
	return text, nil
}
