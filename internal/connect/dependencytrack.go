package connect

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// trackKind reads the findings of the projects in Dependency-Track, as described in its OpenAPI document. It was tried
// with 4.14, and follows the code of 5.2 where that differs.
var trackKind = &Kind{
	ID: "dependency-track", Title: "Dependency-Track", Scanner: "dependency-track", Assets: []string{"image", "app"}, About: "Reads the findings of the active projects in Dependency-Track.",
	Every: 4 * time.Hour, Leaves: true, Schemes: []string{"https"},
	Address: Field{Label: "Address of the API server", Example: "https://dependency-track.example.org", Hint: "The API server, which can have another address than the web page."},
	Secret:  Field{Label: "API key", Needed: true, Hint: "Of a team with the permissions VIEW_PORTFOLIO and VIEW_VULNERABILITY only."},
	Options: []Field{
		{ID: "projects", Label: "Projects", Type: "list", Hint: "Only these names, * for any characters. Empty: all that the key sees."},
		{ID: "tags", Label: "Tags", Type: "list", Hint: "Only projects with one of these tags."},
		{ID: "latest", Label: "Only the latest version of each project", Type: "switch", Hint: "The one that Dependency-Track marks as latest. It is listed without its version then, so that decisions and history go on with the next one. Off: every active version on its own."},
		{ID: "judged", Label: "Leave out what was judged there", Type: "switch", More: true, Hides: true, Hint: "Suppressed findings, and those that are not affected, false positive or resolved in Dependency-Track. What is judged there later is gone here, but not fixed. Off: they are listed like all others, because FlawForge has decisions of its own."},
	},
	Open: func(c *Config, t Tools) (Connector, error) {
		if !c.Password.Given() {
			return nil, &Problem{Text: "Dependency-Track needs an API key."}
		}
		w, err := t.Web(strings.TrimSuffix(strings.TrimSuffix(c.Address, "/"), "/api"))
		if err != nil {
			return nil, err
		}
		w.Explain = explainTrack
		w.Sign = func(r *http.Request) error {
			key, err := c.Password.Read()
			if err != nil {
				return err
			}
			r.Header.Set("X-Api-Key", strings.TrimSpace(key))
			return nil
		}
		return &track{web: w, projects: c.Items("projects"), tags: c.Items("tags"), latest: c.On("latest"), judged: c.On("judged")}, nil
	},
}

const trackPage = 100

func explainTrack(status int, _ []byte) *Problem {
	switch status {
	case http.StatusUnauthorized:
		return &Problem{Text: "Dependency-Track refused the API key (401).", Do: "Check it. Keys are under Administration, Access Management, Teams.", Wait: true}
	case http.StatusForbidden:
		return &Problem{Text: "The API key may not read this (403).", Do: "Give its team the permissions VIEW_PORTFOLIO and VIEW_VULNERABILITY, and the projects when portfolio access control is on."}
	case http.StatusNotFound:
		return errNoTrack(nil)
	}
	return nil
}

func errNoTrack(err error) *Problem {
	return &Problem{Text: "There is no API of Dependency-Track at this address.", Do: "Give the address of the API server. The web page can have another one.", Err: err}
}

type track struct {
	web            *Web
	projects, tags []string
	latest, judged bool
}

// moment is a time as Dependency-Track writes it: milliseconds, or text.
type moment struct{ time.Time }

func (m *moment) UnmarshalJSON(data []byte) error {
	if ms, err := strconv.ParseInt(string(data), 10, 64); err == nil && ms > 0 {
		m.Time = report.SaneTime(time.UnixMilli(ms))
	} else if t, err := time.Parse(time.RFC3339, string(bytes.Trim(data, `"`))); err == nil {
		m.Time = report.SaneTime(t)
	}
	return nil
}

type trackProject struct {
	UUID, Name, Version, Classifier, Purl string
	Active                                *bool
	Latest                                bool    `json:"isLatest"`
	Inactive                              moment  `json:"inactiveSince"`
	Imported                              moment  `json:"lastBomImport"`
	Analyzed                              moment  `json:"lastVulnerabilityAnalysis"`
	Collection                            *string `json:"collectionLogic"`
	Tags                                  []struct{ Name string }
	Metrics                               struct {
		Critical, High, Medium, Low, Unassigned, Components, Vulnerabilities, Suppressed, FindingsTotal, FindingsAudited int
	}
}

func (t *track) version(ctx context.Context) (string, error) {
	var about struct{ Application, Version string }
	err := t.web.Get(ctx, "/api/version", nil, nil, 1<<20, func(r io.Reader) error {
		if json.NewDecoder(r).Decode(&about) != nil || !strings.Contains(strings.ToLower(about.Application), "dependency-track") {
			return errNoTrack(errors.New("not the expected JSON"))
		}
		return nil
	})
	return versionOnly(about.Version), err
}

// see returns the projects that are wanted, each once.
func (t *track) see(ctx context.Context) (list []trackProject, err error) {
	q := url.Values{"pageSize": {strconv.Itoa(trackPage)}, "excludeInactive": {"true"}}
	kept := room{}
	err = pages(ctx, t.web, "/api/v1/project", "pageNumber", q, "Dependency-Track", func(p *trackProject) string { return p.UUID }, func(p *trackProject) error {
		if p.Active != nil && !*p.Active || !p.Inactive.IsZero() || p.Collection != nil && *p.Collection != "NONE" {
			return nil // a collection has only the numbers of its children
		}
		tagged := len(t.tags) == 0 || slices.ContainsFunc(p.Tags, func(x struct{ Name string }) bool { return fits(t.tags, x.Name) })
		if !tagged || !fits(t.projects, p.Name) {
			return nil
		}
		p.Tags = nil
		list = append(list, *p)
		return kept.take(p.UUID, p.Name, p.Version, p.Classifier, p.Purl)
	})
	return list, err
}

// asset names a project.
func (t *track) asset(p *trackProject) report.Asset {
	name, version := strings.TrimSpace(p.Name), strings.TrimSpace(p.Version)
	kind, rest, _ := strings.Cut(strings.TrimPrefix(p.Purl, "pkg:"), "/")
	if p.Classifier != "CONTAINER" && kind != "docker" && kind != "oci" {
		if version != "" && !t.latest {
			name += " " + version
		}
		return report.Asset{Kind: "app", Name: name}
	}
	// pkg:oci/debian@sha256%3A244f?repository_url=docker.io/library/debian&tag=bookworm
	path, query, _ := strings.Cut(rest, "?")
	path, at, _ := strings.Cut(path, "@")
	at, _ = url.PathUnescape(at)
	path, _ = url.PathUnescape(path)
	q, _ := url.ParseQuery(query)
	digest := ""
	for _, s := range []string{at, version} {
		if strings.HasPrefix(s, "sha256:") {
			digest = cmp.Or(digest, s)
		}
	}
	// The name of the project counts, unless the package URL knows the registry and the project has only the last part.
	if repository := q.Get("repository_url"); kind == "oci" && repository != "" && strings.HasSuffix("/"+repository, "/"+name) {
		name = repository
	} else if kind == "docker" && repository != "" && path == name {
		name = strings.TrimSuffix(repository, "/") + "/" + path
	}
	if strings.Contains(name[strings.LastIndexByte(name, '/')+1:], ":") || strings.Contains(name, "@") {
		return report.Image(name, digest)
	}
	tag := cmp.Or(version, q.Get("tag"))
	switch {
	case tag != "" && !strings.HasPrefix(tag, "sha256:"):
		name += ":" + tag
	case q.Get("tag") != "":
		name += ":" + q.Get("tag")
	case digest != "":
		name += "@" + digest
	}
	return report.Image(name, digest)
}

// trackUnit is what Get needs to know. It is the Version of a unit, and so another one whenever something changes.
type trackUnit struct {
	Project string    `json:"p"`
	Kind    string    `json:"k"`
	Name    string    `json:"n"`
	Scanned time.Time `json:"t,omitzero"`
	Sum     string    `json:"s"`
	Import  int64     `json:"i,omitempty"` // when its package list came, in milliseconds
}

func (t *track) List(ctx context.Context, _ string) (*Listing, error) {
	if _, err := t.version(ctx); err != nil {
		return nil, err
	}
	if err := t.mayRead(ctx); err != nil {
		return nil, err
	}
	projects, err := t.see(ctx)
	if err != nil {
		return nil, err
	}
	out, kept := &Listing{}, room{}
	empty, waiting, suppressed, older, unmarked := 0, 0, 0, 0, map[string]bool{}
	marked, latest := map[string]bool{}, map[string]int{} // by name
	for i := range projects {
		if projects[i].Latest {
			marked[projects[i].Name] = true
			latest[strings.TrimSpace(projects[i].Name)]++
		}
	}
	// Versions before 4.13 do not say when they looked for vulnerabilities.
	says := slices.ContainsFunc(projects, func(p trackProject) bool { return !p.Analyzed.IsZero() })
	for i := range projects {
		p := &projects[i]
		if t.latest && !p.Latest {
			if older++; !marked[p.Name] {
				unmarked[p.Name] = true
			}
			continue
		}
		a := t.asset(p)
		u := Unit{Key: p.UUID, Name: strings.TrimSpace(p.Name + " " + p.Version)}
		if t.latest {
			u.Key = "latest " + p.Name // the next version takes its place
			if latest[strings.TrimSpace(p.Name)] > 1 {
				// Two of different people, maybe. None may take the place of the other.
				u.Key = p.UUID
				if a.Kind == "app" {
					a.Name = strings.TrimSpace(a.Name + " " + strings.TrimSpace(p.Version))
				}
			}
		}
		switch {
		case p.Imported.IsZero() && p.Metrics.Components == 0:
			empty++
			u.Later = true
		case says && (p.Analyzed.IsZero() || p.Analyzed.Before(p.Imported.Time)):
			waiting++ // the new packages have no findings yet
			u.Later = true
		}
		if !u.Later {
			suppressed += p.Metrics.Suppressed
			sum := sha256.New()
			fmt.Fprint(sum, p.Imported.UnixMilli(), p.Analyzed.UnixMilli(), p.Metrics, t.judged)
			scanned := p.Analyzed.Time
			if scanned.IsZero() {
				scanned = p.Imported.Time
			}
			version, err := json.Marshal(trackUnit{Project: p.UUID, Kind: a.Kind, Name: a.Name, Scanned: scanned, Sum: hex.EncodeToString(sum.Sum(nil)[:12]), Import: p.Imported.UnixMilli()})
			if err != nil {
				return nil, err
			}
			u.Version = string(version)
		}
		if err := kept.take(u.Key, u.Name, u.Version); err != nil {
			return nil, err
		}
		out.Units = append(out.Units, u)
	}
	var notes notes
	notes.say(empty, "1 project has no packages, so nothing is known about it.", "%d projects have no packages, so nothing is known about them.")
	notes.say(waiting, "1 project waits for Dependency-Track to look for vulnerabilities. What was known of it stays.", "%d projects wait for Dependency-Track to look for vulnerabilities. What was known of them stays.")
	notes.say(len(unmarked), "1 project has no version that is marked as latest, so it is left out.", "%d projects have no version that is marked as latest, so they are left out.")
	if t.judged {
		// The list of projects has no number of those that are judged and not suppressed.
		notes = append(notes, "What was judged in Dependency-Track is left out, as the settings say: suppressed, not affected, false positive or resolved.")
		notes.say(suppressed, "1 of these is suppressed.", "%d of these are suppressed.")
	} else {
		notes.say(suppressed, "1 finding is suppressed in Dependency-Track. It is listed here like all others, until someone decides about it here or the settings leave it out.", "%d findings are suppressed in Dependency-Track. They are listed here like all others, until someone decides about them here or the settings leave them out.")
	}
	out.Note = notes.text()
	return out, nil
}

func (t *track) Get(ctx context.Context, u *Unit) (list []report.Report, err error) {
	var about trackUnit
	if json.Unmarshal([]byte(u.Version), &about) != nil || about.Project == "" {
		return nil, ErrGone
	}
	version, err := t.version(ctx)
	if err != nil {
		return nil, err
	}
	// Version 4 answers with everything, whatever is asked for. Version 5 has pages of any size: one is best, because
	// nothing can move to another page meanwhile.
	q := url.Values{"suppressed": {"true"}, "pageSize": {"1000000"}}
	all := report.NewTrack(MostReport, t.judged)
	for page := 1; ; page++ {
		if page > mostPages {
			return nil, &report.Error{Text: "The findings of this project come on more pages than FlawForge reads."}
		}
		q.Set("pageNumber", strconv.Itoa(page))
		rows := 0
		err := t.web.Get(ctx, "/api/v1/finding/project/"+url.PathEscape(about.Project), q, http.Header{"Accept": {"application/json"}}, MostReport, func(in io.Reader) (err error) {
			rows, err = all.Page(in)
			return err
		})
		switch StatusOf(err) {
		case http.StatusNotFound:
			return nil, ErrGone
		case http.StatusForbidden:
			return nil, ErrLater // taken away from the team; the next list knows
		}
		if err != nil {
			return nil, err
		}
		if major, _, _ := strings.Cut(version, "."); rows == 0 || major == "4" || major == "3" {
			break
		}
	}
	r, err := all.Report()
	if err != nil {
		return nil, err
	}
	// The digest of an image is left out: anybody who can edit a project can write one there, and of two reports about
	// the same digest only the newer one would count.
	r.Version, r.Scanned, r.Asset = version, about.Scanned, report.Asset{Kind: about.Kind, Name: about.Name}
	if r.Asset.Builds = []string{report.NoBuild}; about.Import > 0 {
		// Only another package list can show a repair. What is suppressed there, or corrected in its database, does not.
		r.Asset.Builds = []string{"import " + strconv.FormatInt(about.Import, 10)}
	}
	return []report.Report{*r}, nil
}

// mayRead tries the right to read findings, which is another one than for the list. A project that cannot exist is enough:
// without the right, the answer is 403 and not 404.
func (t *track) mayRead(ctx context.Context) error {
	err := t.web.Get(ctx, "/api/v1/finding/project/00000000-0000-4000-8000-000000000000", nil, nil, MostList, func(io.Reader) error { return nil })
	switch StatusOf(err) {
	case http.StatusForbidden:
		return &Problem{Text: "The API key may not read findings (403).", Do: "Give its team the permissions VIEW_PORTFOLIO and VIEW_VULNERABILITY.", Err: &StatusError{http.StatusForbidden}}
	case http.StatusNotFound:
		return nil
	}
	return err
}

func (t *track) Check(ctx context.Context) (string, error) {
	version, err := t.version(ctx)
	if err != nil {
		return "", err
	}
	projects, err := t.see(ctx)
	if err != nil {
		return "", err
	}
	if err := t.mayRead(ctx); err != nil {
		return "", err
	}
	text := fmt.Sprintf("Works. Dependency-Track %s, sees %s.", version, count(len(projects), "active project"))
	if len(projects) == 0 {
		text = fmt.Sprintf("The API key works with Dependency-Track %s, but no active project fits.", version)
		if len(t.projects)+len(t.tags) > 0 {
			return text + " Check the names and tags in the settings.", nil
		}
		return text + " With portfolio access control, add the projects to the team of the key.", nil
	}
	return text, nil
}
