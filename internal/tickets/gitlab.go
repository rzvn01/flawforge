package tickets

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/connect"
)

var gitlabKind = &kind{connect.Kind{
	ID: "gitlab", Title: "GitLab", About: "Creates issues in a project on GitLab and reads whether they are closed." + standIn,
	Address: connect.Field{Label: "Address", Example: "https://gitlab.com"},
	Secret:  connect.Field{Label: "Project access token", Needed: true, Hint: "With the role Planner, or Reporter before GitLab 17.7, and the scope api, for this project only."},
	Options: append(append([]connect.Field{{ID: "project", Label: "Project", Type: "text", Needed: true, Example: "example/infrastructure", Hint: "Its path with all groups, or its ID."}}, issueLabels...),
		connect.Field{ID: "confidential", Label: "Confidential issues", Type: "switch", Hint: "Only members of the project with the role Planner or a higher one see them. Useful for a public project."}),
	Check: func(c *connect.Config) (all []connect.Wrong) {
		if p := c.Text("project"); !digits.MatchString(p) && !projectPath.MatchString(p) {
			all = append(all, wrong("project", "must be a path such as group/name, or a number")...)
		}
		return append(all, checkLabels(c)...)
	},
}, openGitLab}

var projectPath = regexp.MustCompile(`^[\p{L}\p{N}_][\p{L}\p{N}_.-]*(/[\p{L}\p{N}_][\p{L}\p{N}_.-]*)+$`)

type gitlab struct {
	*web
	config  *connect.Config
	project string
}

func openGitLab(c *connect.Config, t connect.Tools) (System, error) {
	w, err := openWeb(c, t, strings.TrimSuffix(strings.TrimSuffix(c.Address, "/"), "/api/v4")+"/api/v4", func(h http.Header, token string) { h.Set("PRIVATE-TOKEN", token) })
	if err != nil {
		return nil, err
	}
	w.explain = func(no *refusal) *connect.Problem {
		switch no.status {
		case http.StatusForbidden:
			return &connect.Problem{Text: "GitLab does not let this token do this (403).", Do: "Give it the scope api and the role Planner or Reporter in the project. An archived project takes no issues."}
		case http.StatusBadRequest, http.StatusUnprocessableEntity:
			return &connect.Problem{Text: "GitLab refused the issue (" + strconv.Itoa(no.status) + ").", Do: "Check the labels and the number of them."}
		}
		return nil
	}
	return &gitlab{w, c, c.Text("project")}, nil
}

func (g *gitlab) path(rest string) string { return "/projects/" + url.PathEscape(g.project) + rest }

func (g *gitlab) Check(ctx context.Context) (string, error) {
	var project struct {
		ID       int
		Archived bool
		Issues   string `json:"issues_access_level"`
	}
	if err := g.ask(ctx, http.MethodGet, g.path(""), nil, nil, &project); err != nil {
		return "", err
	}
	switch {
	case project.ID < 1:
		return "", &connect.Problem{Text: "The answer is not one of GitLab.", Do: "Check the address."}
	case project.Archived:
		return "", &connect.Problem{Text: "The project " + g.project + " is archived, so it takes no issues.", Do: "Choose another one."}
	case project.Issues == "disabled":
		return "", &connect.Problem{Text: "Issues are switched off in " + g.project + ".", Do: "Switch them on in the settings of the project."}
	}
	if _, err := g.Known(ctx, checkKey); err != nil {
		return "", err
	}
	// A token that may only read passes everything above. Not every version answers this, so no answer says nothing.
	var token struct{ Scopes []string }
	if g.ask(ctx, http.MethodGet, "/personal_access_tokens/self", nil, nil, &token) == nil && len(token.Scopes) > 0 && !slices.Contains(token.Scopes, "api") && !slices.Contains(token.Scopes, "granular") {
		return "", &connect.Problem{Text: "The token may read, but it cannot create issues: it does not have the scope api.", Do: "Make one with the scope api."}
	}
	return "FlawForge can read the issues of " + g.project + ". Whether it may write shows with the first ticket.", nil
}

type gitlabIssue struct {
	Number      int     `json:"iid"`
	State       string  `json:"state"`
	URL         string  `json:"web_url"`
	Description *string `json:"description"`
}

// made takes the address that GitLab names only when it is on the same server.
func (g *gitlab) made(i *gitlabIssue) *Made {
	m := &Made{Number: "#" + strconv.Itoa(i.Number), Ref: strconv.Itoa(i.Number)}
	own, _ := url.Parse(g.base)
	if u, err := url.Parse(i.URL); err == nil && own != nil && strings.EqualFold(u.Host, own.Host) && (u.Scheme == "https" || u.Scheme == own.Scheme) && u.User == nil && len(i.URL) <= 1000 {
		address := u.String()
		m.URL = &address
	}
	return m
}

func (g *gitlab) Create(ctx context.Context, t *Ticket) (*Made, error) {
	body := struct {
		Title        string `json:"title"`
		Description  string `json:"description"`
		Labels       string `json:"labels,omitempty"`
		Due          string `json:"due_date,omitempty"`
		Confidential bool   `json:"confidential,omitempty"`
	}{heading(t.Title, mostIssueTitle, true), t.fitting(mostIssueText, markdown), strings.Join(labelsFor(g.config, t.Severity), ","), t.earliest(), g.config.On("confidential")}
	var said gitlabIssue
	if err := g.ask(ctx, http.MethodPost, g.path("/issues"), nil, body, &said); err != nil {
		return nil, noTicket(err, g.title)
	}
	if said.Number < 1 {
		return nil, noTicket(&connect.Problem{Text: "The answer has no number of an issue.", Err: &refusal{status: http.StatusCreated, unsure: true}}, g.title)
	}
	return g.made(&said), nil
}

func (g *gitlab) State(ctx context.Context, ref string) (*State, error) {
	if !digits.MatchString(ref) {
		return nil, ErrGone
	}
	var said gitlabIssue
	err := g.ask(ctx, http.MethodGet, g.path("/issues/"+ref), nil, nil, &said)
	if statusOf(err) == http.StatusNotFound {
		return nil, ErrGone
	}
	if err != nil {
		return nil, err
	}
	if said.State != "opened" && said.State != "closed" || said.Number < 1 {
		return nil, &connect.Problem{Text: "The answer has no state of an issue.", Do: "Check the address."}
	}
	m := g.made(&said)
	return &State{said.State == "opened", map[string]string{"opened": "Open", "closed": "Closed"}[said.State], m.Number, m.URL}, nil
}

func (g *gitlab) Comment(ctx context.Context, ref string, about *Fixed) error {
	if !digits.MatchString(ref) {
		return ErrGone
	}
	err := g.ask(ctx, http.MethodPost, g.path("/issues/"+ref+"/notes"), nil, map[string]string{"body": markdown(about.document())}, nil)
	if statusOf(err) == http.StatusNotFound {
		return ErrGone
	}
	return err
}

func (g *gitlab) Find(ctx context.Context, id string, since time.Time) (*Made, error) {
	for page := 1; page <= mostPages; page++ {
		var all []gitlabIssue
		if err := g.ask(ctx, http.MethodGet, g.path("/issues"), url.Values{"scope": {"all"}, "order_by": {"created_at"}, "sort": {"desc"}, "per_page": {"100"}, "page": {strconv.Itoa(page)}, "created_after": {since.Add(-10 * time.Minute).UTC().Format(time.RFC3339)}, "created_before": {since.Add(10 * time.Minute).UTC().Format(time.RFC3339)}}, nil, &all); err != nil {
			return nil, err
		}
		for i := range all {
			if d := all[i].Description; d != nil && strings.Contains(*d, mark(id)) {
				return g.made(&all[i]), nil
			}
		}
		if len(all) < 100 {
			return nil, nil
		}
	}
	return nil, errFull
}

func (g *gitlab) Known(ctx context.Context, key string) (out []Known, err error) {
	var all []gitlabIssue
	if err := g.ask(ctx, http.MethodGet, g.path("/issues"), url.Values{"scope": {"created_by_me"}, "state": {"opened"}, "search": {key}, "per_page": {"100"}}, nil, &all); err != nil {
		return nil, err
	}
	if len(all) >= 100 {
		return nil, fullProblem
	}
	for i := range all {
		if d := all[i].Description; d != nil && all[i].State == "opened" && all[i].Number > 0 && strings.Contains(*d, key) {
			out = append(out, Known{*g.made(&all[i]), idIn(*d), false})
		}
	}
	return out, nil
}
