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

// Gitea and Forgejo, which began as a copy of it, have the same API for issues. It is close to the one of GitHub.

var giteaKind, forgejoKind = giteaLike("gitea", "Gitea"), giteaLike("forgejo", "Forgejo")

func giteaLike(id, title string) *kind {
	return &kind{connect.Kind{
		ID: id, Title: title, About: "Creates issues in a repository on " + title + " and reads whether they are closed." + standIn,
		Address: connect.Field{Label: "Address", Example: "https://git.example.org"},
		Secret:  connect.Field{Label: "Access token", Needed: true, Hint: "With write:issue, read:repository and read:user, of an account of its own that reaches this repository only."},
		Options: append([]connect.Field{{ID: "repository", Label: "Repository", Type: "text", Needed: true, Example: "example/infrastructure"}}, issueLabels...),
		Check: func(c *connect.Config) (all []connect.Wrong) {
			// A user of Gitea can have dots and underscores in the name.
			if r := c.Text("repository"); !giteaRepository.MatchString(r) || strings.HasSuffix(r, "/.") || strings.HasSuffix(r, "/..") {
				all = append(all, wrong("repository", "must have the form owner/name")...)
			}
			return append(all, checkLabels(c)...)
		},
	}, openGitea}
}

const giteaPage = 50 // the most that a server gives, unless it was set otherwise

var giteaRepository = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9._-]{1,100}$`)

type gitea struct {
	*web
	config     *connect.Config
	site, repo string
}

func openGitea(c *connect.Config, t connect.Tools) (System, error) {
	site := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(c.Address, "/"), "/api/v1"), "/")
	w, err := openWeb(c, t, site+"/api/v1", func(h http.Header, token string) { h.Set("Authorization", "token "+token) })
	if err != nil {
		return nil, err
	}
	g := &gitea{w, c, site, c.Text("repository")}
	w.explain = func(no *refusal) *connect.Problem {
		switch no.status {
		case http.StatusForbidden:
			return &connect.Problem{Text: w.title + " does not let this token do this (403).", Do: "Give it write:issue, read:repository and read:user, and let its account into " + g.repo + "."}
		case http.StatusLocked:
			return &connect.Problem{Text: "The repository " + g.repo + " is archived or locked (423), so it takes no issues.", Do: "Choose another one."}
		case http.StatusUnprocessableEntity:
			return &connect.Problem{Text: w.title + " refused the issue (422).", Do: "Check the labels."}
		}
		return nil
	}
	return g, nil
}

func (g *gitea) path(rest string) string { return "/repos/" + g.repo + rest }

// giteaPages reads a list page by page, until an empty one or until each has enough. A server can give fewer than asked for.
func giteaPages[T any](ctx context.Context, g *gitea, path string, query url.Values, each func([]T) (enough bool)) error {
	for page := 1; page <= 2*mostPages; page++ {
		query.Set("page", strconv.Itoa(page))
		query.Set("limit", strconv.Itoa(giteaPage))
		var all []T
		if err := g.ask(ctx, http.MethodGet, path, query, nil, &all); err != nil {
			return err
		}
		if len(all) == 0 || each(all) {
			return nil
		}
	}
	return errFull
}

// labelIDs are the numbers of the labels, because an issue takes no names.
func (g *gitea) labelIDs(ctx context.Context, names []string) ([]int64, error) {
	if len(names) == 0 {
		return nil, nil
	}
	type label struct {
		ID   int64
		Name string
	}
	var there []label
	err := giteaPages(ctx, g, g.path("/labels"), url.Values{}, func(all []label) bool { there = append(there, all...); return false })
	if err == errFull {
		return nil, &connect.Problem{Text: g.repo + " has too many labels to look through.", Do: "Set no label."}
	}
	if err != nil {
		return nil, err
	}
	var out []int64
	for _, name := range names {
		i := slices.IndexFunc(there, func(l label) bool { return strings.EqualFold(l.Name, name) })
		if i < 0 {
			all := make([]string, len(there))
			for j, l := range there {
				all[j] = l.Name
			}
			return nil, &connect.Problem{Text: "The repository " + g.repo + " has no label " + name + ". It has: " + someOf(all) + ".", Do: "Make it there, among the labels of the repository, or choose another one."}
		}
		out = append(out, there[i].ID)
	}
	return out, nil
}

func (g *gitea) Check(ctx context.Context) (string, error) {
	var repo struct {
		Name        string
		Archived    bool
		Issues      *bool `json:"has_issues"`
		Permissions *struct{ Push bool }
	}
	if err := g.ask(ctx, http.MethodGet, g.path(""), nil, nil, &repo); err != nil {
		return "", err
	}
	switch {
	case repo.Name == "":
		return "", &connect.Problem{Text: "The answer is not one of " + g.title + ".", Do: "Check the address."}
	case repo.Archived:
		return "", &connect.Problem{Text: "The repository " + g.repo + " is archived, so it takes no issues.", Do: "Choose another one."}
	case repo.Issues != nil && !*repo.Issues:
		return "", &connect.Problem{Text: "Issues are switched off in " + g.repo + ".", Do: "Switch them on in the settings of the repository."}
	}
	var labels []string
	for _, severity := range []string{"", "Critical", "High", "Medium", "Low", "Unknown"} {
		for _, l := range labelsFor(g.config, severity) {
			if !slices.Contains(labels, l) {
				labels = append(labels, l)
			}
		}
	}
	// Whoever may not write to the repository can make an issue, and its labels and due date are left out without a word.
	if len(labels) > 0 && repo.Permissions != nil && !repo.Permissions.Push {
		return "", &connect.Problem{Text: "The account of the token may not write in " + g.repo + ", so " + g.title + " would leave out the labels.", Do: "Give the account write access, or set no label."}
	}
	if _, err := g.labelIDs(ctx, labels); err != nil {
		return "", err
	}
	if _, err := g.me(ctx); err != nil {
		return "", err
	}
	if _, err := g.Known(ctx, checkKey); err != nil {
		return "", err
	}
	return "FlawForge can read the issues of " + g.repo + ". Whether it may write shows with the first ticket.", nil
}

// me is the account of the token.
func (g *gitea) me(ctx context.Context) (string, error) {
	var user struct{ Login string }
	if err := g.ask(ctx, http.MethodGet, "/user", nil, nil, &user); err != nil {
		return "", err
	}
	if user.Login == "" {
		return "", &connect.Problem{Text: "The answer is not one of " + g.title + ".", Do: "Check the address."}
	}
	return user.Login, nil
}

type giteaIssue struct {
	Number int
	State  string
	Body   string
	User   struct{ Login string }
}

func (g *gitea) made(n int) *Made {
	address := g.site + "/" + g.repo + "/issues/" + strconv.Itoa(n)
	return &Made{Number: "#" + strconv.Itoa(n), URL: &address, Ref: strconv.Itoa(n)}
}

func (g *gitea) Create(ctx context.Context, t *Ticket) (*Made, error) {
	labels, err := g.labelIDs(ctx, labelsFor(g.config, t.Severity))
	if err != nil {
		return nil, noTicket(err, g.title)
	}
	body := struct {
		Title  string  `json:"title"`
		Body   string  `json:"body"`
		Labels []int64 `json:"labels,omitempty"`
		Due    string  `json:"due_date,omitempty"`
	}{Title: heading(t.Title, mostIssueTitle, true), Body: t.fitting(mostIssueText, markdown), Labels: labels}
	if day := t.earliest(); day != "" {
		body.Due = day + "T23:59:59Z"
	}
	var said giteaIssue
	if err := g.ask(ctx, http.MethodPost, g.path("/issues"), nil, body, &said); err != nil {
		return nil, noTicket(err, g.title)
	}
	if said.Number < 1 {
		return nil, noTicket(&connect.Problem{Text: "The answer has no number of an issue.", Err: &refusal{status: http.StatusCreated, unsure: true}}, g.title)
	}
	return g.made(said.Number), nil
}

func (g *gitea) State(ctx context.Context, ref string) (*State, error) {
	if !digits.MatchString(ref) {
		return nil, ErrGone
	}
	var said giteaIssue
	err := g.ask(ctx, http.MethodGet, g.path("/issues/"+ref), nil, nil, &said)
	if statusOf(err) == http.StatusNotFound {
		return nil, ErrGone
	}
	if err != nil {
		return nil, err
	}
	if said.State != "open" && said.State != "closed" || said.Number < 1 {
		return nil, &connect.Problem{Text: "The answer has no state of an issue.", Do: "Check the address."}
	}
	m := g.made(said.Number)
	return &State{said.State == "open", map[string]string{"open": "Open", "closed": "Closed"}[said.State], m.Number, m.URL}, nil
}

func (g *gitea) Comment(ctx context.Context, ref string, about *Fixed) error {
	if !digits.MatchString(ref) {
		return ErrGone
	}
	err := g.ask(ctx, http.MethodPost, g.path("/issues/"+ref+"/comments"), nil, map[string]string{"body": markdown(about.document())}, nil)
	if statusOf(err) == http.StatusNotFound {
		return ErrGone
	}
	return err
}

// Find reads the new issues, the newest first. The search of the server is not asked, because it can be behind.
func (g *gitea) Find(ctx context.Context, id string, since time.Time) (made *Made, err error) {
	query := url.Values{"state": {"all"}, "type": {"issues"}, "since": {since.Add(-10 * time.Minute).UTC().Format(time.RFC3339)}}
	err = giteaPages(ctx, g, g.path("/issues"), query, func(all []giteaIssue) bool {
		for _, i := range all {
			if i.Number > 0 && strings.Contains(i.Body, mark(id)) {
				made = g.made(i.Number)
				return true
			}
		}
		return false
	})
	return made, err
}

func (g *gitea) Known(ctx context.Context, key string) (out []Known, err error) {
	var found []giteaIssue
	err = giteaPages(ctx, g, g.path("/issues"), url.Values{"state": {"open"}, "type": {"issues"}, "q": {key}}, func(all []giteaIssue) bool {
		found = append(found, all...)
		return len(found) >= 100
	})
	if err == errFull || err == nil && len(found) >= 100 {
		return nil, fullProblem
	}
	if err != nil {
		return nil, err
	}
	me := ""
	for _, i := range found {
		if i.State != "open" || i.Number < 1 || !strings.Contains(i.Body, key) {
			continue
		}
		// Anybody can copy the text of a ticket into another one.
		if me == "" {
			if me, err = g.me(ctx); err != nil {
				return nil, err
			}
		}
		if strings.EqualFold(i.User.Login, me) {
			out = append(out, Known{*g.made(i.Number), idIn(i.Body), false})
		}
	}
	return out, nil
}
