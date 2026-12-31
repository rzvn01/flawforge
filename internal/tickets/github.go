package tickets

import (
	"bytes"
	"cmp"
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

const (
	mostIssueText  = 60000 // GitHub takes 65,536 characters, GitLab more
	mostIssueTitle = 250
)

var issueLabels = []connect.Field{
	{ID: "labels", Label: "Labels", Type: "list"},
	{ID: "severityLabels", Label: "Label by severity", Type: "list", Hint: "Such as Critical: urgent."},
}

var githubKind = &kind{connect.Kind{
	ID: "github", Title: "GitHub", About: "Creates issues in a repository on GitHub or on a GitHub Enterprise Server and reads whether they are closed." + standIn,
	Address: connect.Field{Label: "Address", Example: "https://github.com"},
	Secret:  connect.Field{Label: "Fine-grained token", Needed: true, Hint: "For this repository only, with Issues: Read and write. Metadata: Read comes with it."},
	Options: append([]connect.Field{{ID: "repository", Label: "Repository", Type: "text", Needed: true, Example: "example/infrastructure"}}, issueLabels...),
	Check: func(c *connect.Config) (all []connect.Wrong) {
		if !repository.MatchString(c.Text("repository")) {
			all = append(all, wrong("repository", "must have the form owner/name")...)
		}
		return append(all, checkLabels(c)...)
	},
}, openGitHub}

var repository = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,99}/[A-Za-z0-9._-]{1,100}$`)

func checkLabels(c *connect.Config) (all []connect.Wrong) {
	labels, bad := bySeverity(c, "severityLabels")
	for _, l := range labels {
		if strings.Contains(l, ",") {
			bad = wrong("severityLabels", "cannot have a comma in a label")
		}
	}
	return bad
}

// labelsFor are the labels of a ticket of a severity.
func labelsFor(c *connect.Config, severity string) []string {
	all := slices.Clone(c.Items("labels"))
	by, _ := bySeverity(c, "severityLabels")
	if one := by[severity]; one != "" && !slices.Contains(all, one) {
		all = append(all, one)
	}
	return all
}

type github struct {
	*web
	config     *connect.Config
	site, repo string
}

func openGitHub(c *connect.Config, t connect.Tools) (System, error) {
	u, err := url.Parse(c.Address)
	if err != nil {
		return nil, err
	}
	site, api := "https://"+u.Host, "https://"+u.Host+"/api/v3"
	host := strings.ToLower(u.Hostname())
	switch {
	case host == "github.com" || host == "api.github.com" || host == "www.github.com":
		site, api = "https://github.com", "https://api.github.com"
	case strings.HasSuffix(host, ".ghe.com"): // GitHub Enterprise Cloud with data residency
		site = "https://" + strings.TrimPrefix(host, "api.")
		api = "https://api." + strings.TrimPrefix(host, "api.")
	case u.Scheme == "http":
		site, api = "http://"+u.Host, "http://"+u.Host+"/api/v3"
	}
	w, err := openWeb(c, t, api, func(h http.Header, token string) {
		h.Set("Authorization", "Bearer "+token)
		h.Set("Accept", "application/vnd.github+json")
		h.Set("X-GitHub-Api-Version", "2022-11-28")
	})
	if err != nil {
		return nil, err
	}
	g := &github{web: w, config: c, site: site, repo: c.Text("repository")}
	w.explain = func(no *refusal) *connect.Problem {
		switch no.status {
		case http.StatusForbidden:
			// GitHub refuses with 403 as well when there were too many requests.
			if no.header.Get("X-RateLimit-Remaining") == "0" || no.header.Get("Retry-After") != "" || bytes.Contains(no.body, []byte("rate limit")) {
				if at, err := strconv.ParseInt(no.header.Get("X-RateLimit-Reset"), 10, 64); err == nil && no.header.Get("Retry-After") == "" && no.header.Get("X-RateLimit-Remaining") == "0" {
					no.header.Set("Retry-After", strconv.Itoa(max(1, min(int(time.Until(time.Unix(at, 0)).Seconds())+1, 86400))))
				}
				return w.busy(no)
			}
			return &connect.Problem{Text: "GitHub does not let this token write here (403).", Do: "Give it Issues: Read and write for " + g.repo + ". An archived repository takes no issues."}
		case http.StatusGone:
			return &connect.Problem{Text: "Issues are switched off in " + g.repo + " (410).", Do: "Switch them on in the settings of the repository."}
		case http.StatusMovedPermanently:
			return &connect.Problem{Text: "The repository " + g.repo + " has another name or owner now (301).", Do: "Set the new one."}
		case http.StatusUnprocessableEntity:
			return &connect.Problem{Text: "GitHub refused the issue (422).", Do: "Check the labels."}
		}
		return nil
	}
	return g, nil
}

func (g *github) path(rest string) string { return "/repos/" + g.repo + rest }

func (g *github) Check(ctx context.Context) (string, error) {
	var repo struct {
		Archived bool
		Issues   *bool `json:"has_issues"`
		Name     string
	}
	if err := g.ask(ctx, http.MethodGet, g.path(""), nil, nil, &repo); err != nil {
		return "", err
	}
	switch {
	case repo.Name == "":
		return "", &connect.Problem{Text: "The answer is not one of GitHub.", Do: "Check the address."}
	case repo.Archived:
		return "", &connect.Problem{Text: "The repository " + g.repo + " is archived, so it takes no issues.", Do: "Choose another one."}
	case repo.Issues != nil && !*repo.Issues:
		return "", &connect.Problem{Text: "Issues are switched off in " + g.repo + ".", Do: "Switch them on in the settings of the repository."}
	}
	if err := g.ask(ctx, http.MethodGet, g.path("/issues"), url.Values{"per_page": {"1"}}, nil, nil); err != nil {
		return "", err
	}
	if _, err := g.Known(ctx, checkKey); err != nil {
		return "", err
	}
	return "FlawForge can read the issues of " + g.repo + ". Whether it may write shows with the first ticket.", nil
}

type githubIssue struct {
	Number int
	State  string
	Reason *string `json:"state_reason"`
	Body   *string
}

func (g *github) made(n int) *Made {
	address := g.site + "/" + g.repo + "/issues/" + strconv.Itoa(n)
	return &Made{Number: "#" + strconv.Itoa(n), URL: &address, Ref: strconv.Itoa(n)}
}

func (g *github) Create(ctx context.Context, t *Ticket) (*Made, error) {
	body := struct {
		Title  string   `json:"title"`
		Body   string   `json:"body"`
		Labels []string `json:"labels,omitempty"`
	}{heading(t.Title, mostIssueTitle, true), t.fitting(mostIssueText, markdown), labelsFor(g.config, t.Severity)}
	var said githubIssue
	if err := g.ask(ctx, http.MethodPost, g.path("/issues"), nil, body, &said); err != nil {
		return nil, noTicket(err, g.title)
	}
	if said.Number < 1 {
		return nil, noTicket(&connect.Problem{Text: "The answer has no number of an issue.", Err: &refusal{status: http.StatusCreated, unsure: true}}, g.title)
	}
	return g.made(said.Number), nil
}

// lost tells whether an issue was deleted, moved to another repository, or is out of sight.
func (g *github) lost(err error) bool {
	return slices.Contains([]int{http.StatusNotFound, http.StatusGone, http.StatusMovedPermanently}, statusOf(err))
}

func (g *github) State(ctx context.Context, ref string) (*State, error) {
	if !digits.MatchString(ref) {
		return nil, ErrGone
	}
	var said githubIssue
	err := g.ask(ctx, http.MethodGet, g.path("/issues/"+ref), nil, nil, &said)
	if g.lost(err) {
		return nil, ErrGone
	}
	if err != nil {
		return nil, err
	}
	if said.State != "open" && said.State != "closed" || said.Number < 1 {
		return nil, &connect.Problem{Text: "The answer has no state of an issue.", Do: "Check the address."}
	}
	text := map[string]string{"not_planned": "Closed as not planned", "duplicate": "Closed as duplicate"}
	is := map[string]string{"open": "Open", "closed": "Closed"}[said.State]
	if said.State == "closed" && said.Reason != nil {
		is = cmp.Or(text[*said.Reason], is)
	}
	m := g.made(said.Number)
	return &State{said.State == "open", is, m.Number, m.URL}, nil
}

func (g *github) Comment(ctx context.Context, ref string, about *Fixed) error {
	if !digits.MatchString(ref) {
		return ErrGone
	}
	err := g.ask(ctx, http.MethodPost, g.path("/issues/"+ref+"/comments"), nil, map[string]string{"body": markdown(about.document())}, nil)
	if g.lost(err) {
		return ErrGone
	}
	return err
}

func (g *github) Find(ctx context.Context, id string, since time.Time) (*Made, error) {
	for page := 1; page <= mostPages; page++ {
		var all []githubIssue
		if err := g.ask(ctx, http.MethodGet, g.path("/issues"), url.Values{"state": {"all"}, "sort": {"created"}, "direction": {"desc"}, "per_page": {"100"}, "page": {strconv.Itoa(page)}, "since": {since.Add(-10 * time.Minute).UTC().Format(time.RFC3339)}}, nil, &all); err != nil {
			return nil, err
		}
		for _, i := range all {
			if i.Body != nil && strings.Contains(*i.Body, mark(id)) {
				return g.made(i.Number), nil
			}
		}
		if len(all) < 100 {
			return nil, nil
		}
	}
	return nil, errFull
}

func (g *github) Known(ctx context.Context, key string) (out []Known, err error) {
	var said struct {
		Incomplete bool `json:"incomplete_results"`
		Items      *[]struct {
			githubIssue
			User struct{ Login string }
		}
	}
	if err := g.ask(ctx, http.MethodGet, "/search/issues", url.Values{"q": {key + " in:body is:issue is:open repo:" + g.repo}, "per_page": {"100"}}, nil, &said); err != nil {
		return nil, err
	}
	if said.Items == nil {
		return nil, &connect.Problem{Text: "The answer is not one of GitHub.", Do: "Check the address."}
	}
	if said.Incomplete {
		return nil, &connect.Problem{Text: "GitHub did not finish its search.", Do: "Try again in a minute."}
	}
	if len(*said.Items) >= 100 {
		return nil, fullProblem
	}
	me, doubt := struct{ Login string }{}, false
	for _, i := range *said.Items {
		if i.Body == nil || i.State != "open" || i.Number < 1 || !strings.Contains(*i.Body, key) {
			continue
		}
		if me.Login == "" && !doubt {
			// Anybody can copy the text of a ticket into another one. A token of an app has no user, and then nobody knows who made it.
			if err := g.ask(ctx, http.MethodGet, "/user", nil, nil, &me); err != nil {
				if code := statusOf(err); code != http.StatusForbidden && code != http.StatusNotFound {
					return nil, err
				}
			}
			doubt = me.Login == ""
		}
		if doubt || strings.EqualFold(i.User.Login, me.Login) {
			out = append(out, Known{*g.made(i.Number), idIn(*i.Body), doubt})
		}
	}
	return out, nil
}
