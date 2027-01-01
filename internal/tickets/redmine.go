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

var redmineKind = &kind{connect.Kind{
	ID: "redmine", Title: "Redmine", About: "Creates issues in a project of Redmine and reads whether they are closed.",
	Address: connect.Field{Label: "Address", Example: "https://redmine.example.org"},
	Secret:  connect.Field{Label: "API access key", Needed: true, Hint: "From My account, of an account of its own that can view and add issues, and add notes, in this project only. An administrator has to enable the REST web service."},
	Options: []connect.Field{
		{ID: "project", Label: "Project", Type: "text", Needed: true, Example: "infrastructure", Hint: "Its identifier, as in its address."},
		{ID: "tracker", Label: "Tracker", Type: "text", Example: "Bug", Hint: "Empty: the first one of the project."},
		{ID: "format", Label: "Text formatting", Type: "choice", Choices: []string{"Markdown", "Textile"}, Hint: "As under Administration, Settings, General. Empty: Markdown."},
	},
	Check: func(c *connect.Config) []connect.Wrong {
		if !redmineProject.MatchString(c.Text("project")) {
			return wrong("project", "must be the identifier of a project, such as infrastructure")
		}
		return nil
	},
}, openRedmine}

var redmineProject = regexp.MustCompile(`^[a-z0-9_-]{1,100}$`)

type redmine struct {
	*web
	site, project, tracker string
	write                  func([]line) string
}

func openRedmine(c *connect.Config, t connect.Tools) (System, error) {
	site := strings.TrimSuffix(c.Address, "/")
	w, err := openWeb(c, t, site, func(h http.Header, token string) { h.Set("X-Redmine-API-Key", token) })
	if err != nil {
		return nil, err
	}
	r := &redmine{w, site, c.Text("project"), c.Text("tracker"), markdown}
	if c.Text("format") == "Textile" {
		r.write = textile
	}
	w.explain = func(no *refusal) *connect.Problem {
		switch no.status {
		case http.StatusForbidden:
			return &connect.Problem{Text: "Redmine does not let this key do this (403).", Do: "Let its account view and add issues in " + r.project + ". The project can also be closed, or the REST web service switched off."}
		case http.StatusUnprocessableEntity:
			return &connect.Problem{Text: "Redmine refused the issue (422).", Do: "A field that the tracker asks for can be the reason. Choose a tracker without one."}
		}
		return nil
	}
	return r, nil
}

// trackerID is the number of the tracker that the settings name, or 0 for the one that Redmine takes.
func (r *redmine) trackerID(ctx context.Context) (int, error) {
	type named struct {
		ID   int
		Name string
	}
	var said struct {
		Project struct {
			ID       int
			Trackers []named
		}
	}
	err := r.ask(ctx, http.MethodGet, "/projects/"+r.project+".json", url.Values{"include": {"trackers"}}, nil, &said)
	if statusOf(err) == http.StatusNotFound {
		return 0, &connect.Problem{Text: "There is no project " + r.project + ", or the key may not see it.", Do: "Check its identifier and the rights of the account."}
	}
	if err != nil {
		return 0, err
	}
	if said.Project.ID < 1 {
		return 0, &connect.Problem{Text: "The answer is not one of Redmine.", Do: "Check the address."}
	}
	if r.tracker == "" {
		return 0, nil
	}
	i := slices.IndexFunc(said.Project.Trackers, func(t named) bool { return strings.EqualFold(t.Name, r.tracker) })
	if i < 0 {
		var all []string
		for _, t := range said.Project.Trackers {
			all = append(all, t.Name)
		}
		return 0, &connect.Problem{Text: "The project " + r.project + " has no tracker " + r.tracker + ". It has: " + someOf(all) + ".", Do: "Choose one of them, or leave the field empty."}
	}
	return said.Project.Trackers[i].ID, nil
}

func (r *redmine) Check(ctx context.Context) (string, error) {
	if _, err := r.trackerID(ctx); err != nil {
		return "", err
	}
	if _, err := r.Known(ctx, checkKey); err != nil {
		return "", err
	}
	return "FlawForge can read the project " + r.project + ". Whether it may write shows with the first ticket.", nil
}

type redmineIssue struct {
	ID          int
	Description string
	Created     time.Time `json:"created_on"`
	Status      struct {
		ID     int
		Name   string
		Closed *bool `json:"is_closed"` // missing before Redmine 5.1
	}
}

func (r *redmine) made(i *redmineIssue) *Made {
	address := r.site + "/issues/" + strconv.Itoa(i.ID)
	return &Made{Number: "#" + strconv.Itoa(i.ID), URL: &address, Ref: strconv.Itoa(i.ID)}
}

func (r *redmine) Create(ctx context.Context, t *Ticket) (*Made, error) {
	tracker, err := r.trackerID(ctx)
	if err != nil {
		return nil, noTicket(err, r.title)
	}
	issue := map[string]any{"project_id": r.project, "subject": heading(t.Title, mostIssueTitle, true), "description": t.fitting(mostIssueText, r.write)}
	if tracker > 0 {
		issue["tracker_id"] = tracker
	}
	// Redmine refuses an issue that is due before it starts, which is today. The text names every due date anyway.
	if day := t.earliest(); day > time.Now().UTC().Format(time.DateOnly) {
		issue["due_date"] = day
	}
	var said struct{ Issue redmineIssue }
	if err := r.ask(ctx, http.MethodPost, "/issues.json", nil, map[string]any{"issue": issue}, &said); err != nil {
		return nil, noTicket(err, r.title)
	}
	if said.Issue.ID < 1 {
		return nil, noTicket(&connect.Problem{Text: "The answer has no number of an issue.", Err: &refusal{status: http.StatusCreated, unsure: true}}, r.title)
	}
	return r.made(&said.Issue), nil
}

func (r *redmine) State(ctx context.Context, ref string) (*State, error) {
	if !digits.MatchString(ref) {
		return nil, ErrGone
	}
	var said struct{ Issue redmineIssue }
	err := r.ask(ctx, http.MethodGet, "/issues/"+ref+".json", nil, nil, &said)
	if statusOf(err) == http.StatusNotFound {
		return nil, ErrGone
	}
	if err != nil {
		return nil, err
	}
	status := &said.Issue.Status
	if status.Closed == nil && status.ID > 0 {
		var all struct {
			Statuses []struct {
				ID     int
				Closed bool `json:"is_closed"`
			} `json:"issue_statuses"`
		}
		if err := r.ask(ctx, http.MethodGet, "/issue_statuses.json", nil, nil, &all); err != nil {
			return nil, err
		}
		for i := range all.Statuses {
			if all.Statuses[i].ID == status.ID {
				status.Closed = &all.Statuses[i].Closed
			}
		}
	}
	if said.Issue.ID < 1 || status.Closed == nil {
		return nil, &connect.Problem{Text: "The answer has no state of an issue.", Do: "Check the address."}
	}
	is := word(status.Name)
	if is == "" {
		is = map[bool]string{false: "Open", true: "Closed"}[*status.Closed]
	}
	m := r.made(&said.Issue)
	return &State{!*status.Closed, is, m.Number, m.URL}, nil
}

func (r *redmine) Comment(ctx context.Context, ref string, about *Fixed) error {
	if !digits.MatchString(ref) {
		return ErrGone
	}
	err := r.ask(ctx, http.MethodPut, "/issues/"+ref+".json", nil, map[string]any{"issue": map[string]string{"notes": r.write(about.document())}}, nil)
	if statusOf(err) == http.StatusNotFound {
		return ErrGone
	}
	return err
}

// issues reads the own issues of the project page by page, the newest first, until an empty page or until each has enough.
func (r *redmine) issues(ctx context.Context, more url.Values, each func([]redmineIssue) (enough bool)) error {
	query := url.Values{"project_id": {r.project}, "author_id": {"me"}, "sort": {"id:desc"}, "limit": {"100"}}
	for name, value := range more {
		query[name] = value
	}
	read := 0
	for range 2 * mostPages {
		query.Set("offset", strconv.Itoa(read))
		var said struct{ Issues []redmineIssue }
		if err := r.ask(ctx, http.MethodGet, "/issues.json", query, nil, &said); err != nil {
			return err
		}
		if read += len(said.Issues); len(said.Issues) == 0 || each(said.Issues) {
			return nil
		}
	}
	return errFull
}

func (r *redmine) Find(ctx context.Context, id string, since time.Time) (made *Made, err error) {
	begin := since.Add(-10 * time.Minute)
	err = r.issues(ctx, url.Values{"status_id": {"*"}}, func(all []redmineIssue) bool {
		for i := range all {
			if all[i].ID > 0 && strings.Contains(all[i].Description, mark(id)) {
				made = r.made(&all[i])
				return true
			}
		}
		last := all[len(all)-1].Created
		return !last.IsZero() && last.Before(begin)
	})
	return made, err
}

func (r *redmine) Known(ctx context.Context, key string) (out []Known, err error) {
	err = r.issues(ctx, url.Values{"status_id": {"open"}, "description": {"~" + key}}, func(all []redmineIssue) bool {
		for i := range all {
			if d := all[i].Description; all[i].ID > 0 && strings.Contains(d, key) {
				out = append(out, Known{*r.made(&all[i]), idIn(d), false})
			}
		}
		return len(out) >= 100
	})
	if err == errFull || err == nil && len(out) >= 100 {
		return nil, fullProblem
	}
	return out, err
}
