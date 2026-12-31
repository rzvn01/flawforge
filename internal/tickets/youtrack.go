package tickets

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/connect"
)

var youTrackKind = &kind{connect.Kind{
	ID: "youtrack", Title: "YouTrack", About: "Creates issues in a project of YouTrack and reads whether they are resolved." + standIn,
	Address: connect.Field{Label: "Address", Example: "https://example.youtrack.cloud"},
	Secret:  connect.Field{Label: "Permanent token", Needed: true, Hint: "With the scope YouTrack only, of an account of its own that can read and create issues and comment in this project only."},
	Options: []connect.Field{{ID: "project", Label: "Project", Type: "text", Needed: true, Example: "SEC", Hint: "Its ID, which begins the number of each issue."}},
	Check: func(c *connect.Config) []connect.Wrong {
		if !youTrackProject.MatchString(c.Text("project")) {
			return wrong("project", "must be the ID of a project, such as SEC")
		}
		return nil
	},
}, openYouTrack}

var (
	youTrackProject = regexp.MustCompile(`^[\p{L}\p{N}_]{1,50}$`)
	youTrackID      = regexp.MustCompile(`^\d{1,9}-\d{1,9}$`)              // of the database, which stays when an issue moves
	youTrackNumber  = regexp.MustCompile(`^[\p{L}\p{N}_]{1,50}-\d{1,12}$`) // for people
)

const youTrackFields = "id,idReadable,created,resolved,description"

type youTrack struct {
	*web
	site, project string
}

func openYouTrack(c *connect.Config, t connect.Tools) (System, error) {
	site := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(c.Address, "/"), "/api"), "/")
	w, err := openWeb(c, t, site+"/api", func(h http.Header, token string) { h.Set("Authorization", "Bearer "+token) })
	if err != nil {
		return nil, err
	}
	y := &youTrack{w, site, c.Text("project")}
	w.explain = func(no *refusal) *connect.Problem {
		switch no.status {
		case http.StatusForbidden:
			return &connect.Problem{Text: "YouTrack does not let this token do this (403).", Do: "Let its account read and create issues and comments in " + y.project + "."}
		case http.StatusBadRequest:
			return &connect.Problem{Text: "YouTrack refused the request (400).", Do: "A field that the project asks for, or a rule of a workflow, can be the reason."}
		}
		return nil
	}
	return y, nil
}

// projectID is what YouTrack calls the project inside.
func (y *youTrack) projectID(ctx context.Context) (string, error) {
	for skip := 0; skip < 100*mostPages; {
		var all []struct {
			ID, ShortName string
			Archived      bool
		}
		if err := y.ask(ctx, http.MethodGet, "/admin/projects", url.Values{"fields": {"id,shortName,archived"}, "$top": {"100"}, "$skip": {strconv.Itoa(skip)}}, nil, &all); err != nil {
			return "", err
		}
		for _, p := range all {
			switch {
			case !strings.EqualFold(p.ShortName, y.project):
			case p.Archived:
				return "", &connect.Problem{Text: "The project " + y.project + " is archived, so it takes no issues.", Do: "Choose another one."}
			case !youTrackID.MatchString(p.ID):
				return "", &connect.Problem{Text: "The answer is not one of YouTrack.", Do: "Check the address."}
			default:
				return p.ID, nil
			}
		}
		if skip += len(all); len(all) == 0 {
			break
		}
	}
	return "", &connect.Problem{Text: "There is no project " + y.project + ", or the token may not see it.", Do: "Check its ID and the rights of the account."}
}

func (y *youTrack) Check(ctx context.Context) (string, error) {
	if _, err := y.projectID(ctx); err != nil {
		return "", err
	}
	if _, err := y.Known(ctx, checkKey); err != nil {
		return "", err
	}
	return "FlawForge can read the project " + y.project + ". Whether it may write shows with the first ticket.", nil
}

type youTrackIssue struct {
	ID          string
	Number      string `json:"idReadable"`
	Created     int64
	Resolved    *int64
	Description string
	Fields      []struct {
		Name  string
		Value json.RawMessage
	} `json:"customFields"`
}

func (i *youTrackIssue) good() bool {
	return youTrackID.MatchString(i.ID) && youTrackNumber.MatchString(i.Number)
}

func (y *youTrack) made(i *youTrackIssue) *Made {
	address := y.site + "/issue/" + url.PathEscape(i.Number)
	return &Made{Number: i.Number, URL: &address, Ref: i.ID}
}

// A text is sent as Markdown in so many words: without them a server can read it as the older YouTrack Wiki, and the
// escaping would not hold.
func (y *youTrack) Create(ctx context.Context, t *Ticket) (*Made, error) {
	project, err := y.projectID(ctx)
	if err != nil {
		return nil, noTicket(err, y.title)
	}
	body := map[string]any{"project": map[string]string{"id": project}, "summary": heading(t.Title, mostIssueTitle, false), "description": t.fitting(mostIssueText, markdown), "usesMarkdown": true}
	var said youTrackIssue
	if err := y.ask(ctx, http.MethodPost, "/issues", url.Values{"fields": {youTrackFields}}, body, &said); err != nil {
		return nil, noTicket(err, y.title)
	}
	if !said.good() {
		return nil, noTicket(&connect.Problem{Text: "The answer has no number of an issue.", Err: &refusal{status: http.StatusOK, unsure: true}}, y.title)
	}
	return y.made(&said), nil
}

func (y *youTrack) State(ctx context.Context, ref string) (*State, error) {
	if !youTrackID.MatchString(ref) {
		return nil, ErrGone
	}
	// A pointer, because an issue that is not resolved has the value null, and an answer without the field says nothing.
	var said map[string]json.RawMessage
	err := y.ask(ctx, http.MethodGet, "/issues/"+ref, url.Values{"fields": {youTrackFields + ",customFields(name,value(name))"}}, nil, &said)
	if statusOf(err) == http.StatusNotFound {
		return nil, ErrGone
	}
	if err != nil {
		return nil, err
	}
	var i youTrackIssue
	text, _ := json.Marshal(said)
	if _, there := said["resolved"]; !there || json.Unmarshal(text, &i) != nil || !i.good() {
		return nil, &connect.Problem{Text: "The answer has no state of an issue.", Do: "Check the address."}
	}
	open := i.Resolved == nil
	is := map[bool]string{true: "Open", false: "Resolved"}[open]
	for _, f := range i.Fields {
		var value struct{ Name string }
		if f.Name == "State" && json.Unmarshal(f.Value, &value) == nil && word(value.Name) != "" {
			is = word(value.Name)
		}
	}
	m := y.made(&i)
	return &State{open, is, m.Number, m.URL}, nil
}

func (y *youTrack) Comment(ctx context.Context, ref string, about *Fixed) error {
	if !youTrackID.MatchString(ref) {
		return ErrGone
	}
	err := y.ask(ctx, http.MethodPost, "/issues/"+ref+"/comments", url.Values{"fields": {"id"}}, map[string]any{"text": markdown(about.document()), "usesMarkdown": true}, nil)
	if statusOf(err) == http.StatusNotFound {
		return ErrGone
	}
	return err
}

// search is one page of the issues of the project that the account of the token made.
func (y *youTrack) search(ctx context.Context, more string, skip int) (all []youTrackIssue, err error) {
	query := "project: {" + y.project + "} created by: me " + more
	err = y.ask(ctx, http.MethodGet, "/issues", url.Values{"query": {query}, "fields": {youTrackFields}, "$top": {"100"}, "$skip": {strconv.Itoa(skip)}}, nil, &all)
	return all, err
}

// Find reads the own issues, the newest first. It does not search for the text, because that index can be behind.
func (y *youTrack) Find(ctx context.Context, id string, since time.Time) (*Made, error) {
	skip := 0
	for range 2 * mostPages {
		all, err := y.search(ctx, "sort by: created desc", skip)
		if err != nil {
			return nil, err
		}
		skip += len(all)
		for i := range all {
			if all[i].good() && strings.Contains(all[i].Description, mark(id)) {
				return y.made(&all[i]), nil
			}
		}
		// A server can give fewer than asked for, so only an empty page or an older issue is the end.
		if len(all) == 0 || all[len(all)-1].Created > 0 && all[len(all)-1].Created < since.Add(-10*time.Minute).UnixMilli() {
			return nil, nil
		}
	}
	return nil, errFull
}

func (y *youTrack) Known(ctx context.Context, key string) (out []Known, err error) {
	var found []youTrackIssue
	for page := 0; ; page++ {
		all, err := y.search(ctx, "#Unresolved "+key, len(found))
		if err != nil {
			return nil, err
		}
		if len(all) == 0 {
			break
		}
		if found = append(found, all...); len(found) >= 100 || page >= mostPages {
			return nil, fullProblem
		}
	}
	for i := range found {
		if d := found[i].Description; found[i].good() && found[i].Resolved == nil && strings.Contains(d, key) {
			out = append(out, Known{*y.made(&found[i]), idIn(d), false})
		}
	}
	return out, nil
}
