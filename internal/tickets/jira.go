package tickets

import (
	"bytes"
	"cmp"
	"context"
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

	"github.com/rzvn01/flawforge/internal/connect"
)

// Jira Cloud takes texts as documents, Jira Data Center as wiki markup. What a project asks for is read before each
// ticket: the screen of the project says which fields there are, and somebody can change it at any time.

const (
	mostJiraText  = 30000 // Jira takes 32,767 characters
	mostJiraTitle = 250
)

var jiraOptions = []connect.Field{
	{ID: "project", Label: "Project", Type: "text", Needed: true, Example: "SEC", Hint: "Its key."},
	{ID: "issueType", Label: "Issue type", Type: "text", Needed: true, Example: "Task"},
	{ID: "priorities", Label: "Priority by severity", Type: "list", Hint: "Such as Critical: Highest. What is not listed gets the priority that Jira gives."},
	{ID: "labels", Label: "Labels", Type: "list"},
	{ID: "components", Label: "Components", Type: "list", Most: 255},
	{ID: "fields", Label: "Other fields", Type: "list", More: true, Most: 2000, Hint: "Fixed values for what the project asks for, such as customfield_10010: Security. The check names the fields that are missing. The first deadline is the due date, if the project has that field."},
}

var jiraCloudKind = &kind{connect.Kind{
	ID: "jira-cloud", Title: "Jira Cloud", About: "Creates issues in a project of Jira Cloud and reads whether they are done." + standIn,
	Address: connect.Field{Label: "Address of Jira", Example: "https://example.atlassian.net", Hint: "For a token with scopes: https://api.atlassian.com/ex/jira/ and the ID of the site."},
	User:    connect.Field{Label: "E-mail address of the account", Needed: true, Example: "flawforge@example.org"},
	Secret:  connect.Field{Label: "API token", Needed: true, Hint: "With the scopes read:jira-work and write:jira-work. The account needs Browse projects, Create issues and, for comments, Add comments in this project only."},
	Options: append(slices.Clone(jiraOptions), connect.Field{ID: "site", Label: "Address for people", Type: "text", More: true, Example: "https://example.atlassian.net", Hint: "What links begin with, when the address above begins with https://api.atlassian.com."}),
	Check:   checkJira,
}, func(c *connect.Config, t connect.Tools) (System, error) { return openJira(c, t, true) }}

var jiraServerKind = &kind{connect.Kind{
	ID: "jira", Title: "Jira Data Center", About: "Creates issues in a project of a Jira of your own and reads whether they are done." + standIn,
	Address: connect.Field{Label: "Address of Jira", Example: "https://jira.example.org"},
	Secret:  connect.Field{Label: "Personal access token", Needed: true, Hint: "Its account needs Browse projects, Create issues and, for comments, Add comments in this project only."},
	Options: slices.Clone(jiraOptions),
	Check:   checkJira,
}, func(c *connect.Config, t connect.Tools) (System, error) { return openJira(c, t, false) }}

var (
	projectKey = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,254}$`)
	issueKey   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,254}-\d{1,18}$`)
	digits     = regexp.MustCompile(`^\d{1,18}$`)
	fieldID    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,99}$`)
	siteURL    = regexp.MustCompile(`^https://[^\s/?#@]+(/[^\s?#]*)?$`)
)

// set by the other settings or by Jira itself
var ownFields = []string{"project", "issuetype", "summary", "description", "reporter", "labels", "components", "priority", "duedate"}

func checkJira(c *connect.Config) (all []connect.Wrong) {
	if !projectKey.MatchString(c.Text("project")) {
		all = append(all, wrong("project", "must be the key of a project, such as SEC")...)
	}
	if c.Text("issueType") == "" {
		all = append(all, wrong("issueType", "is needed")...)
	}
	if slices.ContainsFunc(c.Items("labels"), func(l string) bool { return strings.ContainsAny(l, " \t") || len(l) > 255 }) {
		all = append(all, wrong("labels", "cannot have spaces in Jira")...)
	}
	_, bad := bySeverity(c, "priorities")
	all = append(all, bad...)
	if site := c.Text("site"); site != "" && !siteURL.MatchString(site) {
		all = append(all, wrong("site", "must begin with https://")...)
	}
	if _, bad := jiraFields(c); bad != nil {
		all = append(all, bad...)
	}
	return all
}

// jiraFields reads lines such as "customfield_10010: Security".
func jiraFields(c *connect.Config) (map[string]string, []connect.Wrong) {
	out := map[string]string{}
	for _, text := range c.Items("fields") {
		id, value, found := strings.Cut(text, ":")
		id, value = strings.TrimSpace(id), strings.TrimSpace(value)
		if !found || value == "" || !fieldID.MatchString(id) {
			return nil, wrong("fields", "must have the ID of a field and a value on each line, such as customfield_10010: Security")
		}
		if slices.Contains(ownFields, id) && id != "reporter" || out[id] != "" {
			return nil, wrong("fields", "cannot set "+id+", which FlawForge sets, or set a field twice")
		}
		out[id] = value
	}
	return out, nil
}

type jira struct {
	*web
	cloud              bool
	site, project      string
	issueType          string
	priorities, fields map[string]string
	labels, components []string
}

func openJira(c *connect.Config, t connect.Tools, cloud bool) (System, error) {
	if cloud && c.Username == "" {
		return nil, &connect.Problem{Text: "Jira Cloud needs the e-mail address of the account.", Do: "Type it."}
	}
	w, err := openWeb(c, t, c.Address, func(h http.Header, token string) {
		if cloud {
			r := http.Request{Header: h}
			r.SetBasicAuth(c.Username, token)
			return
		}
		h.Set("Authorization", "Bearer "+token)
	})
	if err != nil {
		return nil, err
	}
	j := &jira{web: w, cloud: cloud, site: strings.TrimSuffix(cmp.Or(c.Text("site"), c.Address), "/"), project: strings.ToUpper(c.Text("project")), issueType: c.Text("issueType"), labels: c.Items("labels"), components: c.Items("components")}
	j.priorities, _ = bySeverity(c, "priorities")
	j.fields, _ = jiraFields(c)
	w.explain = j.explainNo
	return j, nil
}

func (j *jira) api(path string) string {
	return "/rest/api/" + map[bool]string{true: "3", false: "2"}[j.cloud] + path
}

// explainNo names the fields that Jira refused. Its own words stay out: they can come from any server.
func (j *jira) explainNo(no *refusal) *connect.Problem {
	switch no.status {
	case http.StatusForbidden:
		if no.header.Get("X-Authentication-Denied-Reason") != "" {
			return &connect.Problem{Text: "Jira wants a person to sign in with a CAPTCHA first (403).", Do: "Sign in to Jira once with this account.", Wait: true}
		}
	case http.StatusRequestEntityTooLarge:
		return &connect.Problem{Text: "The ticket has as many comments as Jira allows (413)."}
	case http.StatusBadRequest:
		var said struct {
			Errors map[string]json.RawMessage `json:"errors"`
		}
		if json.Unmarshal(no.body, &said) != nil {
			return nil
		}
		for _, id := range slices.Sorted(maps.Keys(said.Errors)) {
			if fieldID.MatchString(id) && len(no.fields) < 10 {
				no.fields = append(no.fields, id)
			}
		}
		if len(no.fields) > 0 {
			return &connect.Problem{Text: "Jira refused the value of " + strings.Join(no.fields, ", ") + " (400).", Do: "Check the connection: it says what the project asks for."}
		}
		return &connect.Problem{Text: "Jira refused the ticket (400).", Do: "Check the connection: it says what the project asks for."}
	}
	return nil
}

// jiraField is what the screen for new issues says about a field.
type jiraField struct {
	FieldID  string `json:"fieldId"`
	Key      string `json:"key"`
	Name     string `json:"name"`
	Required bool   `json:"required"`
	Default  bool   `json:"hasDefaultValue"`
	Schema   struct {
		Type   string `json:"type"`
		Items  string `json:"items"`
		Custom string `json:"custom"`
	} `json:"schema"`
	Allowed []json.RawMessage `json:"allowedValues"`
}

type jiraValue struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

func (f *jiraField) values() (out []jiraValue) {
	for _, raw := range f.Allowed {
		var v jiraValue
		if json.Unmarshal(raw, &v) == nil && v.ID != "" {
			out = append(out, v)
		}
	}
	return out
}

// find looks for a value by its name. Without a match it returns the names that there are.
func (f *jiraField) find(text string) (map[string]any, []string) {
	var names []string
	for _, v := range f.values() {
		if strings.EqualFold(cmp.Or(v.Name, v.Value), text) || v.ID == text {
			return map[string]any{"id": v.ID}, nil
		}
		names = append(names, cmp.Or(v.Name, v.Value))
	}
	return nil, names
}

func (f *jiraField) title() string {
	if name := someOf([]string{f.Name}); name != "" {
		return name + " (" + f.FieldID + ")"
	}
	return f.FieldID
}

// pages reads a list that comes in parts. Jira Cloud names it after what is in it, Jira Data Center calls it values.
func (j *jira) pages(ctx context.Context, path, name string, each func(json.RawMessage) error) error {
	start := 0
	for range 40 {
		var page map[string]json.RawMessage
		if err := j.ask(ctx, http.MethodGet, j.api(path), url.Values{"startAt": {strconv.Itoa(start)}, "maxResults": {"50"}}, nil, &page); err != nil {
			return err
		}
		list := page[name]
		if list == nil {
			list = page["values"]
		}
		var items []json.RawMessage
		var total int
		var last bool
		if json.Unmarshal(list, &items) != nil {
			return &connect.Problem{Text: "The answer is not one of Jira.", Do: "Check the address. Jira Data Center has to be version 8.14 or later."}
		}
		_ = json.Unmarshal(page["total"], &total)
		_ = json.Unmarshal(page["last"], &last)
		for _, one := range items {
			if err := each(one); err != nil {
				return err
			}
		}
		if start += len(items); len(items) == 0 || last || start >= total && total > 0 || total == 0 && len(items) < 50 {
			return nil
		}
	}
	return nil
}

// screen reads what the project asks for.
func (j *jira) screen(ctx context.Context) (id string, fields map[string]*jiraField, err error) {
	var names []string
	err = j.pages(ctx, "/issue/createmeta/"+j.project+"/issuetypes", "issueTypes", func(raw json.RawMessage) error {
		var t struct {
			ID, Name string
			Subtask  bool
		}
		if json.Unmarshal(raw, &t) == nil && !t.Subtask && digits.MatchString(t.ID) {
			if strings.EqualFold(t.Name, j.issueType) || t.ID == j.issueType {
				id = t.ID
			}
			names = append(names, t.Name)
		}
		return nil
	})
	if status := statusOf(err); status == http.StatusBadRequest || status == http.StatusNotFound || err == nil && len(names) == 0 {
		return "", nil, &connect.Problem{Text: "There is no project " + j.project + ", or this account may not create issues in it. An archived project takes none either.", Do: "Check the key of the project, and give the account Browse projects and Create issues there.", Err: err}
	}
	if err != nil {
		return "", nil, err
	}
	if id == "" {
		p := &connect.Problem{Text: "The project " + j.project + " has no issue type with this name."}
		if there := someOf(names); there != "" {
			p.Do = "It has: " + there + "."
		}
		return "", nil, p
	}
	fields = map[string]*jiraField{}
	err = j.pages(ctx, "/issue/createmeta/"+j.project+"/issuetypes/"+id, "fields", func(raw json.RawMessage) error {
		f := &jiraField{}
		if json.Unmarshal(raw, f) == nil {
			if f.FieldID = cmp.Or(f.FieldID, f.Key); fieldID.MatchString(f.FieldID) {
				fields[f.FieldID] = f
			}
		}
		return nil
	})
	return id, fields, err
}

// fill makes the fields of an issue, or says what does not fit. Without a severity it tries all.
func (j *jira) fill(id string, there map[string]*jiraField, severity, due string) (map[string]any, *connect.Problem) {
	out := map[string]any{"project": map[string]any{"key": j.project}, "issuetype": map[string]any{"id": id}}
	missing := func(id, what string) *connect.Problem {
		return &connect.Problem{Text: "Issues of this type have no field for " + what + " (" + id + ").", Do: "Add it to the screen of the project, or take it out of these settings."}
	}
	unknown := func(what, value string, names []string) *connect.Problem {
		p := &connect.Problem{Text: "This project has no " + what + " " + value + "."}
		if some := someOf(names); some != "" {
			p.Do = "It has: " + some + "."
		}
		return p
	}
	for _, level := range slices.Sorted(maps.Keys(j.priorities)) {
		f := there["priority"]
		if f == nil {
			return nil, missing("priority", "a priority")
		}
		value, names := f.find(j.priorities[level])
		if value == nil {
			return nil, unknown("priority", j.priorities[level], names)
		}
		if level == severity {
			out["priority"] = value
		}
	}
	if len(j.labels) > 0 {
		if there["labels"] == nil {
			return nil, missing("labels", "labels")
		}
		out["labels"] = j.labels
	}
	if len(j.components) > 0 {
		f := there["components"]
		if f == nil {
			return nil, missing("components", "components")
		}
		var list []any
		for _, c := range j.components {
			value, names := f.find(c)
			if value == nil {
				return nil, unknown("component", c, names)
			}
			list = append(list, value)
		}
		out["components"] = list
	}
	if there["duedate"] != nil && due != "" {
		out["duedate"] = due
	}
	for _, id := range slices.Sorted(maps.Keys(j.fields)) {
		f := there[id]
		if f == nil && id != "reporter" {
			return nil, missing(id, "one of the other fields")
		}
		value, p := j.value(f, j.fields[id])
		if p != nil {
			return nil, p
		}
		out[id] = value
	}
	var needed []string
	for _, id := range slices.Sorted(maps.Keys(there)) {
		f := there[id]
		if f.Required && !f.Default && out[id] == nil && !slices.Contains([]string{"summary", "description", "reporter"}, id) && !(id == "duedate" && severity == "") {
			needed = append(needed, f.title())
		}
	}
	if len(needed) > 0 {
		return nil, &connect.Problem{Text: "The project also asks for: " + strings.Join(needed[:min(len(needed), 10)], ", ") + ".", Do: "Give each of them a fixed value in these settings."}
	}
	return out, nil
}

// value writes what an administrator typed in the form that a field needs. JSON goes as it is.
func (j *jira) value(f *jiraField, text string) (any, *connect.Problem) {
	if strings.ContainsAny(text[:1], "{[") {
		d := json.NewDecoder(strings.NewReader(text))
		d.UseNumber()
		var v any
		if d.Decode(&v) == nil && !d.More() {
			return v, nil
		}
	}
	if f == nil {
		return text, nil
	}
	one := func(text string) (any, *connect.Problem) {
		value, names := f.find(text)
		if value == nil {
			p := &connect.Problem{Text: "The field " + f.title() + " does not have the value " + text + "."}
			if some := someOf(names); some != "" {
				p.Do = "It has: " + some + "."
			}
			return nil, p
		}
		return value, nil
	}
	switch {
	case f.Schema.Type == "number":
		n := json.Number(text)
		if _, err := n.Float64(); err != nil {
			return nil, &connect.Problem{Text: "The field " + f.title() + " needs a number."}
		}
		return n, nil
	case f.Schema.Type == "array":
		var list []any
		for _, part := range strings.Split(text, ",") {
			if part = strings.TrimSpace(part); part == "" {
				continue
			}
			if len(f.Allowed) == 0 {
				list = append(list, part)
				continue
			}
			v, p := one(part)
			if p != nil {
				return nil, p
			}
			list = append(list, v)
		}
		return list, nil
	case len(f.Allowed) > 0:
		return one(text)
	case j.cloud && strings.HasSuffix(f.Schema.Custom, ":textarea"), j.cloud && f.FieldID == "environment":
		return adf([]line{says(say(text))}), nil
	}
	return text, nil
}

func (j *jira) Check(ctx context.Context) (string, error) {
	id, fields, err := j.screen(ctx)
	if err != nil {
		return "", err
	}
	if _, p := j.fill(id, fields, "", ""); p != nil {
		return "", p
	}
	if _, err := j.Known(ctx, checkKey); err != nil {
		return "", err
	}
	due := "The first deadline is the due date."
	if fields["duedate"] == nil {
		due = "Issues of this type have no due date, so the deadline is only in the text."
	}
	return fmt.Sprintf("FlawForge may create issues of the type %s in the project %s. %s", j.issueType, j.project, due), nil
}

func (j *jira) made(id, key string) (*Made, bool) {
	if !digits.MatchString(id) || !issueKey.MatchString(key) {
		return nil, false
	}
	address := j.site + "/browse/" + key
	return &Made{Number: key, URL: &address, Ref: id}, true
}

func (j *jira) Create(ctx context.Context, t *Ticket) (*Made, error) {
	id, there, err := j.screen(ctx)
	if err != nil {
		return nil, noTicket(err, j.title)
	}
	fields, p := j.fill(id, there, t.Severity, t.earliest())
	if p != nil {
		return nil, noTicket(p, j.title)
	}
	fields["summary"] = heading(t.Title, mostJiraTitle, false)
	fields["description"] = j.text(t)
	var said struct{ ID, Key string }
	if err := j.ask(ctx, http.MethodPost, j.api("/issue"), nil, map[string]any{"fields": fields}, &said); err != nil {
		return nil, noTicket(err, j.title)
	}
	m, ok := j.made(said.ID, said.Key)
	if !ok {
		return nil, noTicket(&connect.Problem{Text: "The answer has no key of an issue.", Err: &refusal{status: http.StatusCreated, unsure: true}}, j.title)
	}
	return m, nil
}

func (j *jira) text(t *Ticket) any {
	if !j.cloud {
		return t.fitting(mostJiraText, wiki)
	}
	var doc *node
	t.fitting(mostJiraText, func(d []line) string {
		doc = adf(d)
		return strings.Repeat(" ", doc.size())
	})
	return doc
}

func (j *jira) State(ctx context.Context, ref string) (*State, error) {
	if !digits.MatchString(ref) {
		return nil, ErrGone
	}
	var said struct {
		ID, Key string
		Fields  struct {
			Status struct {
				Name           string
				StatusCategory struct{ Key string }
			}
		}
	}
	err := j.ask(ctx, http.MethodGet, j.api("/issue/"+ref), url.Values{"fields": {"status"}}, nil, &said)
	if statusOf(err) == http.StatusNotFound {
		return nil, ErrGone
	}
	if err != nil {
		return nil, err
	}
	m, ok := j.made(said.ID, said.Key)
	if category := said.Fields.Status.StatusCategory.Key; !ok || category == "" {
		return nil, &connect.Problem{Text: "The answer has no status of an issue.", Do: "Check the address."}
	}
	return &State{said.Fields.Status.StatusCategory.Key != "done", word(said.Fields.Status.Name), m.Number, m.URL}, nil
}

func (j *jira) Comment(ctx context.Context, ref string, about *Fixed) error {
	if !digits.MatchString(ref) {
		return ErrGone
	}
	var body any = wiki(about.document())
	if j.cloud {
		body = adf(about.document())
	}
	err := j.ask(ctx, http.MethodPost, j.api("/issue/"+ref+"/comment"), nil, map[string]any{"body": body}, nil)
	if statusOf(err) == http.StatusNotFound {
		return ErrGone
	}
	return err
}

type jiraFound struct {
	ID, Key string
	Fields  struct{ Description json.RawMessage }
}

// search finds issues that the account of the token has made. The reporter can be somebody else, by the settings.
func (j *jira) search(ctx context.Context, more string) ([]jiraFound, error) {
	path := "/search"
	if j.cloud {
		path = "/search/jql"
	}
	var said struct{ Issues *[]jiraFound }
	jql := fmt.Sprintf(`project = "%s" AND creator = currentUser() AND %s ORDER BY created DESC`, j.project, more)
	if err := j.ask(ctx, http.MethodGet, j.api(path), url.Values{"jql": {jql}, "fields": {"description"}, "maxResults": {"100"}}, nil, &said); err != nil {
		if statusOf(err) == http.StatusBadRequest {
			return nil, &connect.Problem{Text: "Jira does not let this account search in the project " + j.project + " (400).", Do: "Give it Browse projects there.", Err: err}
		}
		return nil, err
	}
	if said.Issues == nil {
		return nil, &connect.Problem{Text: "The answer is not one of Jira.", Do: "Check the address."}
	}
	return *said.Issues, nil
}

func (j *jira) Find(ctx context.Context, id string, since time.Time) (*Made, error) {
	ago := int(time.Since(since).Minutes())
	more := fmt.Sprintf(`created >= "-%dm"`, ago+10)
	if ago > 10 {
		more += fmt.Sprintf(` AND created <= "-%dm"`, ago-10)
	}
	all, err := j.search(ctx, more)
	if err != nil {
		return nil, err
	}
	for _, i := range all {
		if bytes.Contains(i.Fields.Description, []byte(mark(id))) {
			if m, ok := j.made(i.ID, i.Key); ok {
				return m, nil
			}
		}
	}
	if len(all) >= 100 {
		return nil, errFull
	}
	return nil, nil
}

func (j *jira) Known(ctx context.Context, key string) (out []Known, err error) {
	all, err := j.search(ctx, `statusCategory != Done AND description ~ "`+key+`"`)
	if err != nil {
		return nil, err
	}
	if len(all) >= 100 {
		return nil, fullProblem
	}
	for _, i := range all {
		if m, ok := j.made(i.ID, i.Key); ok && bytes.Contains(i.Fields.Description, []byte(key)) {
			out = append(out, Known{*m, idIn(string(i.Fields.Description)), false})
		}
	}
	return out, nil
}

const mostPages = 10 // of new tickets, to look through

// errFull says that there are more tickets than that, so nobody knows whether one of them is it.
var errFull = errors.New("too many new tickets to look through")

var fullProblem = &connect.Problem{Text: "There are too many open tickets with the same mark to look through.", Do: "Close those that are copies.", Err: errFull}
