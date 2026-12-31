package tickets

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/connect"
	"github.com/rzvn01/flawforge/internal/foreign"
)

// Azure DevOps Boards, made from the public documentation of its REST API. A description and a comment are HTML.

const (
	azureVersion = "7.0"
	mostFound    = 200 // the most work items that one request reads
)

var azureKind = &kind{connect.Kind{
	ID: "azure-devops", Title: "Azure DevOps", About: "Creates work items in a project of Azure DevOps Boards and reads whether they are closed." + standIn,
	Address: connect.Field{Label: "Address of the organization", Example: "https://dev.azure.com/example", Hint: "On Azure DevOps Server 2022 or later, the address of the collection."},
	Secret:  connect.Field{Label: "Personal access token", Needed: true, Hint: "With the scope Work Items: Read & write, and nothing else. Its account needs to see and edit work items in this project only."},
	Options: []connect.Field{
		{ID: "project", Label: "Project", Type: "text", Needed: true, Example: "Infrastructure"},
		{ID: "workItemType", Label: "Work item type", Type: "text", Needed: true, Example: "Task"},
		{ID: "labels", Label: "Tags", Type: "list"},
		{ID: "severityLabels", Label: "Tag by severity", Type: "list", Hint: "Such as Critical: urgent."},
	},
	Check: checkAzure,
}, openAzure}

var azureName = regexp.MustCompile(`^[^_./\\:*?"'<>;#%|{}\[\]&$+=\x00-\x1f][^/\\:*?"'<>;#%|{}\[\]&$+=\x00-\x1f]{0,127}$`)

func checkAzure(c *connect.Config) (all []connect.Wrong) {
	for field, what := range map[string]string{"project": "a project", "workItemType": "a work item type"} {
		if !azureName.MatchString(c.Text(field)) {
			all = append(all, wrong(field, "must be the name of "+what)...)
		}
	}
	by, bad := bySeverity(c, "severityLabels")
	all = append(all, bad...)
	tags := slices.Clone(c.Items("labels"))
	for _, tag := range by {
		tags = append(tags, tag)
	}
	if slices.ContainsFunc(tags, func(t string) bool { return strings.ContainsAny(t, ";,") }) {
		all = append(all, wrong("labels", "cannot have a comma or a semicolon in a tag")...)
	}
	return all
}

type azure struct {
	*web
	config        *connect.Config
	project, kind string
}

func openAzure(c *connect.Config, t connect.Tools) (System, error) {
	w, err := openWeb(c, t, c.Address, func(h http.Header, token string) {
		r := http.Request{Header: h}
		r.SetBasicAuth("", token)
	})
	if err != nil {
		return nil, err
	}
	// A token that is not accepted can get the sign-in page with status 203.
	w.signIn = http.StatusNonAuthoritativeInfo
	w.explain = func(no *refusal) *connect.Problem {
		switch no.status {
		case http.StatusNonAuthoritativeInfo:
			return &connect.Problem{Text: "Azure DevOps refused the token (203).", Do: "Check it, and whether it has expired.", Wait: true}
		case http.StatusBadRequest:
			return &connect.Problem{Text: "Azure DevOps refused the request (400).", Do: "Check the work item type. A field that the project requires needs a default value there."}
		}
		return nil
	}
	return &azure{w, c, c.Text("project"), c.Text("workItemType")}, nil
}

func in(project, rest string) string { return "/" + url.PathEscape(project) + "/_apis/wit" + rest }

func version(more ...string) url.Values {
	v := url.Values{"api-version": {azureVersion}}
	for i := 0; i+1 < len(more); i += 2 {
		v.Set(more[i], more[i+1])
	}
	return v
}

type azureItem struct {
	ID     int `json:"id"`
	Fields struct {
		Project     string `json:"System.TeamProject"`
		Type        string `json:"System.WorkItemType"`
		State       string `json:"System.State"`
		Description string `json:"System.Description"`
	} `json:"fields"`
}

// made builds the address itself, from the one that is set here.
func (a *azure) made(id int, project string) *Made {
	number := strconv.Itoa(id)
	address := a.base + "/" + url.PathEscape(project) + "/_workitems/edit/" + number
	return &Made{Number: "#" + number, URL: &address, Ref: number}
}

func (a *azure) Check(ctx context.Context) (string, error) {
	var said struct {
		Name     string `json:"name"`
		Disabled bool   `json:"isDisabled"`
	}
	if err := a.ask(ctx, http.MethodGet, in(a.project, "/workitemtypes/"+url.PathEscape(a.kind)), version(), nil, &said); err != nil {
		return "", err
	}
	switch {
	case said.Name == "":
		return "", &connect.Problem{Text: "The answer is not one of Azure DevOps.", Do: "Check the address."}
	case said.Disabled:
		return "", &connect.Problem{Text: "The work item type " + a.kind + " is switched off in " + a.project + ".", Do: "Choose another one."}
	}
	if _, err := a.Known(ctx, checkKey); err != nil {
		return "", err
	}
	return "FlawForge can read the work items of " + a.project + ". Whether it may write shows with the first ticket.", nil
}

// patch is the body that makes a work item.
type patch []struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value string `json:"value"`
}

func (patch) contentType() string { return "application/json-patch+json" }

func (a *azure) Create(ctx context.Context, t *Ticket) (*Made, error) {
	var body patch
	add := func(field, value string) {
		body = append(body, patch{{"add", "/fields/" + field, value}}...)
	}
	add("System.Title", heading(t.Title, mostIssueTitle, true))
	add("System.Description", t.fitting(mostIssueText, htmlText))
	if tags := labelsFor(a.config, t.Severity); len(tags) > 0 {
		add("System.Tags", strings.Join(tags, "; "))
	}
	var said azureItem
	if err := a.ask(ctx, http.MethodPost, in(a.project, "/workitems/$"+url.PathEscape(a.kind)), version(), body, &said); err != nil {
		return nil, noTicket(err, a.title)
	}
	if said.ID < 1 {
		return nil, noTicket(&connect.Problem{Text: "The answer has no number of a work item.", Err: &refusal{status: http.StatusOK, unsure: true}}, a.title)
	}
	return a.made(said.ID, a.project), nil
}

// item reads a work item wherever it is now: somebody can move it to another project.
func (a *azure) item(ctx context.Context, ref string) (*azureItem, error) {
	if !digits.MatchString(ref) {
		return nil, ErrGone
	}
	var said azureItem
	err := a.ask(ctx, http.MethodGet, "/_apis/wit/workitems/"+ref, version("fields", "System.TeamProject,System.WorkItemType,System.State"), nil, &said)
	if statusOf(err) == http.StatusNotFound {
		return nil, ErrGone
	}
	if err != nil {
		return nil, err
	}
	if f := said.Fields; strconv.Itoa(said.ID) != ref || !azureName.MatchString(f.Project) || f.Type == "" || f.State == "" {
		return nil, &connect.Problem{Text: "The answer has no state of a work item.", Do: "Check the address."}
	}
	return &said, nil
}

// open tells by the category of a state whether a work item is open: the names of the states are those of the project.
func (a *azure) open(ctx context.Context, i *azureItem, read map[string]map[string]string) (bool, error) {
	of := i.Fields.Project + "/" + i.Fields.Type
	if read[of] == nil {
		var said struct {
			Value []struct{ Name, Category string }
		}
		if err := a.ask(ctx, http.MethodGet, in(i.Fields.Project, "/workitemtypes/"+url.PathEscape(i.Fields.Type)+"/states"), version(), nil, &said); err != nil {
			return false, err
		}
		read[of] = map[string]string{}
		for _, s := range said.Value {
			read[of][s.Name] = s.Category
		}
	}
	switch read[of][i.Fields.State] {
	case "Proposed", "InProgress", "Resolved":
		return true, nil
	case "Completed", "Removed":
		return false, nil
	}
	return false, &connect.Problem{Text: "Azure DevOps does not say whether the state of a work item means that it is closed."}
}

func (a *azure) State(ctx context.Context, ref string) (*State, error) {
	i, err := a.item(ctx, ref)
	if err != nil {
		return nil, err
	}
	open, err := a.open(ctx, i, map[string]map[string]string{})
	if err != nil {
		return nil, err
	}
	m := a.made(i.ID, i.Fields.Project)
	return &State{open, word(i.Fields.State), m.Number, m.URL}, nil
}

func (a *azure) Comment(ctx context.Context, ref string, about *Fixed) error {
	i, err := a.item(ctx, ref)
	if err != nil {
		return err
	}
	err = a.ask(ctx, http.MethodPost, in(i.Fields.Project, "/workItems/"+ref+"/comments"), url.Values{"api-version": {azureVersion + "-preview.3"}}, map[string]string{"text": htmlText(about.document())}, nil)
	if statusOf(err) == http.StatusNotFound {
		return ErrGone
	}
	return err
}

// made by the account of the token, in the project that is set here
func (a *azure) search(ctx context.Context, and string) ([]azureItem, bool, error) {
	var found struct {
		WorkItems *[]struct{ ID int } `json:"workItems"`
	}
	query := "SELECT [System.Id] FROM WorkItems WHERE [System.TeamProject] = @project AND [System.CreatedBy] = @Me AND " + and + " ORDER BY [System.CreatedDate] DESC"
	if err := a.ask(ctx, http.MethodPost, in(a.project, "/wiql"), version("timePrecision", "true", "$top", strconv.Itoa(mostFound)), map[string]string{"query": query}, &found); err != nil {
		return nil, false, err
	}
	if found.WorkItems == nil {
		return nil, false, &connect.Problem{Text: "The answer is not one of Azure DevOps.", Do: "Check the address."}
	}
	var ids []string
	for _, w := range *found.WorkItems {
		ids = append(ids, strconv.Itoa(w.ID))
	}
	if len(ids) == 0 {
		return nil, false, nil
	}
	full := len(ids) >= mostFound
	var said struct{ Value []*azureItem }
	if err := a.ask(ctx, http.MethodGet, "/_apis/wit/workitems", version("ids", strings.Join(ids[:min(len(ids), mostFound)], ","), "errorPolicy", "omit",
		"fields", "System.TeamProject,System.WorkItemType,System.State,System.Description"), nil, &said); err != nil {
		return nil, false, err
	}
	var out []azureItem
	for _, i := range said.Value {
		if i != nil && i.ID > 0 {
			out = append(out, *i)
		}
	}
	return out, full, nil
}

func (a *azure) Find(ctx context.Context, id string, since time.Time) (*Made, error) {
	at := func(t time.Time) string { return "'" + t.UTC().Format(time.RFC3339) + "'" }
	all, full, err := a.search(ctx, "[System.CreatedDate] >= "+at(since.Add(-10*time.Minute))+" AND [System.CreatedDate] <= "+at(since.Add(10*time.Minute)))
	if err != nil {
		return nil, err
	}
	for _, i := range all {
		if strings.Contains(i.Fields.Description, mark(id)) {
			return a.made(i.ID, a.project), nil
		}
	}
	if full {
		return nil, errFull
	}
	return nil, nil
}

var keyWord = regexp.MustCompile(`^ff[0-9a-f]{30}$`)

func (a *azure) Known(ctx context.Context, key string) (out []Known, err error) {
	if !keyWord.MatchString(key) {
		return nil, nil // no ticket has such a key
	}
	all, full, err := a.search(ctx, "[System.Description] CONTAINS WORDS '"+key+"'")
	if err != nil {
		return nil, err
	}
	if full {
		return nil, fullProblem
	}
	states := map[string]map[string]string{}
	for i := range all {
		if !strings.Contains(all[i].Fields.Description, key) {
			continue
		}
		open, err := a.open(ctx, &all[i], states)
		if err != nil {
			return nil, err
		}
		if open {
			out = append(out, Known{*a.made(all[i].ID, a.project), idIn(all[i].Fields.Description), false})
		}
	}
	return out, nil
}

// HTML

// escaped writes a text as HTML. Marks that Azure DevOps could read as a mention or a reference are written as numbers,
// which look the same.
func escaped(s string) string { return htmlMarks.Replace(html.EscapeString(s)) }

// The numbers that html.EscapeString writes itself stay as they are.
var htmlMarks = strings.NewReplacer("&#39;", "&#39;", "&#34;", "&#34;", "@", "&#64;", "#", "&#35;", "!", "&#33;")

func htmlText(d []line) string {
	var b strings.Builder
	list := false
	for _, l := range d {
		if (l.form == item) != list {
			list = !list
			b.WriteString(map[bool]string{true: "<ul>", false: "</ul>"}[list])
		}
		tag := map[form]string{paragraph: "p", item: "li", literal: "pre"}[l.form]
		b.WriteString("<" + tag + ">")
		for _, p := range l.parts {
			switch {
			case l.form == literal:
				b.WriteString(escaped(strings.Join(lines(foreign.Text(p.text)), "\n")))
			case p.sort == address:
				if u, err := url.Parse(p.to); err == nil && (u.Scheme == "https" || u.Scheme == "http") {
					b.WriteString(escaped(p.text) + `<a href="` + html.EscapeString(p.to) + `">` + escaped(p.to) + "</a>")
				}
			case p.sort == name:
				b.WriteString("<code>" + escaped(foreign.OneLine(p.text)) + "</code>")
			default:
				b.WriteString(escaped(p.text))
			}
		}
		b.WriteString("</" + tag + ">")
	}
	if list {
		b.WriteString("</ul>")
	}
	return b.String()
}
