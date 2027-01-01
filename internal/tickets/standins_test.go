package tickets

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/connect"
)

type object = map[string]any

// issue is a ticket in one of the systems that are played here.
type issue struct {
	n        int
	by       string // somebody else, or nobody for the account of the token
	title    string
	body     any
	fields   object
	closed   bool
	gone     bool
	comments []any
	made     time.Time
}

// played is a system that answers as its documentation says, and refuses what the real one refuses.
type played struct {
	*httptest.Server
	mu     sync.Mutex
	kind   string
	issues []*issue
	calls  []string
	// The next answers instead of the usual ones: a status, and headers.
	status int
	header map[string]string
	nobody bool     // the token belongs to no user, as that of an app on GitHub
	partly bool     // the search does not finish
	scopes []string // of the token, on GitLab
	hangUp bool     // after the ticket was made
	// What an administrator of the system has set.
	archived, off, moved, mayNotWrite bool
}

const token = "tok-secret-1"

func play(t *testing.T, kind string) *played {
	p := &played{kind: kind}
	p.Server = httptest.NewServer(p)
	t.Cleanup(p.Close)
	return p
}

func (p *played) open(t *testing.T, more object) System {
	t.Helper()
	set := object{"name": "S", "kind": p.kind, "address": p.URL, "allowHTTP": true, "passwordEnv": "TICKET_T"}
	maps.Copy(set, map[string]object{"jira": {"project": "SEC", "issueType": "Task"}, "jira-cloud": {"project": "SEC", "issueType": "Task", "username": "bot@example.org"}, "github": {"repository": "example/infra"}, "gitlab": {"project": "example/sub/infra"}, "gitea": {"repository": "example/infra"}, "forgejo": {"repository": "example/infra"}, "youtrack": {"project": "SEC"}, "redmine": {"project": "infra"}}[p.kind])
	maps.Copy(set, more)
	return open(t, set)
}

func open(t *testing.T, set object) System {
	t.Helper()
	text, _ := json.Marshal([]object{set})
	list, problems := connect.LoadDesks(text, func(string) string { return token })
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	c, reason, _, _ := connect.Use(list[0], nil, nil)
	if reason != nil {
		t.Fatal(reason)
	}
	tools, err := connect.NewTools(c, nil, connect.Allow{})
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(c, tools)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (p *played) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, r.Method+" "+r.URL.EscapedPath())
	if p.status != 0 {
		for name, value := range p.header {
			w.Header().Set(name, value)
		}
		w.WriteHeader(p.status)
		fmt.Fprint(w, `{"message":"<b>words of the server</b>","errorMessages":["words of the server"],"errors":{}}`)
		return
	}
	in := object{}
	if len(body) > 0 && (json.Unmarshal(body, &in) != nil || r.Header.Get("Content-Type") != "application/json") {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	status, out := http.StatusNotFound, any(object{"message": "Not Found"})
	switch p.kind {
	case "github":
		status, out = p.github(r, in)
	case "redmine":
		status, out = p.redmine(r, in)
	case "youtrack":
		status, out = p.youTrack(r, in)
	case "gitea", "forgejo":
		status, out = p.gitea(r, in)
	case "gitlab":
		status, out = p.gitlab(r, in)
	default:
		status, out = p.jira(r, in)
	}
	if p.hangUp && r.Method == http.MethodPost {
		panic(http.ErrAbortHandler)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(out)
}

func (p *played) add(title string, body any, fields object) *issue {
	i := &issue{n: len(p.issues) + 1, title: title, body: body, fields: fields, made: time.Now()}
	p.issues = append(p.issues, i)
	return i
}

func (p *played) find(text string) *issue {
	n, _ := strconv.Atoi(text)
	if n < 1 || n > len(p.issues) {
		return nil
	}
	return p.issues[n-1]
}

// jira follows the pages "Create issue", "Get create field metadata", "Get issue", "Add comment" and "Search" of the REST
// API v3 and of version 9.17.
func (p *played) jira(r *http.Request, in object) (int, any) {
	cloud := p.kind == "jira-cloud"
	api := "/rest/api/2"
	allowed := r.Header.Get("Authorization") == "Bearer "+token
	if cloud {
		api = "/rest/api/3"
		user, password, _ := r.BasicAuth()
		allowed = user == "bot@example.org" && password == token
	}
	no := func(status int, errors object) (int, any) {
		return status, object{"errorMessages": []string{}, "errors": errors}
	}
	if !allowed {
		return no(401, object{})
	}
	path, found := strings.CutPrefix(r.URL.Path, api)
	if !found {
		return no(404, object{})
	}
	page := func(name string, items []object) (int, any) {
		start, _ := strconv.Atoi(r.URL.Query().Get("startAt"))
		end := min(start+2, len(items)) // smaller pages than asked for are allowed
		if cloud {
			return 200, object{name: items[start:end], "startAt": start, "maxResults": 2, "total": len(items)}
		}
		return 200, object{"values": items[start:end], "start": start, "size": end - start, "total": len(items), "last": end == len(items)}
	}
	fields := []object{
		{"fieldId": "summary", "key": "summary", "name": "Summary", "required": true, "hasDefaultValue": false, "schema": object{"type": "string"}},
		{"fieldId": "project", "key": "project", "name": "Project", "required": true, "hasDefaultValue": false, "schema": object{"type": "project"}},
		{"fieldId": "issuetype", "key": "issuetype", "name": "Issue Type", "required": true, "hasDefaultValue": false, "schema": object{"type": "issuetype"}},
		{"fieldId": "reporter", "key": "reporter", "name": "Reporter", "required": true, "hasDefaultValue": false, "schema": object{"type": "user"}},
		{"fieldId": "description", "key": "description", "name": "Description", "required": false, "schema": object{"type": "string"}},
		{"fieldId": "labels", "key": "labels", "name": "Labels", "required": false, "schema": object{"type": "array", "items": "string"}},
		{"fieldId": "duedate", "key": "duedate", "name": "Due date", "required": false, "schema": object{"type": "date"}},
		{"fieldId": "priority", "key": "priority", "name": "Priority", "required": false, "hasDefaultValue": true, "schema": object{"type": "priority"}, "allowedValues": []object{{"id": "1", "name": "Highest"}, {"id": "3", "name": "Medium"}}},
		{"fieldId": "components", "key": "components", "name": "Components", "required": false, "schema": object{"type": "array", "items": "component"}, "allowedValues": []object{{"id": "77", "name": "Servers"}}},
		{"fieldId": "customfield_10010", "key": "customfield_10010", "name": "Cost centre", "required": true, "hasDefaultValue": false, "schema": object{"type": "option"}, "allowedValues": []object{{"id": "501", "value": "Security"}}},
		{"fieldId": "customfield_10011", "key": "customfield_10011", "name": "Story", "required": false, "schema": object{"type": "string", "custom": "com.atlassian.jira.plugin.system.customfieldtypes:textarea"}},
		{"fieldId": "customfield_10012", "key": "customfield_10012", "name": "Points", "required": false, "schema": object{"type": "number"}},
	}
	switch rest := strings.TrimPrefix(path, "/issue"); {
	case r.Method == "GET" && (rest == "/createmeta/SEC/issuetypes" || rest == "/createmeta/SEC/issuetypes/10002"):
		if p.archived || p.mayNotWrite {
			return no(400, object{}) // "Returned if the user does not have permission to view the requested project or project doesn't exist"
		}
		if strings.HasSuffix(rest, "10002") {
			return page("fields", fields)
		}
		return page("issueTypes", []object{{"id": "10001", "name": "Bug", "subtask": false}, {"id": "10005", "name": "Sub-task", "subtask": true}, {"id": "10002", "name": "Task", "subtask": false}})
	case r.Method == "GET" && strings.HasPrefix(rest, "/createmeta/"):
		return no(400, object{})
	case r.Method == "POST" && rest == "":
		sent, _ := in["fields"].(object)
		errors := object{}
		known := map[string]object{}
		for _, f := range fields {
			id := f["fieldId"].(string)
			known[id] = f
			if f["required"] == true && f["hasDefaultValue"] != true && id != "reporter" && sent[id] == nil {
				errors[id] = f["name"].(string) + " is required."
			}
		}
		allows := func(f object, v any) bool {
			id, _ := v.(object)
			list, _ := f["allowedValues"].([]object)
			return id != nil && slices.ContainsFunc(list, func(a object) bool { return a["id"] == id["id"] })
		}
		for id, value := range sent {
			f := known[id]
			switch {
			case f == nil:
				errors[id] = "Field '" + id + "' cannot be set. It is not on the appropriate screen, or unknown."
			case id == "priority" || id == "customfield_10010":
				if !allows(f, value) {
					errors[id] = "The value is not valid"
				}
			case id == "components":
				for _, v := range value.([]any) {
					if !allows(f, v) {
						errors[id] = "Component is not valid"
					}
				}
			case id == "description" || id == "customfield_10011":
				if doc, is := value.(object); is != cloud || cloud && !validADF(doc, "doc") {
					errors[id] = "Operation value must be an Atlassian Document"
				}
				if text, _ := value.(string); units(text) > 32767 {
					errors[id] = "The entered text is too long. It exceeds the allowed limit of 32,767 characters."
				}
			case id == "summary":
				if s, _ := value.(string); s == "" || len(s) > 255*4 || strings.ContainsAny(s, "\r\n") {
					errors[id] = "The summary is invalid because it contains newline characters."
				}
			case id == "duedate":
				if _, err := time.Parse(time.DateOnly, fmt.Sprint(value)); err != nil {
					errors[id] = "Error parsing date string"
				}
			case id == "labels":
				for _, l := range value.([]any) {
					if strings.Contains(l.(string), " ") {
						errors[id] = "The label can't contain spaces."
					}
				}
			}
		}
		if len(errors) > 0 {
			return no(400, errors)
		}
		i := p.add(sent["summary"].(string), sent["description"], sent)
		return 201, object{"id": strconv.Itoa(i.n), "key": "SEC-" + strconv.Itoa(i.n), "self": p.URL + api + "/issue/" + strconv.Itoa(i.n)}
	case r.Method == "GET" && path == map[bool]string{true: "/search/jql", false: "/search"}[cloud]:
		jql := r.URL.Query().Get("jql")
		word := regexp.MustCompile(`^project = "SEC" AND creator = currentUser\(\) AND statusCategory != Done AND description ~ "(\w+)" ORDER BY created DESC$`).FindStringSubmatch(jql)
		if p.mayNotWrite || word == nil && !regexp.MustCompile(`^project = "SEC" AND creator = currentUser\(\) AND created >= "-\d+m"( AND created <= "-\d+m")? ORDER BY created DESC$`).MatchString(jql) {
			return no(400, object{})
		}
		list := []object{}
		for _, i := range slices.Backward(p.issues) {
			text, _ := json.Marshal(i.body)
			if i.by != "" || i.gone || word != nil && (i.closed || !strings.Contains(string(text), word[1])) {
				continue
			}
			list = append(list, object{"id": strconv.Itoa(i.n), "key": "SEC-" + strconv.Itoa(i.n), "fields": object{"description": i.body}})
		}
		return 200, object{"issues": list, "isLast": true}
	default:
		id, comment := strings.CutSuffix(strings.TrimPrefix(rest, "/"), "/comment")
		i := p.find(id)
		if i == nil || i.gone {
			return no(404, object{})
		}
		if comment && r.Method == "POST" {
			if doc, is := in["body"].(object); is != cloud || cloud && !validADF(doc, "doc") {
				return no(400, object{"comment": "Comment body is not valid!"})
			}
			i.comments = append(i.comments, in["body"])
			return 201, object{"id": "1"}
		}
		if r.Method != "GET" || comment {
			return no(405, object{})
		}
		status := object{"name": "In Progress", "statusCategory": object{"key": "indeterminate"}}
		if i.closed {
			status = object{"name": "Won't do", "statusCategory": object{"key": "done"}}
		}
		key := "SEC-" + id
		if p.moved {
			key = "OPS-7" // "checks for moved issues"
		}
		return 200, object{"id": id, "key": key, "fields": object{"status": status}}
	}
}

// validADF knows the nodes of the page "Atlassian Document Format" that FlawForge uses.
func validADF(n object, parent string) bool {
	kind, _ := n["type"].(string)
	children := map[string][]string{"": {"doc"}, "doc": {"paragraph", "bulletList", "codeBlock"}, "bulletList": {"listItem"}, "listItem": {"paragraph"}, "paragraph": {"text"}, "codeBlock": {"text"}}
	if parent == "doc" && kind == "doc" {
		if n["version"] != 1.0 {
			return false
		}
	} else if !slices.Contains(children[parent], kind) {
		return false
	}
	if kind == "text" {
		text, _ := n["text"].(string)
		marks, _ := n["marks"].([]any)
		for _, m := range marks {
			m := m.(object)
			attrs, _ := m["attrs"].(object)
			href, _ := attrs["href"].(string)
			if m["type"] != "code" && (m["type"] != "link" || href == "") || parent == "codeBlock" {
				return false
			}
		}
		return text != ""
	}
	content, _ := n["content"].([]any)
	if len(content) == 0 && (kind == "bulletList" || kind == "listItem") {
		return false
	}
	for _, c := range content {
		if one, is := c.(object); !is || !validADF(one, kind) {
			return false
		}
	}
	return true
}

// github follows the pages "Issues", "Issue comments" and "Repositories" of the REST API.
func (p *played) github(r *http.Request, in object) (int, any) {
	no := func(status int, text string) (int, any) { return status, object{"message": text} }
	if r.Header.Get("Authorization") != "Bearer "+token {
		return no(401, "Bad credentials")
	}
	if r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" || r.Header.Get("Accept") != "application/vnd.github+json" || r.Header.Get("User-Agent") == "" {
		return no(403, "Request forbidden by administrative rules.")
	}
	show := func(i *issue) object {
		out := object{"number": i.n, "state": "open", "state_reason": nil, "title": i.title, "body": i.body, "html_url": p.URL + "/example/infra/issues/" + strconv.Itoa(i.n)}
		if i.closed {
			out["state"], out["state_reason"] = "closed", "not_planned"
		}
		out["user"] = object{"login": cmp.Or(i.by, "the-bot")}
		return out
	}
	switch q := r.URL.Query().Get("q"); r.URL.Path {
	case "/api/v3/user":
		if p.nobody {
			return no(403, "Resource not accessible by integration")
		}
		return 200, object{"login": "The-Bot"}
	case "/api/v3/search/issues": // "Searching issues and pull requests"
		word, rest, _ := strings.Cut(q, " ")
		if rest != "in:body is:issue is:open repo:example/infra" {
			return no(422, "Validation Failed")
		}
		list := []object{}
		for _, i := range slices.Backward(p.issues) {
			if text, _ := i.body.(string); !i.closed && !i.gone && strings.Contains(text, word) {
				list = append(list, show(i))
			}
		}
		return 200, object{"total_count": len(list), "incomplete_results": p.partly, "items": list}
	}
	path, found := strings.CutPrefix(r.URL.Path, "/api/v3/repos/example/infra")
	if !found {
		return no(404, "Not Found")
	}
	switch {
	case path == "" && r.Method == "GET":
		return 200, object{"name": "infra", "archived": p.archived, "has_issues": !p.off}
	case path == "/issues" && p.off:
		return no(410, "Issues are disabled for this repo")
	case path == "/issues" && r.Method == "GET":
		list := []object{}
		for _, i := range slices.Backward(p.issues) {
			list = append(list, show(i))
		}
		return 200, paged(r, list)
	case path == "/issues" && r.Method == "POST":
		title, _ := in["title"].(string)
		body, _ := in["body"].(string)
		switch {
		case p.archived:
			return no(403, "Repository was archived so is read-only.")
		case p.mayNotWrite:
			return no(403, "Resource not accessible by personal access token")
		case title == "" || len([]rune(title)) > 256 || len([]rune(body)) > 65536:
			return no(422, "Validation Failed")
		}
		return 201, show(p.add(title, body, in))
	}
	id, comment := strings.CutSuffix(strings.TrimPrefix(path, "/issues/"), "/comments")
	i := p.find(id)
	switch {
	case i == nil:
		return no(404, "Not Found")
	case p.moved:
		return no(301, "Moved Permanently")
	case i.gone:
		return no(410, "This issue was deleted")
	case comment && r.Method == "POST":
		if text, _ := in["body"].(string); text == "" {
			return no(422, "Validation Failed")
		}
		i.comments = append(i.comments, in["body"])
		return 201, object{"id": 1}
	case r.Method == "GET":
		return 200, show(i)
	}
	return no(404, "Not Found")
}

// gitlab follows the pages "Issues API", "Notes API" and "Projects API".
func (p *played) gitlab(r *http.Request, in object) (int, any) {
	no := func(status int, text string) (int, any) { return status, object{"message": text} }
	if r.Header.Get("PRIVATE-TOKEN") != token {
		return no(401, "401 Unauthorized")
	}
	if r.URL.Path == "/api/v4/personal_access_tokens/self" {
		return 200, object{"id": 3, "active": true, "scopes": append([]string{}, p.scopes...)}
	}
	path, found := strings.CutPrefix(r.URL.EscapedPath(), "/api/v4/projects/"+url.PathEscape("example/sub/infra"))
	if !found {
		return no(404, "404 Project Not Found")
	}
	show := func(i *issue) object {
		return object{"iid": i.n, "state": map[bool]string{false: "opened", true: "closed"}[i.closed], "description": i.body, "web_url": p.URL + "/example/sub/infra/-/issues/" + strconv.Itoa(i.n)}
	}
	switch {
	case path == "" && r.Method == "GET":
		return 200, object{"id": 4, "archived": p.archived, "issues_access_level": map[bool]string{false: "enabled", true: "disabled"}[p.off]}
	case path == "/issues" && r.Method == "GET":
		list := []object{}
		for _, i := range slices.Backward(p.issues) {
			q := r.URL.Query()
			if text, _ := i.body.(string); i.by != "" && q.Get("scope") == "created_by_me" || q.Get("state") == "opened" && i.closed || !strings.Contains(text, q.Get("search")) {
				continue
			}
			list = append(list, show(i))
		}
		return 200, paged(r, list)
	case path == "/issues" && r.Method == "POST":
		title, _ := in["title"].(string)
		text, _ := in["description"].(string)
		switch {
		case p.archived || p.mayNotWrite:
			return no(403, "403 Forbidden")
		case title == "" || len([]rune(title)) > 255:
			return no(400, "title is too long")
		}
		i := p.add(title, text, in)
		quickActions(i, text)
		return 201, show(i)
	}
	id, comment := strings.CutSuffix(strings.TrimPrefix(path, "/issues/"), "/notes")
	i := p.find(id)
	switch {
	case i == nil || i.gone:
		return no(404, "404 Not found")
	case comment && r.Method == "POST":
		text, _ := in["body"].(string)
		quickActions(i, text)
		i.comments = append(i.comments, text)
		return 201, object{"id": 1}
	case r.Method == "GET" && !comment:
		return 200, show(i)
	}
	return no(404, "404 Not Found")
}

func paged(r *http.Request, list []object) []object {
	size, _ := strconv.Atoi(cmp.Or(r.URL.Query().Get("per_page"), "20"))
	page, _ := strconv.Atoi(cmp.Or(r.URL.Query().Get("page"), "1"))
	begin := min(len(list), (page-1)*size)
	return list[begin:min(len(list), begin+size)]
}

// quickActions run wherever a line begins with one: the stand-in is stricter than GitLab, which leaves out code.
func quickActions(i *issue, text string) {
	if regexp.MustCompile(`(?m)^/close\b`).MatchString(text) {
		i.closed = true
	}
}
