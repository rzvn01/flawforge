package tickets

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/connect"
)

// gitea follows the API of Gitea and Forgejo, "Issue", "Issue comment", "Repository" and "User".
func (p *played) gitea(r *http.Request, in object) (int, any) {
	no := func(status int, text string) (int, any) { return status, object{"message": text} }
	if r.Header.Get("Authorization") != "token "+token {
		return no(401, "invalid username, password or token")
	}
	show := func(i *issue) object {
		return object{"number": i.n, "state": map[bool]string{false: "open", true: "closed"}[i.closed], "body": i.body, "user": object{"login": cmp.Or(i.by, "the-bot")}}
	}
	if r.URL.Path == "/api/v1/user" {
		return 200, object{"login": "The-Bot"}
	}
	path, found := strings.CutPrefix(r.URL.Path, "/api/v1/repos/example/infra")
	if !found {
		return no(404, "The target couldn't be found.")
	}
	q := r.URL.Query()
	// A server gives at most so many as it was set to, whatever is asked for.
	cut := func(list []object) []object {
		size, _ := strconv.Atoi(q.Get("limit"))
		size = min(cmp.Or(size, 30), 50)
		page, _ := strconv.Atoi(cmp.Or(q.Get("page"), "1"))
		begin := min(len(list), (page-1)*size)
		return list[begin:min(len(list), begin+size)]
	}
	switch {
	case path == "" && r.Method == "GET":
		return 200, object{"name": "infra", "archived": p.archived, "has_issues": !p.off, "permissions": object{"push": !p.mayNotWrite}}
	case path == "/labels" && r.Method == "GET":
		return 200, cut([]object{{"id": 11, "name": "security"}, {"id": 12, "name": "Urgent"}, {"id": 13, "name": "later"}})
	case path == "/issues" && p.off:
		return no(404, "IsErrRepoNotExist")
	case path == "/issues" && r.Method == "GET":
		list := []object{}
		for _, i := range slices.Backward(p.issues) {
			if text, _ := i.body.(string); i.gone || q.Get("state") == "open" && i.closed || !strings.Contains(text, q.Get("q")) {
				continue
			}
			list = append(list, show(i))
		}
		return 200, cut(list)
	case path == "/issues" && r.Method == "POST":
		title, _ := in["title"].(string)
		body, _ := in["body"].(string)
		labels, _ := in["labels"].([]any)
		switch {
		case p.archived:
			return no(423, "Repo is archived")
		case title == "" || len([]rune(title)) > 255:
			return no(422, "[Title]: MaxSize")
		case slices.ContainsFunc(labels, func(l any) bool { _, is := l.(float64); return !is }):
			return no(422, "labels are numbers")
		}
		return 201, show(p.add(title, body, in))
	}
	id, comment := strings.CutSuffix(strings.TrimPrefix(path, "/issues/"), "/comments")
	i := p.find(id)
	switch {
	case i == nil || i.gone:
		return no(404, "The target couldn't be found.")
	case comment && r.Method == "POST":
		i.comments = append(i.comments, in["body"])
		return 201, object{"id": 1}
	case r.Method == "GET" && !comment:
		return 200, show(i)
	}
	return no(404, "Not Found")
}

func TestLabelsOfGitea(t *testing.T) {
	p := play(t, "forgejo")
	set := object{"labels": []string{"Security"}, "severityLabels": []string{"Critical: urgent"}}
	s := p.open(t, set)
	if _, err := s.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(t.Context(), sample()); err != nil {
		t.Fatal(err)
	}
	if f := p.issues[0].fields; fmt.Sprint(f["labels"]) != "[11 12]" || f["due_date"] != "2027-01-02T23:59:59Z" {
		t.Error(f)
	}
	// Without the right to write, the server would drop the labels.
	p.mayNotWrite = true
	if _, err := s.Check(t.Context()); err == nil || !strings.Contains(problem(t, err).Text, "leave out the labels") {
		t.Error(err)
	}
	p.mayNotWrite = false
	s = p.open(t, object{"labels": []string{"nothing"}})
	if _, err := s.Check(t.Context()); err == nil || !strings.Contains(problem(t, err).Text, "no label nothing") {
		t.Error(err)
	}
	if _, err := s.Create(t.Context(), sample()); err == nil || Unsure(err) || len(p.issues) != 1 {
		t.Error("a ticket without its label:", err, len(p.issues))
	}
}

func TestSettingsOfGitea(t *testing.T) {
	for _, repo := range []string{"x/y/z", "../x", "x/..", "x/y?q=1", "x/y#"} {
		set := object{"name": "G", "kind": "gitea", "address": "https://git.example.org", "repository": repo}
		if problems := loaded(set); !strings.Contains(problems, "owner/name") {
			t.Errorf("%s: %s", repo, problems)
		}
	}
	g := open(t, object{"name": "G", "kind": "gitea", "address": "git.example.org/gitea/api/v1/", "repository": "a_b.c/d", "passwordEnv": "TICKET_T"}).(*gitea)
	if g.base != "https://git.example.org/gitea/api/v1" || g.site != "https://git.example.org/gitea" {
		t.Error(g.base, g.site)
	}
}

// loaded is what is wrong with the settings of one system.
func loaded(set object) string {
	text, _ := json.Marshal([]object{set})
	_, problems := connect.LoadDesks(text, func(string) string { return "" })
	return strings.Join(problems, "\n")
}

// Checking the connection only reads: it makes no issue and no comment.
func TestCheckOnlyReads(t *testing.T) {
	for _, kind := range []string{"gitea", "forgejo", "youtrack"} {
		p := play(t, kind)
		if _, err := p.open(t, nil).Check(t.Context()); err != nil {
			t.Fatal(kind, err)
		}
		if len(p.calls) == 0 || len(p.issues) != 0 || slices.ContainsFunc(p.calls, func(call string) bool { return !strings.HasPrefix(call, "GET ") }) {
			t.Error(kind, p.calls)
		}
	}
}
