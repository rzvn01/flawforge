package tickets

import (
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// youTrack follows "Projects", "Issues" and "Issue Comments" of the REST API.
func (p *played) youTrack(r *http.Request, in object) (int, any) {
	no := func(status int) (int, any) { return status, object{"error": "words of the server"} }
	if r.Header.Get("Authorization") != "Bearer "+token {
		return no(401)
	}
	q := r.URL.Query()
	cut := func(list []object) []object {
		skip, _ := strconv.Atoi(q.Get("$skip"))
		size, _ := strconv.Atoi(q.Get("$top"))
		begin := min(len(list), skip)
		return list[begin:min(len(list), begin+min(size, 42))] // a server can give fewer than asked for
	}
	show := func(i *issue) object {
		state, resolved := "In Progress", any(nil)
		if i.closed {
			state, resolved = "Won't fix", any(i.made.UnixMilli())
		}
		number := "SEC-" + strconv.Itoa(i.n)
		if p.moved {
			number = "OPS-7"
		}
		return object{"id": "2-" + strconv.Itoa(i.n), "idReadable": number, "created": i.made.UnixMilli(), "resolved": resolved, "description": i.body,
			"customFields": []object{{"name": "Assignee", "value": nil}, {"name": "Versions", "value": []object{}}, {"name": "State", "value": object{"name": state}}}}
	}
	switch {
	case r.URL.Path == "/api/admin/projects" && r.Method == "GET":
		return 200, cut([]object{{"id": "0-1", "shortName": "OPS"}, {"id": "0-2", "shortName": "SEC", "archived": p.archived}})
	case r.URL.Path == "/api/issues" && r.Method == "GET":
		m := regexp.MustCompile(`^project: \{SEC\} created by: me (?:sort by: created desc|#Unresolved (\w+))$`).FindStringSubmatch(q.Get("query"))
		if m == nil {
			return no(400)
		}
		list := []object{}
		for _, i := range slices.Backward(p.issues) {
			if text, _ := i.body.(string); i.by != "" || i.gone || m[1] != "" && (i.closed || !strings.Contains(text, m[1])) {
				continue
			}
			list = append(list, show(i))
		}
		return 200, cut(list)
	case r.URL.Path == "/api/issues" && r.Method == "POST":
		title, _ := in["summary"].(string)
		text, _ := in["description"].(string)
		if project, _ := in["project"].(object); project["id"] != "0-2" || title == "" || strings.ContainsAny(title, "\r\n") || p.mayNotWrite {
			return no(400)
		}
		return 200, show(p.add(title, text, in))
	}
	id, comment := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/api/issues/2-"), "/comments")
	i := p.find(id)
	switch {
	case i == nil || i.gone:
		return no(404)
	case comment && r.Method == "POST":
		i.comments = append(i.comments, in["text"])
		if i.fields != nil {
			i.fields["comment as Markdown"] = in["usesMarkdown"]
		}
		return 200, object{"id": "4-1"}
	case r.Method == "GET" && !comment:
		return 200, show(i)
	}
	return no(404)
}

func TestLifeOfATicketInYouTrack(t *testing.T) {
	p := play(t, "youtrack")
	s := p.open(t, nil).(Reader)
	x := sample()
	if _, err := s.Check(t.Context()); err != nil || len(p.issues) != 0 {
		t.Fatal("check:", err, len(p.issues))
	}
	began := time.Now()
	made, err := s.Create(t.Context(), x)
	if err != nil || made.Ref != "2-1" || made.Number != "SEC-1" || *made.URL != p.URL+"/issue/SEC-1" {
		t.Fatal(made, err)
	}
	if is, err := s.State(t.Context(), made.Ref); err != nil || !is.Open || is.Word != "In Progress" {
		t.Error(is, err)
	}
	if known, err := s.Known(t.Context(), x.Key); err != nil || len(known) != 1 || known[0].ID != x.ID {
		t.Error(known, err)
	}
	p.issues[0].by = "somebody"
	if known, err := s.Known(t.Context(), x.Key); err != nil || len(known) != 0 {
		t.Error("copied by somebody:", known, err)
	}
	p.issues[0].by = ""
	for range 150 {
		p.add("another", "text", nil)
	}
	if found, err := s.Find(t.Context(), x.ID, began); err != nil || found == nil || found.Ref != made.Ref {
		t.Error("find among many:", found, err)
	}
	if found, err := s.Find(t.Context(), "another", began); err != nil || found != nil {
		t.Error("found another one:", found, err)
	}
	if err := s.Comment(t.Context(), made.Ref, &Fixed{3, 2, "https://ff.example.org/tickets"}); err != nil || len(p.issues[0].comments) != 1 {
		t.Error("comment:", err)
	}
	p.moved = true
	if is, err := s.State(t.Context(), made.Ref); err != nil || is.Number != "OPS-7" {
		t.Error("moved:", is, err)
	}
	p.issues[0].closed = true
	if is, err := s.State(t.Context(), made.Ref); err != nil || is.Open || is.Word != "Won't fix" {
		t.Error(is, err)
	}
	p.issues[0].gone = true
	if _, err := s.State(t.Context(), made.Ref); err != ErrGone {
		t.Error("gone:", err)
	}
	if _, err := s.State(t.Context(), "2-1/../../users"); err != ErrGone {
		t.Error("a path as an ID:", err)
	}
	p.gone(t, s)
}

// gone is what YouTrack says when something is wrong. No error repeats a word of the server or the token.
func (p *played) gone(t *testing.T, s Reader) {
	for _, status := range []int{400, 401, 403, 404, 429, 503} {
		p.status = status
		_, check := s.Check(t.Context())
		_, create := s.Create(t.Context(), sample())
		for _, err := range []error{check, create} {
			if err == nil || strings.Contains(err.Error(), "words of") || strings.Contains(err.Error(), token) {
				t.Error(status, err)
			}
		}
	}
	p.status, p.archived = 0, true
	_, err := s.Create(t.Context(), sample())
	if e, _ := errors.AsType[*Error](err); e == nil || e.Unsure || !strings.Contains(e.Text, "archived") {
		t.Error(err)
	}
	p.archived, p.hangUp = false, true
	_, err = s.Create(t.Context(), sample())
	if e, _ := errors.AsType[*Error](err); e == nil || !e.Unsure {
		t.Error("a lost answer:", err)
	}
}

func TestHostileTextInYouTrack(t *testing.T) {
	for _, evil := range hostile {
		p := play(t, "youtrack")
		x := sample()
		x.CVE, x.Pkg, x.Title, x.Details.Note, x.Hosts[0].Name = evil, evil, evil+" title", evil, evil
		if _, err := p.open(t, nil).Create(t.Context(), x); err != nil {
			t.Fatalf("%q: %v", evil, err)
		}
		if got := p.issues[0].body.(string); got != x.fitting(mostIssueText, markdown) || strings.ContainsAny(p.issues[0].title, "\r\n\u2028\u202e") {
			t.Errorf("%q: %q\n%s", evil, p.issues[0].title, got)
		}
	}
}

// YouTrack reads a text as its older Wiki unless the request says Markdown, and then the escaping would not hold.
func TestMarkdownInYouTrack(t *testing.T) {
	p := play(t, "youtrack")
	s := p.open(t, nil).(Reader)
	made, err := s.Create(t.Context(), sample())
	if err != nil {
		t.Fatal(err)
	}
	if p.issues[0].fields["usesMarkdown"] != true {
		t.Error("the description is not sent as Markdown:", p.issues[0].fields["usesMarkdown"])
	}
	if err := s.Comment(t.Context(), made.Ref, &Fixed{3, 2, "https://ff.example.org/tickets"}); err != nil {
		t.Fatal(err)
	}
	if p.issues[0].fields["comment as Markdown"] != true {
		t.Error("the comment is not sent as Markdown:", p.issues[0].fields["comment as Markdown"])
	}
}
