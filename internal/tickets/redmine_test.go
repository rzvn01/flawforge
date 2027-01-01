package tickets

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// redmine answers like Redmine 6. Before version 5.1 (older), a status does not say whether it closes an issue.
func (p *played) redmine(r *http.Request, in object) (int, any) {
	no := func(status int) (int, any) { return status, object{"errors": []string{"words of the server"}} }
	if r.Header.Get("X-Redmine-API-Key") != token {
		return no(401)
	}
	q := r.URL.Query()
	show := func(i *issue) object {
		status := object{"id": 2, "name": "In Progress", "is_closed": false}
		if i.closed {
			status = object{"id": 6, "name": "Rejected", "is_closed": true}
		}
		if p.partly {
			delete(status, "is_closed")
		}
		return object{"id": i.n, "subject": i.title, "description": i.body, "status": status, "created_on": i.made.UTC().Format(time.RFC3339)}
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /projects/infra.json":
		out := object{"id": 1, "identifier": "infra"}
		if q.Get("include") == "trackers" {
			out["trackers"] = []object{{"id": 1, "name": "Bug"}, {"id": 3, "name": "Support"}}
		}
		return 200, object{"project": out}
	case "GET /issue_statuses.json":
		return 200, object{"issue_statuses": []object{{"id": 2, "name": "In Progress", "is_closed": false}, {"id": 6, "name": "Rejected", "is_closed": true}}}
	case "GET /issues.json":
		// An unknown filter is left out without a word, and then the list would have too much.
		if q.Get("project_id") != "infra" || q.Get("author_id") != "me" || q.Get("sort") != "id:desc" {
			return no(422)
		}
		list := []object{}
		for _, i := range slices.Backward(p.issues) {
			text, _ := i.body.(string)
			if i.by != "" || i.gone || q.Get("status_id") == "open" && i.closed || !strings.Contains(text, strings.TrimPrefix(q.Get("description"), "~")) {
				continue
			}
			list = append(list, show(i))
		}
		from, _ := strconv.Atoi(q.Get("offset"))
		most, _ := strconv.Atoi(q.Get("limit"))
		begin := min(len(list), from)
		return 200, object{"issues": list[begin:min(len(list), begin+min(most, 100))], "total_count": len(list), "offset": from, "limit": most}
	case "POST /issues.json":
		set, _ := in["issue"].(object)
		title, _ := set["subject"].(string)
		due, _ := set["due_date"].(string)
		if p.mayNotWrite {
			return no(403)
		}
		if set["project_id"] != "infra" || title == "" || len([]rune(title)) > 255 || due != "" && due < time.Now().Format(time.DateOnly) {
			return no(422)
		}
		return 201, object{"issue": show(p.add(title, set["description"], set))}
	}
	i := p.find(strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/issues/"), ".json"))
	switch {
	case i == nil || i.gone:
		return no(404)
	case r.Method == "PUT":
		set, _ := in["issue"].(object)
		i.comments = append(i.comments, set["notes"])
		return 200, object{}
	}
	return 200, object{"issue": show(i)}
}

func TestLifeOfATicketInRedmine(t *testing.T) {
	for _, older := range []bool{false, true} {
		p := play(t, "redmine")
		p.partly = older
		s := p.open(t, object{"tracker": "support"}).(Reader)
		x := sample()
		if _, err := s.Check(t.Context()); err != nil || len(p.issues) != 0 {
			t.Fatal("check:", err, len(p.issues))
		}
		began := time.Now()
		made, err := s.Create(t.Context(), x)
		if err != nil || made.Ref != "1" || made.Number != "#1" || *made.URL != p.URL+"/issues/1" {
			t.Fatal(made, err)
		}
		if p.issues[0].fields["tracker_id"] != float64(3) {
			t.Error("tracker:", p.issues[0].fields["tracker_id"])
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
		for range 250 {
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
		p.issues[0].closed = true
		if is, err := s.State(t.Context(), made.Ref); err != nil || is.Open || is.Word != "Rejected" {
			t.Error(is, err)
		}
		p.issues[0].gone = true
		if _, err := s.State(t.Context(), made.Ref); err != ErrGone {
			t.Error("gone:", err)
		}
		if _, err := s.State(t.Context(), "1/../../users"); err != ErrGone {
			t.Error("a path as a number:", err)
		}
		if _, err := p.open(t, object{"tracker": "None"}).Check(t.Context()); err == nil || !strings.Contains(problem(t, err).Text, "It has: Bug") {
			t.Error("a tracker that is not there:", err)
		}
		for _, status := range []int{400, 401, 403, 404, 422, 429, 503} {
			p.status = status
			_, check := s.Check(t.Context())
			_, create := s.Create(t.Context(), x)
			for _, err := range []error{check, create} {
				if err == nil || strings.Contains(err.Error(), "words of") || strings.Contains(err.Error(), token) {
					t.Error(status, err)
				}
			}
		}
		p.status, p.hangUp = 0, true
		_, err = s.Create(t.Context(), x)
		if e, _ := errors.AsType[*Error](err); e == nil || !e.Unsure {
			t.Error("a lost answer:", err)
		}
	}
}

// Redmine refuses an issue that is due before it starts.
func TestDueDatesInRedmine(t *testing.T) {
	day := func(days int) string { return time.Now().UTC().AddDate(0, 0, days).Format(time.DateOnly) }
	for days, sent := range map[int]bool{-3: false, 0: false, 1: true, 30: true} {
		p := play(t, "redmine")
		x := sample()
		x.Hosts[0].Due, x.Hosts[1].Due = day(days), day(days+5)
		if _, err := p.open(t, nil).Create(t.Context(), x); err != nil {
			t.Fatal(days, err)
		}
		if got := p.issues[0].fields["due_date"]; sent && got != day(days) || !sent && got != nil {
			t.Errorf("due in %d days: %v", days, got)
		}
	}
}

func TestTextileForRedmine(t *testing.T) {
	code := regexp.MustCompile(`(?s)<code>[^<>]*</code>|<pre>\n[^<>]*\n</pre>`)
	for _, evil := range hostile {
		p := play(t, "redmine")
		x := sample()
		x.CVE, x.Pkg, x.Title, x.Details, x.Hosts[0].Name, x.Hosts[1].Group = evil, evil, evil+" title", Details{Fix: evil, Info: "One.\n" + evil + "\nTwo.", Note: evil, By: evil}, evil, evil
		if _, err := p.open(t, object{"format": "Textile"}).Create(t.Context(), x); err != nil {
			t.Fatalf("%q: %v", evil, err)
		}
		text := fmt.Sprint(p.issues[0].body)
		rest := strings.Replace(code.ReplaceAllString(text, ""), x.Link, "", 1)
		if strings.ContainsAny(rest, "<>[]{}!@#\"") || strings.Contains(rest, "evil") || strings.Contains(rest, "//") {
			t.Errorf("%q outside of code:\n%s", evil, rest)
		}
		p = play(t, "redmine")
		if _, err := p.open(t, nil).Create(t.Context(), x); err != nil || p.issues[0].body != x.fitting(mostIssueText, markdown) {
			t.Errorf("%q: not Markdown, %v", evil, err)
		}
	}
}
