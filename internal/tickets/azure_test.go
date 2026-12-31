package tickets

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// azurePlayed answers as the documentation of the REST API of Azure DevOps says.
type azurePlayed struct {
	*httptest.Server
	mu                sync.Mutex
	items             []*issue
	states            []string // of each item
	signIn            bool     // the token is not accepted, and the answer is the sign-in page
	created, comments int
}

func playAzure(t *testing.T) *azurePlayed {
	p := &azurePlayed{}
	p.Server = httptest.NewServer(p)
	t.Cleanup(p.Close)
	return p
}

func (p *azurePlayed) open(t *testing.T, more object) Reader {
	t.Helper()
	set := object{"name": "A", "kind": "azure-devops", "address": p.URL + "/org", "allowHTTP": true, "passwordEnv": "TICKET_T", "project": "My Infra", "workItemType": "User Story"}
	for name, value := range more {
		set[name] = value
	}
	return open(t, set).(Reader)
}

func (p *azurePlayed) add(title, body, by string) {
	p.items, p.states = append(p.items, &issue{title: title, body: body, by: by, made: time.Now()}), append(p.states, "New")
}

func (p *azurePlayed) one(n int) object {
	i := p.items[n-1]
	return object{"id": n, "fields": object{"System.TeamProject": "My Infra", "System.WorkItemType": "User Story", "System.State": p.states[n-1], "System.Description": i.body}}
}

func (p *azurePlayed) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, pass, ok := r.BasicAuth(); !ok || pass != token || p.signIn {
		w.WriteHeader(http.StatusNonAuthoritativeInfo)
		fmt.Fprint(w, "<html>Sign in</html>")
		return
	}
	if r.URL.Query().Get("api-version") == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var out any
	path, post := r.URL.EscapedPath(), r.Method == http.MethodPost
	switch {
	case path == "/org/My%20Infra/_apis/wit/workitemtypes/User%20Story":
		out = object{"name": "User Story"}
	case path == "/org/My%20Infra/_apis/wit/workitemtypes/User%20Story/states":
		out = object{"value": []object{{"name": "New", "category": "Proposed"}, {"name": "Fertig", "category": "Completed"}, {"name": "Resolved", "category": "Resolved"}}}
	case post && path == "/org/My%20Infra/_apis/wit/workitems/$User%20Story":
		var fields []struct{ Path, Value string }
		if r.Header.Get("Content-Type") != "application/json-patch+json" || json.Unmarshal(body, &fields) != nil {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		got := map[string]string{}
		for _, f := range fields {
			got[f.Path] = f.Value
		}
		p.created++
		p.add(got["/fields/System.Title"], got["/fields/System.Description"], "")
		p.items[len(p.items)-1].fields = object{"tags": got["/fields/System.Tags"]}
		out = p.one(len(p.items))
	case post && path == "/org/My%20Infra/_apis/wit/wiql":
		var said struct{ Query string }
		json.Unmarshal(body, &said)
		word := regexp.MustCompile(`CONTAINS WORDS '(\w+)'`).FindStringSubmatch(said.Query)
		list := []object{}
		for n := len(p.items); n > 0 && len(list) < 200; n-- {
			i := p.items[n-1]
			if i.by == "" && !i.gone && (word == nil || strings.Contains(i.body.(string), word[1])) {
				list = append(list, object{"id": n})
			}
		}
		out = object{"workItems": list}
	case path == "/org/_apis/wit/workitems":
		list := []object{}
		for _, id := range strings.Split(r.URL.Query().Get("ids"), ",") {
			n, _ := strconv.Atoi(id)
			list = append(list, p.one(n))
		}
		out = object{"value": list}
	case strings.HasPrefix(path, "/org/_apis/wit/workitems/"):
		n, _ := strconv.Atoi(path[strings.LastIndex(path, "/")+1:])
		if n < 1 || n > len(p.items) || p.items[n-1].gone {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		out = p.one(n)
	case post && strings.HasSuffix(path, "/comments"):
		p.comments++
		out = object{"id": 1}
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

func TestAzureDevOps(t *testing.T) {
	p := playAzure(t)
	s := p.open(t, object{"labels": []string{"security"}, "severityLabels": []string{"Critical: urgent"}})
	if text, err := s.Check(t.Context()); err != nil || !strings.HasPrefix(text, "FlawForge ") || p.created != 0 {
		t.Fatal(text, err, p.created)
	}
	x, began := sample(), time.Now()
	if found, err := s.Find(t.Context(), x.ID, began); err != nil || found != nil {
		t.Fatal(found, err)
	}
	made, err := s.Create(t.Context(), x)
	if err != nil || made.Ref != "1" || made.Number != "#1" || *made.URL != p.URL+"/org/My%20Infra/_workitems/edit/1" {
		t.Fatal(made, err)
	}
	if p.items[0].fields["tags"] != "security; urgent" || !strings.Contains(p.items[0].body.(string), "<li><code>web-1</code>") {
		t.Error(p.items[0].fields, p.items[0].body)
	}
	if found, err := s.Find(t.Context(), x.ID, began); err != nil || found == nil || found.Ref != "1" {
		t.Error("find", found, err)
	}
	if list, err := s.Known(t.Context(), x.Key); err != nil || len(list) != 1 || list[0].ID != x.ID {
		t.Error("known", list, err)
	}
	// In this order: the last state is a closed one, and the check after the loop needs that.
	for _, c := range []struct {
		state string
		open  bool
	}{{"New", true}, {"Resolved", true}, {"Fertig", false}} {
		p.states[0] = c.state
		if is, err := s.State(t.Context(), "1"); err != nil || is.Open != c.open || is.Word != c.state {
			t.Error(c.state, is, err)
		}
	}
	if list, err := s.Known(t.Context(), x.Key); err != nil || len(list) != 0 {
		t.Error("closed", list, err)
	}
	p.states[0] = "Nobody knows this"
	if is, err := s.State(t.Context(), "1"); err == nil {
		t.Error("a state without a category:", is)
	}
	if err := s.Comment(t.Context(), "1", &Fixed{3, 2, "https://ff.example.org/tickets"}); err != nil || p.comments != 1 {
		t.Error(err)
	}
	p.items[0].gone = true
	for _, ref := range []string{"1", "1/../2"} {
		if _, err := s.State(t.Context(), ref); err != ErrGone {
			t.Error(ref, err)
		}
	}
	p.items[0].gone = false
	for range 250 {
		p.add("another", "text", "")
	}
	if found, err := s.Find(t.Context(), x.ID, began); err != errFull || found != nil {
		t.Error("too many:", found, err)
	}
	p.signIn = true
	_, err = s.Create(t.Context(), x)
	if e := err.(*Error); e.Unsure || !strings.Contains(e.Text, "refused the token") || strings.Contains(e.Text, token) {
		t.Error(e)
	}
}

func TestAzureHostileText(t *testing.T) {
	tag := regexp.MustCompile(`</?(p|ul|li|pre|code)>|<a href="https://ff\.example\.org/[^"<>]*">|</a>`)
	for _, evil := range append(slices.Clone(hostile), `<img src=x onerror=alert(1)>`, `</pre></code><script>x</script>`, `@<8b1a9953-c461-4d5c-8f5e-000000000000> #12`) {
		x := sample()
		x.Title, x.Pkg, x.CVE, x.Details = evil, evil, evil, Details{Fix: evil, Info: "One.\n" + evil, Note: evil, By: evil}
		x.Hosts[0].Name, x.Hosts[0].Group = evil, evil
		text := htmlText(x.document(listed, mostDetails))
		rest := tag.ReplaceAllString(text, "")
		if strings.ContainsAny(rest, "<>\"@!") || regexp.MustCompile(`(^|[^&])#`).MatchString(rest) {
			t.Errorf("%q: markup in\n%s", evil, text)
		}
		p := playAzure(t)
		if _, err := p.open(t, nil).Create(t.Context(), x); err != nil || strings.ContainsAny(p.items[0].title, "\r\n\u2028\u202e") {
			t.Error(evil, err)
		}
	}
}
