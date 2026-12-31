package tickets

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

// A mention in front of a code tag: neither of them stays.
func TestMentionBeforeCodeTag(t *testing.T) {
	markup := regexp.MustCompile(`(?i)\[\s*/?\s*code\s*\]|@\[`)
	for _, evil := range []string{`@[code]<script>alert(1)</script>@[/code]`, `@[ CODE ]<img src=x>@[ /code ]`, `@@[[code]]`} {
		x := sample()
		x.Title, x.Pkg, x.CVE, x.Details = evil, evil, evil, Details{Fix: evil, Info: "One.\n" + evil, Note: evil, By: evil}
		x.Hosts[0].Name, x.Hosts[0].Group = evil, evil
		p := playSnow(t)
		if _, err := p.open(t).Create(t.Context(), x); err != nil {
			t.Fatal(evil, err)
		}
		for _, name := range []string{"short_description", "description"} {
			if v := p.records[0][name]; markup.MatchString(v) {
				t.Errorf("%q: markup in %s: %s", evil, name, v)
			}
		}
	}
}

// A server that says no, and repeats the password in its answer and in the address it sends to: no error of Azure DevOps
// or ServiceNow says the password again, or a word of the server.
func TestNoErrorRepeatsThePassword(t *testing.T) {
	for _, status := range []int{302, 401, 403, 404, 429, 500} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, pass, _ := r.BasicAuth()
			w.Header().Set("Location", "https://other.example.org/?key="+pass)
			w.WriteHeader(status)
			fmt.Fprintf(w, `{"error":{"message":"words of the server %s"},"message":"words of the server %s"}`, pass, pass)
		}))
		for _, set := range []object{
			{"name": "N", "kind": "servicenow", "address": server.URL, "allowHTTP": true, "passwordEnv": "TICKET_T", "username": "bot"},
			{"name": "A", "kind": "azure-devops", "address": server.URL + "/org", "allowHTTP": true, "passwordEnv": "TICKET_T", "project": "Infra", "workItemType": "Task"},
		} {
			s := open(t, set).(Reader)
			ref := map[string]string{"servicenow": strings.Repeat("a", 32), "azure-devops": "1"}[set["kind"].(string)]
			var all []error
			_, err := s.Check(t.Context())
			all = append(all, err)
			_, err = s.Create(t.Context(), sample())
			all = append(all, err)
			_, err = s.State(t.Context(), ref)
			all = append(all, err)
			_, err = s.Find(t.Context(), sample().ID, time.Now())
			all = append(all, err)
			_, err = s.Known(t.Context(), sample().Key)
			all = append(all, err)
			all = append(all, s.Comment(t.Context(), ref, &Fixed{1, 1, "https://ff.example.org/tickets"}))
			for i, err := range all {
				if err == nil {
					t.Errorf("%v %d: call %d has no error", set["kind"], status, i)
					continue
				}
				text := err.Error()
				if e, ok := err.(*Error); ok && e.Cause != nil {
					text += " " + e.Cause.Error()
				}
				if strings.Contains(text, token) || strings.Contains(text, "words of the server") || strings.Contains(text, "other.example.org") {
					t.Errorf("%v %d: call %d repeats: %s", set["kind"], status, i, text)
				}
			}
		}
		server.Close()
	}
}
