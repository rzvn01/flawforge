package tickets

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// snowPlayed answers as the documentation of the Table API says.
type snowPlayed struct {
	*httptest.Server
	mu       sync.Mutex
	records  []map[string]string
	notes    []string
	noActive bool
}

const snowPassword = "tok-secret-1"

func playSnow(t *testing.T) *snowPlayed {
	p := &snowPlayed{}
	p.Server = httptest.NewServer(p)
	t.Cleanup(p.Close)
	return p
}

func (p *snowPlayed) open(t *testing.T) Reader {
	t.Helper()
	return open(t, object{"name": "N", "kind": "servicenow", "address": p.URL, "allowHTTP": true, "passwordEnv": "TICKET_T", "username": "bot"}).(Reader)
}

func (p *snowPlayed) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	p.mu.Lock()
	defer p.mu.Unlock()
	if user, pass, ok := r.BasicAuth(); !ok || user != "bot" || pass != snowPassword {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	in := map[string]string{}
	json.Unmarshal(body, &in)
	rest, ok := strings.CutPrefix(r.URL.Path, "/api/now/table/incident")
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var found map[string]string
	for _, rec := range p.records {
		if "/"+rec["sys_id"] == rest {
			found = rec
		}
	}
	status, out := http.StatusOK, any(nil)
	switch {
	case r.Method == http.MethodPost && rest == "":
		in["sys_id"], in["number"] = fmt.Sprintf("%032x", len(p.records)+1), fmt.Sprintf("INC%07d", len(p.records)+1)
		in["sys_created_by"], in["active"], in["state"] = "bot", "true", "New"
		p.records = append(p.records, in)
		status, out = http.StatusCreated, in
	case r.Method == http.MethodGet && rest == "":
		// Conditions are not looked at here, as with a query that ServiceNow does not understand.
		list := slices.Clone(p.records)
		if p.noActive {
			for _, rec := range list {
				delete(rec, "active")
			}
		}
		out = append([]map[string]string{}, list...)
	case found == nil:
		w.WriteHeader(http.StatusNotFound)
		return
	case r.Method == http.MethodGet:
		all := object{}
		for name, v := range found {
			all[name] = object{"value": v, "display_value": v}
		}
		out = all
	case r.Method == http.MethodPatch:
		p.notes = append(p.notes, in["work_notes"])
		out = object{"sys_id": found["sys_id"]}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(object{"result": out})
}

func TestServiceNow(t *testing.T) {
	p := playSnow(t)
	s := p.open(t)
	if text, err := s.Check(t.Context()); err != nil || !strings.HasPrefix(text, "FlawForge ") || len(p.records) != 0 {
		t.Fatal(text, err)
	}
	x := sample()
	made, err := s.Create(t.Context(), x)
	if err != nil || made.Number != "INC0000001" || !strings.HasPrefix(*made.URL, p.URL+"/nav_to.do?uri=incident.do") {
		t.Fatal(made, err)
	}
	if p.records[0]["correlation_id"] != x.ID || !strings.Contains(p.records[0]["description"], "web-1") {
		t.Error(p.records[0])
	}
	if found, err := s.Find(t.Context(), x.ID, time.Now()); err != nil || found == nil || found.Ref != made.Ref {
		t.Error("find", found, err)
	}
	if found, err := s.Find(t.Context(), "another", time.Now()); err != nil || found != nil {
		t.Error("found another one", found, err)
	}
	known := func() int {
		t.Helper()
		list, err := s.Known(t.Context(), x.Key)
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	if known() != 1 {
		t.Error("not known")
	}
	p.records[0]["sys_created_by"] = "somebody"
	if known() != 0 {
		t.Error("copied by somebody")
	}
	p.records[0]["sys_created_by"] = "bot"
	if is, err := s.State(t.Context(), made.Ref); err != nil || !is.Open || is.Word != "New" {
		t.Error(is, err)
	}
	if err := s.Comment(t.Context(), made.Ref, &Fixed{3, 2, "https://ff.example.org/tickets"}); err != nil || len(p.notes) != 1 {
		t.Error(err)
	}
	p.records[0]["active"] = "false"
	if is, err := s.State(t.Context(), made.Ref); err != nil || is.Open || known() != 0 {
		t.Error(is, err)
	}
	p.noActive = true
	if _, err := s.Check(t.Context()); err == nil {
		t.Error("a table that does not say what is closed")
	}
	if is, err := s.State(t.Context(), made.Ref); err == nil {
		t.Error("unknown is not closed or open:", is)
	}
	if _, err := s.Known(t.Context(), x.Key); err == nil {
		t.Error("unknown is not none")
	}
	p.noActive = false
	for _, ref := range []string{strings.Repeat("a", 32), "../x"} {
		if _, err := s.State(t.Context(), ref); err != ErrGone {
			t.Error(ref, err)
		}
	}
}

func TestServiceNowSeesNothing(t *testing.T) {
	if is, err := playSnow(t).open(t).State(t.Context(), strings.Repeat("a", 32)); err == nil || err == ErrGone {
		t.Error("nobody knows whether it is gone:", is, err)
	}
}

func TestServiceNowHostileText(t *testing.T) {
	markup := regexp.MustCompile(`(?i)\[\s*/?\s*code\s*\]|@\[`)
	for _, evil := range append(slices.Clone(hostile), `[code]<script>alert(1)</script>[/code]`, `[CODE]<img src=x>[/Code]`, `@[00000000000000000000000000000000:user]`, `[[code]code]`) {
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
	big := sample()
	big.Details.Info, big.Details.Note = strings.Repeat("word ", 20000), strings.Repeat("ü", 6000)
	text := description(big)
	if units(text) > mostSnowText || !strings.HasSuffix(text, big.Link+"\n"+mark(big.ID)+" "+big.Key) {
		t.Error(units(text), text[max(len(text)-200, 0):])
	}
}
