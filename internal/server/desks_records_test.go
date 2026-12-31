package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// records plays one table of ServiceNow, as far as a ticket needs it.
type records struct {
	*httptest.Server
	mu  sync.Mutex
	all []map[string]string
}

func (x *records) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	in := map[string]string{}
	json.NewDecoder(r.Body).Decode(&in)
	x.mu.Lock()
	defer x.mu.Unlock()
	if user, pass, ok := r.BasicAuth(); !ok || user != "bot" || pass != labToken {
		w.WriteHeader(401)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/now/table/incident")
	var out any
	switch {
	case r.Method == "POST" && rest == "":
		in["sys_id"], in["number"] = fmt.Sprintf("%032x", len(x.all)+1), fmt.Sprintf("INC%07d", len(x.all)+1)
		in["sys_created_by"], in["active"], in["state"] = "bot", "true", "New"
		x.all = append(x.all, in)
		w.WriteHeader(201)
		out = in
	case rest == "":
		out = append([]map[string]string{}, x.all...)
	default:
		for _, one := range x.all {
			if "/"+one["sys_id"] == rest {
				shown := object{}
				for name, v := range one {
					shown[name] = object{"value": v, "display_value": v}
				}
				out = shown
			}
		}
		if out == nil {
			w.WriteHeader(404)
			return
		}
	}
	json.NewEncoder(w).Encode(object{"result": out})
}

// A record that ServiceNow has closed closes no finding.
func TestClosedRecordClosesNoFinding(t *testing.T) {
	x := &records{}
	x.Server = httptest.NewServer(x)
	t.Cleanup(x.Close)
	s, _ := withDesks(t, map[string][]string{"web": {"CVE-1"}, "db": {"CVE-1"}}, nil, object{"name": "Now", "kind": "servicenow", "address": x.URL, "allowHTTP": true, "passwordEnv": "TICKET_LAB", "username": "bot", "comment": true})
	me := &person{t: t}
	open := func() string {
		text, _ := json.Marshal([]any{me.v1(s, "GET /vulnerabilities/CVE-1/hosts", nil, 200)["items"], me.v1(s, "GET /remediation/changes", nil, 200)["items"], me.v1(s, "GET /decisions", nil, 200)["items"]})
		return lastSeen.ReplaceAllString(string(text), "") // it moves on by itself
	}
	before := open()
	me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "Patch"}, 201)
	x.mu.Lock()
	made := len(x.all)
	if made == 1 {
		x.all[0]["active"], x.all[0]["state"] = "false", "Closed"
	}
	x.mu.Unlock()
	equal(t, "records", made, 1)
	age(t, s)
	round(t, s)
	readNow(t, s, "two")
	equal(t, "closed", ticketsOf(me, s, "/tickets")[0]["state"], "closed")
	equal(t, "findings after it was closed", open(), before)
}
