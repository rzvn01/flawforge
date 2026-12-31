package connect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// falconWeb plays the sign-in and Spotlight as the libraries of CrowdStrike describe them.
type falconWeb struct {
	*httptest.Server
	t              *testing.T
	rows           []object
	stuck, partial bool
	token          string
	busy           int
	bad            *trouble
}

func newFalconWeb(t *testing.T) *falconWeb {
	row := func(aid, host, status, cve string) object {
		return object{"aid": aid, "status": status, "updated_timestamp": "2026-12-20T10:00:00Z", "cve": object{"id": cve, "base_score": 7.5, "severity": "HIGH"},
			"host_info": object{"hostname": host, "os_version": "Windows 11"}, "apps": []object{{"product_name_version": "Tool 1.0"}}}
	}
	f := &falconWeb{t: t, token: "token-INNER", rows: []object{row("a1", "pc-1", "open", "CVE-2026-0001"), row("a2", "pc-2", "reopen", "CVE-2026-0001"), row("a1", "pc-1", "open", "CVE-2026-0002"), row("a3", "pc-3", "closed", "CVE-2026-0003")}}
	f.Server = httptest.NewTLSServer(f)
	before := falconHosts
	falconHosts = append(slices.Clone(before), strings.TrimPrefix(f.URL, "https://"))
	t.Cleanup(func() { f.Close(); falconHosts = before })
	return f
}

func (f *falconWeb) open(secret string) *falcon {
	x := opened(f.t, crowdstrikeKind, f.Server, "client-1", secret, nil).(*falcon)
	x.sign.pause = x.web.pause
	return x
}

func (x *falcon) client() *Web { return x.web }

func (f *falconWeb) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if f.bad.meets(w, r) {
		return
	}
	if r.URL.Path == "/oauth2/token" {
		ok(f.t, r.ParseForm())
		if r.Method != "POST" || r.URL.RawQuery != "" || r.PostForm.Get("client_id") != "client-1" || r.PostForm.Get("client_secret") != "secret-of-the-test" {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(201)
		fmt.Fprintf(w, `{"access_token":%q,"token_type":"bearer","expires_in":1799}`, f.token)
		return
	}
	q := r.URL.Query()
	switch {
	case r.Method != "GET" || r.Header.Get("Authorization") != "Bearer "+f.token:
		w.WriteHeader(401)
		return
	case r.URL.Path != falconList || q.Get("filter") == "":
		w.WriteHeader(400)
		return
	case f.busy > 0:
		f.busy--
		w.Header().Set("X-RateLimit-RetryAfter", strconv.FormatInt(time.Now().Add(30*time.Second).Unix(), 10))
		w.WriteHeader(429)
		return
	}
	at, _ := strconv.Atoi(q.Get("after"))
	if f.stuck {
		at = 0
	}
	to := min(at+2, len(f.rows))
	after := ""
	if to < len(f.rows) {
		after = strconv.Itoa(to)
	}
	out := object{"meta": object{"pagination": object{"after": after, "total": len(f.rows)}}, "resources": f.rows[at:to], "errors": []object{}}
	if f.partial {
		out["errors"] = []object{{"code": 500, "message": "INNER TEXT"}}
	}
	json.NewEncoder(w).Encode(out)
}

func TestCrowdStrike(t *testing.T) {
	f := newFalconWeb(t)
	x, ctx := f.open("secret-of-the-test"), context.Background()
	list, err := x.List(ctx, "")
	ok(t, err)
	if len(list.Units) != 2 || list.Units[0].Name != "pc-1" || list.Units[1].Name != "pc-2" {
		t.Fatal(list.Units)
	}
	got, err := x.Get(ctx, &list.Units[0])
	ok(t, err)
	r := got[0]
	if r.Scanner != "crowdstrike" || len(r.Findings) != 2 || r.Findings[0].Package != "Tool 1.0" || r.Findings[0].Fixed != "" || r.Partial == "" {
		t.Fatalf("%+v", r)
	}
	// A host without anything open is not gone.
	if _, err := x.Get(ctx, &Unit{Key: "a3"}); !errors.Is(err, ErrLater) {
		t.Fatal(err)
	}
}

func TestCrowdStrikeTrouble(t *testing.T) {
	f := newFalconWeb(t)
	x, ctx := f.open("secret-of-the-test"), context.Background()
	waited := time.Duration(0)
	x.web.pause = func(_ context.Context, d time.Duration) error { waited += d; return nil }
	f.busy = 1
	_, err := x.List(ctx, "")
	ok(t, err)
	if waited < 20*time.Second || waited > 31*time.Second {
		t.Fatal(waited)
	}
	for _, spoil := range []func(){func() { f.stuck = true }, func() { f.partial = true }, func() { f.bad = &trouble{status: 500, times: 9, path: "spotlight"} }} {
		f.stuck, f.partial, f.bad = false, false, nil
		spoil()
		if list, err := x.List(ctx, ""); err == nil || list != nil || strings.Contains(err.Error(), "INNER") {
			t.Fatal(list, err)
		}
	}
	f.stuck, f.partial, f.bad = false, false, nil
	if _, err := f.open("another").Check(ctx); err == nil || !strings.Contains(err.Error(), "sign in (401)") || strings.Contains(err.Error(), "another") {
		t.Fatal(err)
	}
	// The secret goes to CrowdStrike only.
	if _, wrong := build(crowdstrikeKind, Values{"name": []byte(`"A"`), "address": []byte(`"https://api.example.org"`), "username": []byte(`"c"`)}, nil); len(wrong) == 0 {
		t.Fatal("another address")
	}
}
