package connect

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// kubernetes plays the API server, as strict as the real one: a list needs the right to list, has pages when it is
// asked for them, and forgets where a list began.
type kubernetes struct {
	*httptest.Server
	mu        sync.Mutex
	version   int
	reports   map[string]map[string]any // by namespace/name
	token     string
	readable  func(namespace, verb string) bool
	noCRD     bool
	expire    int // how many continue tokens are too old
	tokens    map[string][]string
	asked     []string
	wrapped   int // answers 403 as a firewall does
	unhealthy int // answers 429
}

func newKubernetes(t *testing.T) *kubernetes {
	k := &kubernetes{version: 100, reports: map[string]map[string]any{}, token: "right", readable: func(string, string) bool { return true }, tokens: map[string][]string{}}
	k.Server = httptest.NewTLSServer(k)
	t.Cleanup(k.Close)
	return k
}

func (k *kubernetes) put(namespace, name, kind, workload, container, image string, cves ...string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.version++
	repository, tag, _ := strings.Cut(image, ":")
	found := []map[string]any{}
	for _, cve := range cves {
		found = append(found, map[string]any{"vulnerabilityID": cve, "resource": "openssl", "installedVersion": "1", "fixedVersion": "2", "severity": "HIGH", "score": 7.5, "title": "x", "links": []string{}, "target": ""})
	}
	key := namespace + "/" + name
	uid := "uid-" + key
	k.reports[key] = map[string]any{"apiVersion": "aquasecurity.github.io/v1alpha1", "kind": "VulnerabilityReport",
		"metadata": map[string]any{"namespace": namespace, "name": name, "uid": uid, "resourceVersion": strconv.Itoa(k.version), "labels": map[string]string{"trivy-operator.resource.kind": kind, "trivy-operator.resource.name": workload, "trivy-operator.resource.namespace": namespace, "trivy-operator.container.name": container}},
		"report": map[string]any{"artifact": map[string]string{"repository": repository, "tag": tag, "digest": "sha256:" + image}, "registry": map[string]string{"server": "registry.example.org"}, "os": map[string]string{"family": "debian", "name": "12"},
			"scanner": map[string]string{"name": "Trivy", "version": "0.70.0"}, "updateTimestamp": time.Now().UTC().Format(time.RFC3339), "vulnerabilities": found}}
}

func status(w http.ResponseWriter, code int, reason, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "apiVersion": "v1", "metadata": map[string]any{}, "status": "Failure", "message": message, "reason": reason, "code": code})
}

func (k *kubernetes) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.asked = append(k.asked, r.Method+" "+r.URL.Path)
	if k.unhealthy > 0 {
		k.unhealthy--
		w.Header().Set("Retry-After", "1")
		status(w, 429, "TooManyRequests", "INNER TEXT")
		return
	}
	if k.wrapped > 0 {
		k.wrapped--
		w.WriteHeader(403)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+k.token {
		status(w, 401, "Unauthorized", "INNER TEXT")
		return
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/apis/aquasecurity.github.io/v1alpha1/")
	if !ok || r.Method != "GET" || k.noCRD {
		status(w, 404, "NotFound", "INNER TEXT")
		return
	}
	parts := strings.Split(path, "/")
	namespace, name := "", ""
	switch {
	case len(parts) == 1 && parts[0] == "vulnerabilityreports":
	case len(parts) >= 3 && parts[0] == "namespaces" && parts[2] == "vulnerabilityreports" && len(parts) < 5:
		if namespace = parts[1]; len(parts) == 4 {
			name = parts[3]
		}
	default:
		status(w, 404, "NotFound", "INNER TEXT")
		return
	}
	verb := "list"
	if name != "" {
		verb = "get"
	}
	if !k.readable(namespace, verb) {
		status(w, 403, "Forbidden", "INNER TEXT")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if name != "" {
		if x := k.reports[namespace+"/"+name]; x != nil {
			json.NewEncoder(w).Encode(x)
			return
		}
		status(w, 404, "NotFound", "INNER TEXT")
		return
	}
	if !strings.Contains(r.Header.Get("Accept"), "as=PartialObjectMetadataList") {
		status(w, 406, "NotAcceptable", "the test wants only the metadata")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	var keys []string
	if next := r.URL.Query().Get("continue"); next != "" {
		keys, ok = k.tokens[next]
		if delete(k.tokens, next); !ok || k.expire > 0 {
			k.expire--
			status(w, 410, "Expired", "INNER TEXT")
			return
		}
	} else {
		for _, key := range slices.Sorted(maps.Keys(k.reports)) {
			if namespace == "" || strings.HasPrefix(key, namespace+"/") {
				keys = append(keys, key)
			}
		}
	}
	about := map[string]any{"resourceVersion": strconv.Itoa(k.version)}
	if limit > 0 && len(keys) > limit {
		token := base64.StdEncoding.EncodeToString([]byte(fmt.Sprint(len(k.asked), "+/=")))
		k.tokens[token] = keys[limit:]
		about["continue"], about["remainingItemCount"] = token, len(keys)-limit
		keys = keys[:limit]
	}
	items := []map[string]any{}
	for _, key := range keys {
		if x := k.reports[key]; x != nil {
			items = append(items, map[string]any{"apiVersion": "meta.k8s.io/v1", "kind": "PartialObjectMetadata", "metadata": x["metadata"]})
		}
	}
	json.NewEncoder(w).Encode(map[string]any{"kind": "PartialObjectMetadataList", "apiVersion": "meta.k8s.io/v1", "metadata": about, "items": items})
}

func (k *kubernetes) connector(t *testing.T, token string, namespaces ...string) *trivyOperator {
	t.Helper()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	ok(t, os.WriteFile(ca, []byte(pemText(k.Server)), 0o600))
	file, _ := json.Marshal(ca)
	names, _ := json.Marshal(append([]string{}, namespaces...))
	list, problems := Load([]byte(`[{"name":"K","kind":"trivy-operator","address":"`+k.URL+`","proxy":"none","caFile":`+string(file)+`,"passwordEnv":"CONNECTION_K","namespaces":`+string(names)+`}]`), func(string) string { return token })
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	c, reason, _, _ := Use(list[0], nil, nil)
	if reason != nil {
		t.Fatal(reason)
	}
	tools, err := NewTools(c, nil, Allow{})
	ok(t, err)
	o, err := c.Kind.Open(c, tools)
	ok(t, err)
	return o.(*trivyOperator)
}

func TestTrivyOperator(t *testing.T) {
	k := newKubernetes(t)
	for i := range 1234 {
		k.put(fmt.Sprint("ns", i%3), fmt.Sprintf("replicaset-web%d-5d4f8bc9-c", i), "ReplicaSet", fmt.Sprintf("web%d-5d4f8bc9", i), "c", fmt.Sprintf("shop/web%d:1", i), "CVE-2026-0001")
	}
	o := k.connector(t, "right")
	text, err := o.Check(t.Context())
	if ok(t, err); text != "Works. The cluster has 1234 reports of the Trivy Operator." {
		t.Error(text)
	}
	k.asked, k.expire, k.unhealthy = nil, 2, 1
	list, err := o.List(t.Context(), "")
	ok(t, err)
	different := map[string]bool{}
	for _, u := range list.Units {
		different[u.Key] = true
	}
	if len(list.Units) != 1234 || len(different) != 1234 {
		t.Errorf("%d reports, %d different", len(list.Units), len(different))
	}
	// Busy once, then two lists that expired at the second page, then three pages.
	if len(k.asked) != 1+2+2+3 {
		t.Errorf("%d questions: %v", len(k.asked), k.asked)
	}
	u := list.Units[slices.IndexFunc(list.Units, func(u Unit) bool { return u.Key == "ns1/replicaset-web1-5d4f8bc9-c" })]
	if u.Place != "ns1/ReplicaSet/web1-5d4f8bc9/c" || u.Spot != "ns1/ReplicaSet/web1/c" {
		t.Errorf("%+v", u)
	}
	all, err := o.Get(t.Context(), &u)
	ok(t, err)
	if a := all[0].Asset; len(all) != 1 || a.Name != "registry.example.org/shop/web1:1" || a.ID != "sha256:shop/web1:1" || a.OS != "Debian 12" || len(all[0].Findings) != 1 {
		t.Errorf("%+v", all)
	}
	if _, err := o.Get(t.Context(), &Unit{Key: "ns1/other"}); err != ErrGone {
		t.Error(err)
	}
	k.expire = 100
	if _, err := o.List(t.Context(), ""); StatusOf(err) != 410 {
		t.Error("a list that never ends:", err)
	}
	k.expire = 0
	k.reports["ns1/x"] = map[string]any{"kind": "VulnerabilityReport", "metadata": map[string]any{"name": "x"}, "report": "odd"}
	damaged := new(report.Error)
	if _, err := o.Get(t.Context(), &Unit{Key: "ns1/x"}); !errors.As(err, &damaged) {
		t.Error(err)
	}
}

func TestTrivyOperatorRefuses(t *testing.T) {
	k := newKubernetes(t)
	k.put("a", "one", "Pod", "p", "c", "x:1")
	k.put("b", "one", "Pod", "p", "c", "x:1")
	fails := func(what string, o *trivyOperator, want string) {
		t.Helper()
		_, err := o.List(t.Context(), "")
		_, checked := o.Check(t.Context())
		for _, err := range []error{err, checked} {
			p := new(Problem)
			if !errors.As(err, &p) || !strings.Contains(p.Text, want) || strings.Contains(err.Error()+p.Do, "INNER") || strings.Contains(err.Error(), "wrong-token") {
				t.Errorf("%s: %v", what, err)
			}
		}
	}
	fails("wrong token", k.connector(t, "wrong-token"), "refused the token")
	k.wrapped = 2
	fails("a firewall", k.connector(t, "right"), "in front of")
	k.readable = func(namespace, _ string) bool { return namespace == "a" }
	fails("no right for all", k.connector(t, "right"), "may not read")
	fails("no right for these", k.connector(t, "right", "b", "c"), "may not read")
	list, err := k.connector(t, "right", "a", "b").List(t.Context(), "")
	ok(t, err)
	if len(list.Units) != 1 || len(list.Unread) != 1 || list.Unread["b"] == nil {
		t.Errorf("%+v", list)
	}
	k.readable = func(string, string) bool { return true }
	k.noCRD = true
	fails("no Trivy Operator", k.connector(t, "right"), "does not know reports")
	k.noCRD = false
	k.Close()
	fails("nobody there", k.connector(t, "right"), "refuses the connection")
}

// In the own cluster, address, CA and token come from the pod. The token is read again for every question.
func TestOwnCluster(t *testing.T) {
	list, problems := Load([]byte(`[{"name":"Here","kind":"trivy-operator"}]`), nil)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	c, reason, _, _ := Use(list[0], nil, nil)
	if reason != nil {
		t.Fatal(reason)
	}
	open := func() (Connector, error) {
		tools, err := NewTools(c, nil, Allow{})
		ok(t, err)
		return c.Kind.Open(c, tools)
	}
	was := serviceAccount
	defer func() { serviceAccount = was }()
	serviceAccount = t.TempDir()
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if _, err := open(); err == nil || !strings.Contains(err.Error(), "does not run in Kubernetes") {
		t.Error(err)
	}
	k := newKubernetes(t)
	host, port, _ := strings.Cut(strings.TrimPrefix(k.URL, "https://"), ":")
	t.Setenv("KUBERNETES_SERVICE_HOST", host)
	t.Setenv("KUBERNETES_SERVICE_PORT", port)
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1") // is not for the own cluster
	if _, err := open(); err == nil || !strings.Contains(err.Error(), "have no token") {
		t.Error(err)
	}
	ok(t, os.WriteFile(serviceAccount+"/ca.crt", []byte(pemText(k.Server)), 0o600))
	ok(t, os.WriteFile(serviceAccount+"/token", []byte("right\n"), 0o600))
	o, err := open()
	ok(t, err)
	if text, err := o.Check(t.Context()); err != nil || !strings.Contains(text, "no reports yet") {
		t.Error(text, err)
	}
	k.token = "renewed"
	ok(t, os.WriteFile(serviceAccount+"/token", []byte("renewed"), 0o600))
	if _, err := o.List(t.Context(), ""); err != nil {
		t.Error(err)
	}
}

// A real Kubernetes API: TEST_KUBERNETES is its address and TEST_KUBERNETES_DIR a folder with ca.crt, reader.token (may
// read everything), one.token (only the namespace shop) and a file sa.pub that is no token.
func TestRealKubernetes(t *testing.T) {
	address, dir := os.Getenv("TEST_KUBERNETES"), os.Getenv("TEST_KUBERNETES_DIR")
	if address == "" {
		t.Skip("TEST_KUBERNETES is not set")
	}
	open := func(token string, namespaces ...string) Connector {
		names, _ := json.Marshal(append([]string{}, namespaces...))
		list, problems := Load([]byte(`[{"name":"K","kind":"trivy-operator","address":"`+address+`","proxy":"none","caFile":"`+dir+`/ca.crt","passwordFile":"`+dir+"/"+token+`","namespaces":`+string(names)+`}]`), nil)
		if len(problems) > 0 {
			t.Fatal(problems)
		}
		c, _, _, _ := Use(list[0], nil, nil)
		tools, err := NewTools(c, nil, Allow{})
		ok(t, err)
		o, err := c.Kind.Open(c, tools)
		ok(t, err)
		return o
	}
	for _, x := range []struct {
		token      string
		namespaces []string
	}{{"reader.token", nil}, {"one.token", nil}, {"one.token", []string{"shop"}}, {"one.token", []string{"shop", "ops"}}, {"sa.pub", nil}, {"reader.token", []string{"nothing"}}} {
		o := open(x.token, x.namespaces...)
		text, err := o.Check(t.Context())
		t.Logf("%s %v: check %q %v", x.token, x.namespaces, text, err)
		began := time.Now()
		list, err := o.List(t.Context(), "")
		if err != nil {
			t.Logf("    list: %v", err)
			continue
		}
		t.Logf("    list: %d units in %v, unread %v", len(list.Units), time.Since(began).Round(time.Millisecond), list.Unread)
		if len(list.Units) == 0 {
			continue
		}
		began = time.Now()
		for i := range list.Units[:min(100, len(list.Units))] {
			all, err := o.Get(t.Context(), &list.Units[i])
			if ok(t, err); i == 0 {
				t.Logf("    %+v: %s %s with %d findings", list.Units[0], all[0].Asset.Name, all[0].Asset.OS, len(all[0].Findings))
			}
		}
		t.Logf("    100 reports in %v", time.Since(began).Round(time.Millisecond))
	}
	// A continue token that is too old: the cluster of the test forgets after half a minute.
	if os.Getenv("TEST_KUBERNETES_WAIT") != "" {
		o := open("reader.token").(*trivyOperator)
		page, err := o.page(t.Context(), "", 5, "", func(*kubeItem) error { return nil })
		ok(t, err)
		for range 8 {
			time.Sleep(15 * time.Second)
			if _, err = o.page(t.Context(), "", 5, page.Continue, func(*kubeItem) error { return nil }); err != nil {
				break
			}
		}
		t.Log("old token:", StatusOf(err), err)
	}
}
