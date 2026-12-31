package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCertificates(t *testing.T) {
	asked := 0
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if r.URL.Path == "/away" {
			http.Redirect(w, r, "/", http.StatusFound)
		}
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	raw := server.Certificate().Raw
	sum := sha256.Sum256(raw)
	pin := strings.ToUpper(hex.EncodeToString(sum[:]))
	file := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	client := func(ca string) *http.Client {
		c, err := NewClient(ca)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for name, x := range map[string]struct {
		client *http.Client
		path   string
		good   bool
	}{
		"unknown":        {client(""), "/", false},
		"CA file":        {client(file), "/", true},
		"pin":            {NewPinnedClient(pin[:2] + ":" + pin[2:]), "/", true},
		"another pin":    {NewPinnedClient(strings.Repeat("0", 64)), "/", false},
		"followed":       {client(file), "/away", true},
		"never followed": {strict(client(file)), "/away", false},
	} {
		before := asked
		res, err := x.client.Get(server.URL + x.path)
		if err == nil {
			res.Body.Close()
		}
		if (err == nil && res.StatusCode == http.StatusOK) != x.good {
			t.Errorf("%s: %v", name, err)
		}
		if name == "another pin" && asked != before {
			t.Error("something was sent to a server with the wrong certificate")
		}
	}
	// What a refused redirect leads to is not for the log.
	w, err := NewWazuh(WazuhConfig{URL: server.URL, User: "u", Password: "p"}, Tools{Client: client(file)})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.send(t.Context(), http.MethodGet, "/away", nil, nil, time.Minute); err == nil || strings.Contains(err.Error(), "://") || !strings.Contains(err.Error(), "302") {
		t.Error(err)
	}
	os.WriteFile(file, []byte("nothing"), 0o600)
	if _, err := NewClient(file); err == nil {
		t.Error("accepted a file without certificates")
	}
}
