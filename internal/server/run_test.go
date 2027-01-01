package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/testrace"
)

// output collects the log of a program that runs beside the test.
type output struct {
	mu  sync.Mutex
	all bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.all.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.all.String()
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	ok(t, err)
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

func environment(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

// A signal lets the open requests finish, and only then the program ends.
func TestRunAndStop(t *testing.T) {
	before := slog.Default()
	defer slog.SetDefault(before)
	port, log := freePort(t), &output{}
	env := map[string]string{"PORT": port, "DEMO_DB": ":memory:"}
	ctx, stop := context.WithCancelCause(t.Context())
	code := make(chan int, 1)
	go func() { code <- Run(ctx, environment(env), log) }()
	base := "http://127.0.0.1:" + port
	eventually(t, "the start", func() bool { return strings.Contains(log.String(), "FlawForge demo "+base) })

	// A second one on the same port says why it cannot start.
	second := &output{}
	if Run(t.Context(), environment(env), second) != 1 || !strings.Contains(second.String(), `"level":"fatal","msg":"Cannot listen on port `+port) {
		t.Error(second)
	}
	slog.SetDefault(newLogger(log))

	body, slow := io.Pipe()
	r, _ := http.NewRequest(http.MethodPost, base+"/api/v1/vulnerabilities/none/comments", body)
	r.Header.Set("Origin", base)
	r.Header.Set("Content-Type", "application/json")
	// The client sends the body when the server begins to read it, so the request is open for certain by then.
	r.Header.Set("Expect", "100-continue")
	patient := http.DefaultTransport.(*http.Transport).Clone()
	patient.ExpectContinueTimeout = time.Minute
	defer patient.CloseIdleConnections()
	answered := make(chan int, 1)
	go func() {
		res, err := patient.RoundTrip(r)
		if err != nil {
			answered <- 0
			return
		}
		res.Body.Close()
		answered <- res.StatusCode
	}()
	slow.Write([]byte(`{`))
	stop(errors.New("SIGTERM"))
	eventually(t, "the signal", func() bool { return strings.Contains(log.String(), `"msg":"Stopping","signal":"SIGTERM"`) })
	select {
	case <-code:
		t.Fatal("ended with an open request")
	case <-time.After(100 * time.Millisecond):
	}
	slow.Write([]byte(`"text":"late"}`))
	slow.Close()
	if got := <-answered; got != http.StatusNotFound { // there is no such CVE
		t.Errorf("the open request got %d", got)
	}
	if got := <-code; got != 0 || !strings.Contains(log.String(), `"msg":"Stopped"`) {
		t.Errorf("exit code %d: %s", got, log)
	}
}

func TestWrongSettingsStopTheStart(t *testing.T) {
	before := slog.Default()
	defer slog.SetDefault(before)
	log := &output{}
	if code := Run(t.Context(), environment(map[string]string{"MODE": "live"}), log); code != 1 {
		t.Errorf("exit code %d", code)
	}
	if lines := strings.Count(log.String(), "\n"); lines != 1 || !strings.Contains(log.String(), "PUBLIC_ORIGIN") || !strings.Contains(log.String(), "DATABASE_URL") {
		t.Error(log)
	}
}

// Questions, decisions and reads at the same time. The runtime stops the test when two of them use a map at once.
func TestAllAtOnce(t *testing.T) {
	_, host := open(t, map[string]string{"MODE": "demo", "DEMO_DB": ":memory:"})
	paths := []string{"summary", "vulnerabilities?state=needs-review", "vulnerabilities?state=open&q=ssl", "hosts", "packages", "checks", "teams", "teams/g-ot", "remediation?days=90", "vulnerabilities/CVE-2021-44228", "hosts/demo-1", "about", "exports/audit-trail.csv", "settings"}
	once := func(method, path, body string) (int, string) {
		r, _ := http.NewRequest(method, host.URL+v1+"/"+path, strings.NewReader(body))
		r.Header.Set("Origin", host.URL)
		r.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Error(err)
			return 0, ""
		}
		defer res.Body.Close()
		text, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(text)
	}
	// With the race detector on a small machine the one connection of the demo can be busy for longer than a person waits. Then
	// the answer is 503, and the same question works a little later. A change is made with the revision of that moment.
	send := func(method, path string, body func() string) (code int, text string) {
		for try := range 20 {
			busy := code == http.StatusServiceUnavailable
			code, text = once(method, path, body())
			if busy && strings.Contains(text, "Nothing changed") {
				return http.StatusOK, text // it was saved, and only the answer came too late
			}
			if code != http.StatusServiceUnavailable || !testrace.On {
				return code, text
			}
			time.Sleep(time.Duration(try+1) * 100 * time.Millisecond)
		}
		return code, text
	}
	nothing := func() string { return "" }
	var all sync.WaitGroup
	for n := range 6 {
		all.Go(func() {
			for i := range 40 {
				path := paths[(n*5+i)%len(paths)]
				if code, text := send("GET", path, nothing); code != http.StatusOK {
					t.Errorf("%s: %d %.200s", path, code, text)
				}
			}
		})
	}
	all.Go(func() {
		for range 12 {
			if code, text := send("POST", "sync", nothing); code != http.StatusAccepted {
				t.Errorf("sync: %d %.200s", code, text)
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	all.Go(func() {
		for i := range 10 {
			body := func() string {
				var now struct{ Revision int }
				for range 20 {
					if code, text := once("GET", "settings", ""); code == http.StatusOK && json.Unmarshal([]byte(text), &now) == nil {
						break
					}
				}
				return fmt.Sprintf(`{"revision":%d,"values":{"notice":"Notice %d"}}`, now.Revision, i)
			}
			if code, text := send("PATCH", "settings", body); code != http.StatusOK {
				t.Errorf("settings: %d %.200s", code, text)
			}
		}
	})
	all.Wait()
}

// A client that asks and never reads the answers is cut off.
func TestClientThatDoesNotReadIsCutOff(t *testing.T) {
	released := make(chan struct{})
	server := patientServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		defer close(released)
		for part := make([]byte, 1<<20); ; {
			if _, err := w.Write(part); err != nil {
				return
			}
		}
	}))
	if server.WriteTimeout == 0 || server.WriteTimeout > 15*time.Minute {
		t.Fatalf("the server waits %v for a client", server.WriteTimeout)
	}
	server.WriteTimeout = 200 * time.Millisecond
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	ok(t, err)
	go server.Serve(listener)
	defer server.Close()
	client, err := net.Dial("tcp4", listener.Addr().String())
	ok(t, err)
	defer client.Close()
	io.WriteString(client, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	select {
	case <-released:
	case <-time.After(10 * time.Second):
		t.Error("the answer is still in memory")
	}
}
