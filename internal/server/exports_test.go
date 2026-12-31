package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// One file is made at a time, and one large one is sent at a time. Smaller ones go beside it.
func TestOneExportIsMadeAtATime(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "reader", "ben": "reader"})
	size := 0
	e := &entry{export: true, does: func(*Server, *call) (any, error) {
		return file{kind: csv, data: []byte(strings.Repeat("x", size))}, nil
	}}
	ask := func(who string, n int, wait time.Duration) int {
		size = n
		early, cancel := context.WithTimeout(t.Context(), wait)
		defer cancel()
		r := by[who].request("GET", "/api/v1/exports/hosts.csv", "", nil).WithContext(context.WithValue(early, idKey{}, "x"))
		w := httptest.NewRecorder()
		s.handle(&answer{ResponseWriter: w}, r, e)
		return w.Code
	}
	s.making <- struct{}{}
	equal(t, "while another one is made", ask("ana", 1, 100*time.Millisecond), http.StatusServiceUnavailable)
	<-s.making
	equal(t, "after it", ask("ana", 1, time.Minute), http.StatusOK)

	s.sending <- struct{}{}
	equal(t, "a small one beside a large one", ask("ben", 1<<20, time.Minute), http.StatusOK)
	equal(t, "a second large one", ask("ben", largeExport, 100*time.Millisecond), http.StatusServiceUnavailable)
	<-s.sending
	equal(t, "a large one after it", ask("ben", largeExport, time.Minute), http.StatusOK)
	equal(t, "nothing is left", len(s.making)+len(s.sending)+len(s.readers.in), 0)
}

// Whoever takes nothing loses a large file.
func TestAReaderThatStandsStill(t *testing.T) {
	defer func(d time.Duration) { largeStands = d }(largeStands)
	largeStands = 300 * time.Millisecond
	ended := make(chan struct{})
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(ended)
		(&answer{ResponseWriter: w}).send(file{kind: csv, data: make([]byte, 2*largeExport)}, http.StatusOK)
	}))
	defer web.Close()
	still, err := net.Dial("tcp", web.Listener.Addr().String())
	ok(t, err)
	defer still.Close()
	_, err = io.WriteString(still, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	ok(t, err)
	select {
	case <-ended:
	case <-time.After(20 * time.Second):
		t.Fatal("it waits for a reader that takes nothing")
	}
}

// Whoever is only slow gets it: the time begins anew with each piece that was taken. No network is in between, because
// how much it keeps on the way depends on the machine.
func TestASlowReader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &slowReader{ResponseRecorder: httptest.NewRecorder(), takes: largeStands - time.Second}
		began := time.Now()
		(&answer{ResponseWriter: w}).send(file{kind: csv, data: make([]byte, largeExport)}, http.StatusOK)
		if last := began.Add(mostSending); w.Body.Len() == largeExport || time.Now().After(last.Add(largeStands)) {
			t.Errorf("%d bytes in %v", w.Body.Len(), time.Since(began))
		}
		if w.Body.Len() < int(mostSending/largeStands)*32<<10 {
			t.Errorf("a slow reader got only %d bytes", w.Body.Len())
		}
		w = &slowReader{ResponseRecorder: httptest.NewRecorder(), takes: time.Second}
		(&answer{ResponseWriter: w}).send(file{kind: csv, data: make([]byte, largeExport)}, http.StatusOK)
		if w.Body.Len() != largeExport {
			t.Errorf("%d bytes for one who is fast enough", w.Body.Len())
		}
	})
}

// slowReader needs the same time for each piece. Like a connection, it refuses one when the deadline is over.
type slowReader struct {
	*httptest.ResponseRecorder
	takes time.Duration
	until time.Time
}

func (w *slowReader) SetWriteDeadline(until time.Time) error {
	w.until = until
	return nil
}

func (w *slowReader) Write(data []byte) (int, error) {
	time.Sleep(w.takes)
	if time.Now().After(w.until) {
		return 0, os.ErrDeadlineExceeded
	}
	return w.ResponseRecorder.Write(data)
}
