package server

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	parser "github.com/rzvn01/flawforge/internal/report"
)

// While Wazuh is read, a connection asks for no report. It goes on by itself afterwards, and at some time in any case.
func TestAConnectionWaitsForWazuh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		on, of := withToys(t, "toy-images", 1, "East")
		s, east := on[0], of["East"]
		for _, name := range []string{"a", "b", "c"} {
			east.units[name] = &toyUnit{1, name, name, []parser.Report{imageReport(name+":1", "d", time.Now(), "CVE-1")}}
		}
		gets := func() int { east.mu.Lock(); defer east.mu.Unlock(); return east.gets }
		for what, end := range map[string]func(){
			"when the read is over": func() { s.reading.Store(false) },
			"a read without an end": func() { time.Sleep(waitsForWazuh) },
		} {
			before := gets()
			s.reading.Store(true)
			var got *fetched
			go func() { got = fetchNow(t, s, "East") }()
			time.Sleep(5 * time.Minute)
			synctest.Wait()
			equal(t, what+": meanwhile", gets()-before, 0)
			end()
			time.Sleep(time.Minute)
			synctest.Wait()
			if equal(t, what+": all of them", gets()-before, 3); got == nil || got.Failures != 0 {
				t.Errorf("%s: %+v", what, got)
			}
			s.reading.Store(false)
			for _, u := range east.units {
				u.version++
			}
		}
		equal(t, "images", len(s.reports.Load().All()), 3)
	})
}

// A read that begins when the reports are there already: they are taken over after it.
func TestABatchWaitsForWazuh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		on, of := withToys(t, "toy-images", 1, "East")
		s, east := on[0], of["East"]
		east.units["a"] = &toyUnit{1, "a", "a", []parser.Report{imageReport("a:1", "d", time.Now(), "CVE-1")}}
		east.then = func() { s.reading.Store(true) } // between the question and the batch
		go func() { fetchNow(t, s, "East") }()
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		equal(t, "meanwhile", fmt.Sprint(east.gets, len(s.reports.Load().All())), "1 0")
		s.reading.Store(false)
		time.Sleep(time.Minute)
		synctest.Wait()
		equal(t, "afterwards", s.openOn("a:1"), "[CVE-1]")
	})
}

// It does not hold up the end of the program.
func TestAConnectionThatWaitsStops(t *testing.T) {
	on, of := withToys(t, "toy-images", 1, "East")
	s := on[0]
	of["East"].units["a"] = &toyUnit{1, "a", "a", []parser.Report{imageReport("a:1", "d", time.Now(), "CVE-1")}}
	s.reading.Store(true)
	done := make(chan struct{})
	go func() { fetchNow(t, s, "East"); close(done) }()
	time.Sleep(50 * time.Millisecond)
	s.stop()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("it still waits")
	}
}
