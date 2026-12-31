package upgrade

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// A new replica starts again and again while another one works: people write, and Wazuh is read. The start may not end the
// work of the other one, and may not lose any of it.
func TestStartsBesideWork(t *testing.T) {
	each(t, func(t *testing.T, version string) {
		for _, working := range []string{version, this} {
			t.Run("beside "+working, func(t *testing.T) {
				s := newSite(t)
				all := madeBy(s, version)
				if working == this {
					s.start(this).stop() // so that the tables are those of this version
				}
				main := s.start(working)
				before := len(s.stored()["triage_comments"])

				var mu sync.Mutex
				var wait sync.WaitGroup
				done, saved, failed := make(chan struct{}), 0, []string{}
				for i, who := range []*person{all.ada, all.bob} {
					u := &person{t: t, name: who.name, cookie: who.cookie}
					wait.Add(1)
					go func() {
						defer wait.Done()
						for n := 0; ; n++ {
							select {
							case <-done:
								return
							case <-time.After(30 * time.Millisecond): // people do not write faster
							}
							status, got := u.do(main, "POST", "/api/v1/vulnerabilities/"+cve(1+n%20)+"/comments", "application/json", mustJSON(object{"text": fmt.Sprint("Number ", i, " ", n)}))
							mu.Lock()
							if status/100 == 2 {
								saved++
							} else if status != 429 {
								failed = append(failed, fmt.Sprintf("%d %.200s", status, got))
							}
							mu.Unlock()
						}
					}()
				}
				const rounds = 25
				for n := range rounds {
					s.ageReads() // both see that a read is due, so one of them stores what it read while others start
					var several []*program
					for k := range 3 {
						time.Sleep(time.Duration((n*7+k*31)%90) * time.Millisecond) // another moment each time
						several = append(several, s.launch(this))
					}
					for _, p := range several {
						if !p.waits(60 * time.Second) {
							t.Errorf("a new one does not get ready: %s", p.said())
						}
						errors, _ := p.complaints()
						says(t, true, "one that starts reports errors", errors)
					}
					for _, p := range several {
						p.stop()
					}
				}
				close(done)
				wait.Wait()
				errors, warnings := main.complaints()
				says(t, true, working+" reports errors while another one starts", errors)
				for _, w := range warnings {
					if strings.Contains(w, "deadlock") || strings.Contains(w, "40P01") {
						t.Errorf("%s warns: %.400s", working, w)
					}
				}
				says(t, true, "not saved while another one starts", failed)
				if after := len(s.stored()["triage_comments"]); after-before != saved {
					t.Errorf("%d comments were saved, and %d are there", saved, after-before)
				}
				t.Logf("%d comments were saved during %d starts", saved, 3*rounds)
				main.stop()
			})
		}
	})
}
