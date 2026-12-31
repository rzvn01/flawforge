package upgrade

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// try decides like decide does, but goes on when somebody else was faster. It is for several at the same time.
func (u *person) try(p *program, n int) (string, error) {
	in := object{"cve": cve(n), "scope": "all", "value": "*", "severity": "all", "owner": "g-ot", "state": "duplicate", "reason": "Side by side with " + p.version}
	var last string
	for range 40 {
		var got object
		delete(in, "fingerprint")
		status, data := u.do(p, "POST", "/api/v1/decisions/preview", "application/json", mustJSON(in))
		json.Unmarshal(data, &got)
		if status/100 == 2 {
			in["fingerprint"] = got["fingerprint"]
			if status, data = u.do(p, "POST", "/api/v1/decisions", "application/json", mustJSON(in)); status/100 == 2 {
				got = object{}
				json.Unmarshal(data, &got)
				return fmt.Sprint(got["id"]), nil
			}
		}
		last = fmt.Sprintf("%d %s", status, data)
		if status != 409 && status != 503 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	return "", fmt.Errorf("%s: %s: %s", p.version, cve(n), last)
}

// During an update both versions run on one database, and people reach the one or the other.
func TestSideBySide(t *testing.T) {
	each(t, func(t *testing.T, version string) {
		s := newSite(t)
		all := madeBy(s, version)
		old := s.start(version)
		first, had := all.ada.look(old), s.stored()
		all.settings(old, object{"approval": "off"})
		new := s.start(this)
		t.Logf("%s is ready beside %s after %v", this, version, new.ready)

		// Both write at the same time.
		var wait sync.WaitGroup
		var mu sync.Mutex
		saved, failed := map[string]string{}, []string{}
		for i, p := range []*program{old, new} {
			for k, who := range []*person{all.ada, all.bob} {
				u := &person{t: t, name: who.name, cookie: who.cookie}
				wait.Add(1)
				go func() {
					defer wait.Done()
					for n := range 2 {
						at := []int{5, 14, 15, 16, 25, 26, 27, 30}[4*i+2*k+n]
						id, err := u.try(p, at)
						mu.Lock()
						if err != nil {
							failed = append(failed, err.Error())
						} else {
							saved[id] = p.version
						}
						mu.Unlock()
						if n, got := u.do(p, "GET", "/api/v1/summary", "", nil); n != 200 {
							mu.Lock()
							failed = append(failed, fmt.Sprintf("%s: summary %d %s", p.version, n, got))
							mu.Unlock()
						}
					}
				}()
			}
		}
		wait.Wait()
		says(t, true, "not saved", failed)
		all.comment(old, all.bob, cve(1), "Beside the new one")
		all.comment(new, all.bob, cve(1), "Beside the old one")
		forOld, forNew := all.token(old, "by the old one", ""), all.token(new, "by the new one", "")
		for _, p := range []*program{old, new} {
			for _, x := range []string{forOld, forNew} {
				if n := status(&person{t: t, name: "token", bearer: x}, p, "/api/v1/summary"); n != 200 {
					t.Errorf("%s answers %d to a token made while both run", p.version, n)
				}
			}
		}

		// Wazuh goes on, one of them reads, and both show the same.
		waited := cve(23) + " " + hostID(0) // it was repaired before
		repaired := append(s.goesOn(this, 0), waited)
		read := func() {
			s.age()
			time.Sleep(25 * time.Second)
		}
		read()
		read()
		a, b := all.ada.look(old), all.ada.look(new)
		closed, other := a.against(b)
		says(t, false, "shown by the old one and not by the new one, or later", closed)
		says(t, false, "different on both", other)
		lost, _ := first.against(b, repaired...)
		says(t, true, "after both ran, closed or later without anybody", without(lost, saved))
		gone, _ := had.compare(s.stored())
		says(t, true, "after both ran, lost in the database", slices.DeleteFunc(gone, func(line string) bool { return strings.Contains(line, " "+waited+":") }))
		events := s.stored()["triage_events"]
		found := map[string]bool{}
		for _, row := range events {
			inside, _ := row["payload"].(object)
			found[fmt.Sprint(inside["id"])] = true
		}
		for id, by := range saved {
			if !found[id] {
				t.Errorf("a decision saved with %s is not there", by)
			}
		}
		errors, _ := old.complaints()
		says(t, true, version+" reports errors", errors)
		complains(new)
		old.stop()

		// The old one is gone, the new one goes on.
		read()
		c := all.ada.look(new)
		complains(new)
		new.stop()
		lost, _ = b.against(c)
		says(t, true, "alone again, closed or later without anybody", lost)
		s.nextDay(this).stop()
		new = s.nextDay(this)
		lost, _ = first.against(all.ada.look(new), repaired...)
		says(t, true, "alone again, closed or later since the start", without(lost, saved))
		complains(new)
		new.stop()
	})
}

// without leaves out what the decisions of this test closed.
func without(list []string, saved map[string]string) (out []string) {
	for _, line := range list {
		mine := false
		for _, n := range []int{5, 14, 15, 16, 25, 26, 27, 30} {
			mine = mine || len(line) > 13 && line[:13] == cve(n) && len(saved) > 0
		}
		if !mine {
			out = append(out, line)
		}
	}
	return
}
