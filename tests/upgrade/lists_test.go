package upgrade

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
)

// lengths are what a version remembers about the lists of programs, by agent. Nil when it does not remember any.
func (s *site) lengths() map[string]map[string]any {
	s.t.Helper()
	var data string
	if s.db.QueryRow(s.t.Context(), "SELECT data FROM triage_blobs WHERE name = 'programs:sizes' AND data IS NOT NULL").Scan(&data) != nil {
		return nil
	}
	packed, err := base64.StdEncoding.DecodeString(data)
	ok(s.t, err)
	plain, err := gzip.NewReader(bytes.NewReader(packed))
	ok(s.t, err)
	out, read := map[string]map[string]any{}, json.NewDecoder(plain)
	read.UseNumber() // some are too large for a float
	ok(s.t, read.Decode(&out))
	return out
}

// ageLengths makes them two days older, as age does with the rest. The last count stays, as if somebody had looked all the time.
func (s *site) ageLengths() {
	s.t.Helper()
	all := s.lengths()
	if all == nil {
		return
	}
	for _, one := range all {
		for _, at := range []string{"since", "fresh", "longSince", "absentSince", "absentFit"} {
			if n, _ := one[at].(json.Number); n != "" {
				when, _ := n.Int64()
				one[at] = when - int64(48*time.Hour/time.Second)
			}
		}
	}
	var packed bytes.Buffer
	zip := gzip.NewWriter(&packed)
	ok(s.t, json.NewEncoder(zip).Encode(all))
	ok(s.t, zip.Close())
	_, err := s.db.Exec(s.t.Context(), "UPDATE triage_blobs SET data = $1 WHERE name = 'programs:sizes'", base64.StdEncoding.EncodeToString(packed.Bytes()))
	ok(s.t, err)
}

// Wazuh can show a part of the programs of a host only, and lose its findings at the same time. That repairs nothing.
func TestShortListAfterTheUpdate(t *testing.T) {
	each(t, func(t *testing.T, version string) {
		s := newSite(t)
		type host struct{ id, name, what string }
		old := host{"100", "was-there", "a host from before the update, its list is short at the first read and whole a day later"}
		fresh := host{"101", "is-new", "a host that joins after the update, and its list gets short before the next count"}
		record := func(h host) wazuhtest.Record {
			return wazuhtest.Record{Agent: h.id, Name: h.name, OS: "Ubuntu 22.04", Package: "zz-app", CVE: "CVE-2026-2000", Severity: "High", Score: 7.5, Type: "deb", Detected: time.Now().AddDate(0, 0, -30)}
		}
		join := func(h host) {
			s.agent(wazuhtest.Agent{ID: h.id, Name: h.name, OS: "Ubuntu 22.04", Status: "active"})
			for n := range 20 { // the list is sorted by name, so that a part of it leaves zz-app out
				s.wazuh.SetProgram(h.id, fmt.Sprintf("part-%02d", n), "1")
				more := record(h)
				more.CVE, more.Package = fmt.Sprint("CVE-2026-", 3000+n), fmt.Sprintf("part-%02d", n)
				s.wazuh.Write(more, false)
			}
			s.wazuh.SetProgram(h.id, "zz-app", "1")
			s.wazuh.Write(record(h), false)
		}
		lose := func(h host) {
			r := record(h)
			s.wazuh.Delete(r.Key(), false)
			s.wazuh.CutPrograms(h.id, 5)
		}
		join(old)
		s.firstRead(version).stop()
		lose(old)
		s.nextDay(this).stop()
		s.wazuh.CutPrograms(old.id, 0) // when it stays short for longer than FIX_CONFIRM_HOURS, it is believed: a known limit
		join(fresh)
		s.nextDay(this).stop()
		lose(fresh)
		for range 2 {
			s.nextDay(this).stop()
		}
		s.wazuh.CutPrograms(fresh.id, 0)
		s.nextDay(this).stop()
		has := s.stored()
		for _, h := range []host{old, fresh} {
			key := "CVE-2026-2000 " + h.id + "@" + h.name
			state := "open"
			if has["triage_pending"][key] == nil {
				state = "gone"
			}
			for _, c := range has["triage_changes"] {
				if c["cve"] == "CVE-2026-2000" && c["host"] == h.id+"@"+h.name && c["kind"] != "reopened" {
					state = "fixed"
				}
			}
			t.Logf("%s: %s", h.what, state)
			if state != "open" {
				t.Errorf("%s is called %s and was never repaired", h.name, state)
			}
		}
	})
}
