package upgrade

import "testing"

// The demo keeps its data in a file of SQLite. Its made-up hosts are others in every version, so only what people did counts.
func TestDemoFile(t *testing.T) {
	each(t, func(t *testing.T, version string) {
		s := &site{t: t, demo: true, logs: t.TempDir()}
		s.env = map[string]string{"MODE": "demo", "DEMO_DB": s.logs + "/demo.sqlite", "DEMO_ADMIN": "1"}
		me := &person{t: t, name: "demo"}
		const about = "/api/v1/vulnerabilities/CVE-2021-44228/comments"
		count := func(p *program) map[string]float64 {
			t.Helper()
			sum := me.call(p, "GET", "/api/v1/summary", nil)
			return map[string]float64{"saved decisions": sum["revision"].(float64), "days of the history": float64(len(sum["history"].([]any))),
				"comments": me.call(p, "GET", about, nil)["total"].(float64), "views": me.call(p, "GET", "/api/v1/views", nil)["total"].(float64)}
		}
		p := s.start(version)
		s.people(p)
		first := count(p)
		p.stop()
		p = s.start(this)
		now := count(p)
		t.Logf("%s, ready after %v: %v", this, p.ready, now)
		for _, name := range sorted(first) {
			if now[name] < first[name] {
				t.Errorf("%s were %v and are %v", name, first[name], now[name])
			}
		}
		me.decide(p, object{"cve": "CVE-2024-6387", "scope": "all", "value": "*", "state": "duplicate", "owner": "g-ot", "reason": "After the update"})
		(&staff{ada: me, bob: me, rita: me}).comment(p, me, "CVE-2021-44228", "After the update")
		complains(p)
		p.stop()
	})
}
