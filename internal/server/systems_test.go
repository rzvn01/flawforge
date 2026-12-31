package server

import (
	"fmt"
	"testing"

	"github.com/rzvn01/flawforge/internal/triage"
)

// The page of the operating systems has every host of the demo once, and its figures are those of the updates.
func TestAllSystemsOfTheDemo(t *testing.T) {
	s, me := demoServer(t), &person{t: t}
	for _, q := range []string{"", "&kind=image", "&team=g-ot", "&group=Workstations"} {
		plan := me.v1(s, "GET /plan?take=50&of=systems"+q, nil, 200)
		hosts, removed, unfixed, want, updates := 0.0, 0.0, 0.0, 0.0, 0
		for _, x := range plan["systems"].([]any) {
			r := x.(map[string]any)
			hosts, removed, unfixed = hosts+r["hosts"].(float64), removed+r["findings"].(float64), unfixed+r["unfixed"].(float64)
			t.Log(q, r["name"], r["edition"], r["version"], r["hosts"], r["toUpdate"], r["versions"], r["findings"], r["unfixed"], r["unchecked"])
		}
		for _, x := range plan["steps"].([]any) {
			want, updates = want+x.(map[string]any)["findings"].(float64), updates+1
		}
		equal(t, q+": hosts, and findings that updates remove", fmt.Sprint(hosts, removed-unfixed), fmt.Sprint(plan["hosts"], want))
		if q == "" && updates == 0 {
			t.Error("the demo has no update of a system")
		}
	}
}

// The first read of a new installation has the installed versions already.
func TestVersionsAreThereAfterTheFirstRead(t *testing.T) {
	s := onFile(t, liveSettings(t, newIndexer(t, map[string][]string{"web": {"CVE-1"}, "db": {}}), nil), ":memory:", "a")
	readNow(t, s, "0")
	got := ""
	inv := s.fresh().Inv
	for n := range inv.Hosts {
		inv.EachAffected(n, func(p triage.ProgramVersion) { got += inv.Hosts[n].Name + " " + p.Name + " " + p.Version + "; " })
		if inv.AwaitsVersions(n) {
			t.Error("nobody has asked for the versions of", inv.Hosts[n].Name)
		}
	}
	equal(t, "the versions", got, "web openssl 3.0.1; ")
}
