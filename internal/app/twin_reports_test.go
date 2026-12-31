package app

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Assets of two teams from reports only: the part of team A against an inventory in which the others never were, down to the last
// answer.
func TestPartOfReportsIsTheTwin(t *testing.T) {
	bad := 0
	for seed := range uint64(300) {
		r := rand.New(rand.NewPCG(seed, 99))
		all, own := &triage.Reports{Scanners: []string{triage.Wazuh, "A", "B"}, Former: map[string]string{}}, &triage.Reports{Scanners: []string{triage.Wazuh, "A", "B"}, Former: map[string]string{}}
		all.Updated = time.Unix(1.8e9, 0)
		own.Updated = all.Updated
		for i := range 2 + r.IntN(8) {
			mine := i%2 == 0
			kind := pick(r, "", "image", "app")
			h := triage.Host{ID: fmt.Sprint(kind, ":", i), Name: fmt.Sprint(map[bool]string{true: "a-", false: "b-"}[mine], i), Kind: kind, Group: pick(r, "g", "k"), OS: pick(r, "Ubuntu 22.04", "Alpine 3.20", "Debian 12")}
			p := triage.Place{Host: h}
			if i == 0 {
				p.Host.Kind, p.Host.ID = "image", "image:0"
			}
			for bit := uint8(2); bit <= 4; bit *= 2 {
				if r.IntN(3) == 0 && (bit == 2 || p.Host.By != 0) {
					continue
				}
				p.Host.By |= bit
				s := triage.Sheet{Bit: bit, Family: triage.OSFamily(h.OS)}
				hits := r.IntN(8)
				if i == 0 {
					hits = 8 // which of the own packages stands for a CVE depends on the first report, so that is the same in both
				}
				for k := range hits {
					cve, pkg := r.IntN(8), pick(r, "aa", "bb", "cc", "dd", "")
					if i == 0 {
						cve, pkg = k, "aa"
					}
					fix := ""
					if (cve+len(pkg)+int(seed))%3 > 0 && pkg != "" {
						fix = fmt.Sprintf("2.%d", cve+int(pkg[0]))
					}
					f := triage.Flaw{CVE: fmt.Sprintf("CVE-2027-%04d", cve), Pkg: pkg, Installed: "1.0", Fixed: fix}
					s.Hits = append(s.Hits, triage.Hit{Flaw: uint32(len(all.Flaws)), Code: uint16(r.IntN(5)*128 + 30), Seen: uint16(20000 + r.IntN(300))})
					all.Flaws = append(all.Flaws, f)
				}
				p.Sheets = append(p.Sheets, s)
			}
			if p.Host.By == 0 {
				p.Host.By = 2
				p.Sheets = []triage.Sheet{{Bit: 2, Family: triage.OSFamily(h.OS)}}
			}
			all.Places = append(all.Places, p)
			if mine {
				own.Places = append(own.Places, p)
			}
		}
		own.Flaws = all.Flaws
		settings := config.Standard()
		settings.Owners, settings.HostOwners = map[string]string{"a": "A", "b": "B"}, []triage.TeamRule{{Match: "a-*", Team: "a"}, {Match: "*", Team: "b"}}
		now := func() time.Time { return time.Unix(1.8e9, 0) }
		made := func(in *triage.Reports) *World {
			w := NewWorld(triage.Join(nil, in), nil, &settings, nil, nil, 7, 7, now)
			cut, from := w.Inv.Part(w.HostsOf([]string{"a"}))
			p, err := w.Part([]string{"a"}, cut, from)
			if err != nil {
				t.Fatal(err)
			}
			return p
		}
		a, b := made(all), made(own)
		me := &User{Groups: []string{"a"}}
		look := func(w *World) map[string]string {
			out := map[string]string{}
			put := func(k string, v any, err error) {
				x, _ := json.Marshal(v)
				out[k] = fmt.Sprint(string(x), err)
			}
			put("figures", w.Figures(me), nil)
			for _, q := range []string{"", "kind=packages", "kind=assets", "source=A", "source=B", "pkg=aa", "pkg=bb", "fix=yes", "asset=image", "kind=packages&source=B", "kind=packages&asset=image", "q=cc"} {
				v, _ := url.ParseQuery(q)
				l, err := w.List(v, me, false)
				put("list "+q, l, err)
			}
			for _, q := range []string{"", "asset=image", "asset=app"} {
				v, _ := url.ParseQuery(q)
				l, err := w.Plan(v)
				put("plan "+q, l, err)
				tab, err := w.PlanTable(v)
				put("plantable "+q, tab, err)
			}
			for i := range 8 {
				d, err := w.Detail(fmt.Sprintf("CVE-2027-%04d", i))
				put(fmt.Sprint("cve ", i), d, err)
			}
			for _, h := range w.Inv.Hosts {
				d, err := w.HostPage(h.ID)
				put("host "+h.ID, d, err)
			}
			return out
		}
		x, y := look(a), look(b)
		for k := range y {
			if x[k] != y[k] {
				if bad++; bad < 8 {
					n := 0
					for n < min(len(x[k]), len(y[k])) && x[k][n] == y[k][n] {
						n++
					}
					cut := func(s string) string { return strings.TrimSpace(s[max(0, n-200):min(len(s), n+120)]) }
					t.Errorf("seed %d %s\n others %s\n alone  %s", seed, k, cut(x[k]), cut(y[k]))
				}
			}
		}
	}
}
