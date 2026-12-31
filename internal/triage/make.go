package triage

import (
	"maps"
	"slices"
	"time"
)

// Finding is one CVE on one host, for inventories written by hand.
type Finding struct{ Host, Level, Score, Day int }

// Make builds a small inventory.
func Make(hosts []Host, findings map[string][]Finding) *Inventory {
	inv := &Inventory{Hosts: hosts, First: []uint32{0}, Updated: time.Now()}
	for _, id := range slices.Sorted(maps.Keys(findings)) {
		for _, f := range findings[id] {
			inv.On, inv.Code, inv.Seen = append(inv.On, uint32(f.Host)), append(inv.Code, uint16(f.Level*128+f.Score+1)), append(inv.Seen, uint16(f.Day))
		}
		inv.Eval = append(inv.Eval, make([]uint8, len(findings[id]))...)
		for range findings[id] {
			inv.Own = append(inv.Own, only)
		}
		inv.CVEs = append(inv.CVEs, CVE{ID: id, Pkg: "package"})
		inv.First = append(inv.First, uint32(len(inv.On)))
	}
	inv.index()
	return inv
}
