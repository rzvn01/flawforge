package app

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Among is one of several Wazuh servers while its read is judged. That compares two reads of this server, and asks its lists
// about the findings that it reported. The other servers say where its hosts are shown, whether a finding is still open there,
// and what they know about a CVE, see triage.Inventory.Hearing. It is nil for a server alone.
type Among struct {
	key     string
	inv     *triage.Inventory // the next one of all servers
	waiting map[store.Pair]bool
	other   func(cve, own string) bool
}

// AmongServers returns the world for a read of one server. Next is the next inventory of all servers.
func (w *World) AmongServers(ctx context.Context, db *store.Store, key string, next *triage.Inventory) (*World, error) {
	all, err := db.Pending(ctx)
	if err != nil {
		return nil, err
	}
	a := &Among{key: key, inv: next, waiting: map[store.Pair]bool{}, other: next.Elsewhere(all)}
	for i := range all {
		a.waiting[store.Pair{CVE: all[i].CVE, Host: all[i].Host}] = true
	}
	out := &World{Inv: w.Inv, Sum: w.Sum, Events: w.Events, Settings: w.Settings, Exploited: w.Exploited, Guard: w.Guard, Chance: w.Chance, Now: w.Now, StaleDays: w.StaleDays, ListNew: w.ListNew, rules: w.rules, among: a}
	out.rules.Important = maps.Clone(w.rules.Important)
	out.own, out.ruleOf, out.rules.Own = w.own, w.ruleOf, maps.Clone(w.rules.Own)
	if p := next.Server(key); p != nil {
		for n := range p.Inv.Hosts {
			if own := p.Inv.Hosts[n].ID; w.rules.Own[next.HostOf(own)] != nil {
				out.rules.Own[own] = w.rules.Own[next.HostOf(own)]
			}
			if own := p.Inv.Hosts[n].ID; w.rules.Important[next.HostOf(own)] {
				out.rules.Important[own] = true
			}
		}
	}
	return out, nil
}

// shown is the host under which people know one of this server.
func (a *Among) shown(own string) string {
	if a == nil {
		return own
	}
	return a.inv.HostOf(own)
}

// has tells whether another server has a finding on the same machine, too.
func (a *Among) has(cve, own string) bool { return a != nil && a.other(cve, own) }

func (a *Among) waits(cve, own string) bool { return a.waiting[store.Pair{CVE: cve, Host: own}] }

// Own is the ID that a host has at this server, or nothing when it does not know it.
func (a *Among) Own(host string) string {
	for _, own := range a.inv.OwnHosts(host) {
		if triage.ServerOf(own) == a.key {
			return own
		}
	}
	return ""
}

// pending returns the findings that wait for a list of this server.
func (w *World) pending(ctx context.Context, db *store.Store) ([]triage.Pending, error) {
	all, err := db.Pending(ctx)
	if err != nil || w.among == nil {
		return all, err
	}
	return slices.DeleteFunc(all, func(p triage.Pending) bool { return triage.ServerOf(p.Host) != w.among.key }), nil
}

// reported tells whether the report of another scanner or another server has a finding.
func (w *World) reported(byReport func(cve, host string) bool, cve, own string) bool {
	return byReport(cve, w.among.shown(own)) || w.among.has(cve, own)
}

// FollowMachines keeps findings open whose agent left its server while the machine goes on at another one. Before and next are
// the inventories of all servers, and key is the server that was read.
func FollowMachines(ctx context.Context, db *store.Store, before, next *triage.Inventory, key string, now time.Time) error {
	gone, on := next.Left(before, key)
	all, err := db.Pending(ctx)
	if err != nil {
		return err
	}
	if len(gone) > 0 {
		at := make(map[store.Pair]int, len(all))
		for i := range all {
			at[store.Pair{CVE: all[i].CVE, Host: all[i].Host}] = i
		}
		for _, p := range lost(before.Server(key).Inv, next.Server(key).Inv, gone) {
			p.Noted, p.On = now, on[p.Host]
			if k, ok := at[store.Pair{CVE: p.CVE, Host: p.Host}]; ok { // a more severe one waits already
				p.Joined(&all[k])
				p.On = on[p.Host]
				all[k] = p
				continue
			}
			all = append(all, p)
		}
	}
	changed, dropped := next.Orphans(all, before, now)
	if err := db.DropPending(ctx, dropped); err != nil {
		return err
	}
	return db.AddPending(ctx, changed)
}
