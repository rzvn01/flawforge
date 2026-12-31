package app

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// followNames goes on with a machine whose agent has another name now. For FlawForge that is another host, and what Wazuh
// does not report under the new name would leave with the earlier one, although Wazuh may only have lost the record: it
// writes all records of the agent again, which can take hours. So what the earlier name had and the new one does not have
// waits for its proof on the new one, with all that is known about it, as if the name had never changed. Decisions stay
// where they are: a host with another name is asked about again. It returns the findings to judge.
//
// The program can end before the inventory with the new name is in use, and the name can be the earlier one again after
// that. So what waited under the earlier name is only marked here, and dropped when the next read finds the new name in use.
func (w *World) followNames(ctx context.Context, db *store.Store, prev, next *triage.Inventory, pending []triage.Pending, now time.Time) ([]triage.Pending, error) {
	to := renamedHosts(prev, next)
	// A machine that another server knows too stays open there, see FollowMachines.
	if w.among != nil {
		maps.DeleteFunc(to, func(host, _ string) bool { return len(w.Inv.OwnHosts(w.Inv.HostOf(host))) > 1 })
	}
	type key = [2]string // CVE and host
	var drop, keep, marked, moved []triage.Pending
	all := map[key]bool{}
	for _, p := range pending {
		all[key{p.CVE, p.Host}] = true
	}
	for _, p := range pending {
		if p.MovedTo != "" {
			switch {
			case lives(prev, p.MovedTo) && !mayLive(prev, p.Host): // the new name is in use
				drop = append(drop, p)
				continue
			case mayLive(prev, p.Host) && !all[key{p.CVE, p.MovedTo}]: // it never was, but its fix is in the history already
				drop = append(drop, p)
				continue
			case mayLive(prev, p.Host): // it never was
				p.MovedTo = ""
				marked = append(marked, p)
			default:
				continue
			}
		}
		keep = append(keep, p)
	}
	waits := map[key]*triage.Pending{}
	for i := range keep {
		waits[key{keep[i].CVE, keep[i].Host}] = &keep[i]
	}
	at := map[key]int{} // in moved
	// move has a finding wait on the host that goes on. One that waits there already is the same finding. Nobody has asked about
	// one that went with this read, so it is not judged with it: otherwise its repair is written, and written again when the
	// program ends before the new name is in use.
	move := func(p triage.Pending, id string, went bool) {
		n := next.Host(id)
		h := &next.Hosts[n]
		p.Host, p.Name, p.Group, p.On, p.MovedTo = id, h.Name, h.Group, "", ""
		if p.Since = next.ReadAt(h); p.Since.IsZero() {
			p.Since = next.Updated
		}
		k := key{p.CVE, id}
		i, again := at[k]
		if again {
			p.Joined(&moved[i])
		} else if there := waits[k]; there != nil {
			p.Joined(there)
		}
		p.MovedTo = "" // joined with one that had moved before
		if went {
			p.Noted = now
		}
		if again {
			moved[i] = p
			return
		}
		at[k] = len(moved)
		moved = append(moved, p)
	}
	originals := map[key]bool{}
	for _, p := range keep {
		if id := to[p.Host]; id != "" {
			move(p, id, false)
			originals[key{p.CVE, p.Host}] = true
			p.MovedTo = id
			marked = append(marked, p)
		}
	}
	if len(to) > 0 {
		day, today := next.Updated.UTC().Format(time.DateOnly), int(next.Updated.Unix()/86400)
		had := map[key]bool{}
		of := func(inv *triage.Inventory) (list []triage.Change) {
			for i := range inv.CVEs {
				for p := inv.First[i]; p < inv.First[i+1]; p++ {
					h := &inv.Hosts[inv.On[p]]
					if k := (key{inv.CVEs[i].ID, h.ID}); to[h.ID] != "" && !had[k] {
						had[k] = true
						list = append(list, triage.Change{Day: day, CVE: inv.CVEs[i].ID, Host: h.ID, Name: h.Name, Group: h.Group, Severity: int(inv.Code[p] >> 7), Days: max(0, today-int(inv.Seen[p]))})
					}
				}
			}
			return list
		}
		// Records can have come under the earlier name with this very read, also with another rating. They are the newest.
		last := lost(next, next, of(next))
		for _, p := range append(last, lost(prev, next, of(prev))...) {
			id := to[p.Host]
			// What the new name reports is there, unless this is a more severe one from another package.
			if i := next.CVE(p.CVE); i >= 0 && next.Finding(i, next.Host(id)) >= 0 {
				there := p
				there.Host = id
				if !next.Outranked(&there) {
					continue
				}
			}
			move(p, id, true)
		}
	}
	if err := db.DropPending(ctx, drop); err != nil {
		return nil, err
	}
	if err := db.AddPending(ctx, append(marked, moved...)); err != nil {
		return nil, err
	}
	return append(slices.DeleteFunc(keep, func(p triage.Pending) bool {
		k := key{p.CVE, p.Host}
		_, replaced := at[k]
		return replaced || originals[k]
	}), moved...), nil
}

// lives tells whether an inventory has a host whose agent is there.
func lives(inv *triage.Inventory, host string) bool {
	n := inv.Host(host)
	if n < 0 {
		return false
	}
	a := inv.Hosts[n].Agent
	return a != nil && a.Status != "removed" && a.Status != "never_connected"
}

// mayLive is the same for a host of whose agent nothing is known, as before the first list of agents: that does not say that it
// is gone.
func mayLive(inv *triage.Inventory, host string) bool {
	n := inv.Host(host)
	return n >= 0 && inv.Hosts[n].Agent == nil || lives(inv, host)
}

// renamedHosts returns the hosts whose agent has another name with this read, and the host that it is now. It must surely
// be the same machine: the same agent of the same server, which the ID says, the same kind of system, and the same address
// when both are known. An ID that another machine gets later is not taken for a change of name: the earlier host has to
// leave with the same read with which the new one comes.
func renamedHosts(prev, next *triage.Inventory) map[string]string {
	came := map[string]*triage.Host{} // by the ID of the agent
	for n := range next.Hosts {
		h := &next.Hosts[n]
		if h.Kind == "" && lives(next, h.ID) && !lives(prev, h.ID) {
			came[triage.AgentID(h.ID)] = h
		}
	}
	out := map[string]string{}
	for n := range prev.Hosts {
		h := &prev.Hosts[n]
		now := came[triage.AgentID(h.ID)]
		if now == nil || now.ID == h.ID || !mayLive(prev, h.ID) || lives(next, h.ID) || triage.OSFamily(h.OS) != triage.OSFamily(now.OS) {
			continue
		}
		if h.Agent != nil {
			if a, b := h.Agent.IP, now.Agent.IP; a != "" && a != "any" && b != "" && b != "any" && a != b {
				continue
			}
		}
		out[h.ID] = now.ID
	}
	return out
}
