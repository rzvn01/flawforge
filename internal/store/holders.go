package store

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"uuid"

	"github.com/rzvn01/flawforge/internal/person"
)

// Holder is the person who takes care of a CVE on one host. That is no decision: what is open stays open, with its deadline.
type Holder struct {
	CVE, Host string // the ID that the host had at that time
	Actor     string
	Name      string
	At        string
}

// Holding is a change of who takes care of one CVE. All of it is saved, or nothing.
type Holding struct {
	Drop [][2]string // rows by the host and the account that has them now; of somebody else when they are taken over
	Add  []Holder    // where somebody else was faster, that one stays
	// Record is the line of the audit trail about it. It gets the number of hosts.
	Record func(added, dropped int) *Record
	// Prune drops rows that nobody needs, when there are too many.
	Prune func(all []Holder) [][3]string // CVE, host and account
}

// MostHolders is how many rows there can be, and mostHoldings how many changes in a day one person can make: each is a line
// in the audit trail, which keeps them for good. Only tests change them.
var MostHolders, mostHoldings = 100_000, 1000

// HoldersMark changes with every change. It is empty when there was none yet.
func (s *Store) HoldersMark(ctx context.Context) (string, error) {
	rows, err := texts(ctx, s, "SELECT at FROM triage_holders WHERE cve='' AND host=''")
	if err != nil || len(rows) == 0 {
		return "", err
	}
	return rows[0], nil
}

// Holders returns them all.
func (s *Store) Holders(ctx context.Context) ([]Holder, error) {
	all, err := list(ctx, s, "SELECT cve, host, actor, name, at FROM triage_holders WHERE cve<>'' ORDER BY cve, host", func(h *Holder) []any { return []any{&h.CVE, &h.Host, &h.Actor, &h.Name, &h.At} })
	for i := range all {
		all[i].Name = person.Name(all[i].Name) // as unpack does for what is JSON
	}
	return all, err
}

// ChangeHolders saves a change about one CVE and says how many hosts it was about.
func (s *Store) ChangeHolders(ctx context.Context, cve, actor, day string, c Holding) (added, dropped int, err error) {
	err = s.within(ctx, func(s *Store) error {
		// The row with the mark lets one change after the other through, on all replicas.
		if err := s.exec(ctx, "INSERT INTO triage_holders(cve,host,actor,name,at) VALUES ('','','','',$1) ON CONFLICT(cve,host) DO UPDATE SET at=excluded.at", uuid.New().String()); err != nil {
			return err
		}
		if err := s.fewHoldings(ctx, actor, day); err != nil {
			return err
		}
		for _, d := range c.Drop {
			n, err := s.affected(ctx, "DELETE FROM triage_holders WHERE cve=$1 AND host=$2 AND actor=$3", cve, d[0], d[1])
			if err != nil {
				return err
			}
			dropped += int(n)
		}
		if err := s.roomForHolders(ctx, len(c.Add), c.Prune); err != nil {
			return err
		}
		for part := range slices.Chunk(c.Add, 500) {
			var args []any
			for _, h := range part {
				args = append(args, cve, h.Host, h.Actor, h.Name, h.At)
			}
			n, err := s.affected(ctx, "INSERT INTO triage_holders(cve,host,actor,name,at) VALUES "+tuples(len(part), 5)+" ON CONFLICT(cve,host) DO NOTHING", args...)
			if err != nil {
				return err
			}
			added += int(n)
		}
		if added+dropped == 0 {
			return nil
		}
		return s.addRecord(ctx, c.Record(added, dropped))
	})
	return added, dropped, err
}

func (s *Store) roomForHolders(ctx context.Context, more int, prune func([]Holder) [][3]string) error {
	if more == 0 {
		return nil
	}
	n, err := list(ctx, s, "SELECT COUNT(*) FROM triage_holders", func(n *int) []any { return []any{n} })
	if err != nil {
		return err
	}
	have := n[0] - 1 // without the mark
	if have+more <= MostHolders {
		return nil
	}
	all, err := s.Holders(ctx)
	if err != nil {
		return err
	}
	for _, x := range prune(all) {
		n, err := s.affected(ctx, "DELETE FROM triage_holders WHERE cve=$1 AND host=$2 AND actor=$3", x[0], x[1], x[2])
		if err != nil {
			return err
		}
		have -= int(n)
	}
	if have+more > MostHolders {
		return &Error{http.StatusConflict, "People have taken so many findings that there is no room for more. Give some back first."}
	}
	return nil
}

// fewHoldings refuses a person who has changed too much on this day.
func (s *Store) fewHoldings(ctx context.Context, actor, day string) error {
	rows, err := texts(ctx, s, "SELECT payload FROM triage_records WHERE at >= $1", day)
	if err != nil {
		return err
	}
	n := 0
	for _, text := range rows {
		var r Record
		if err := json.Unmarshal([]byte(text), &r); err != nil {
			return err
		}
		if r.Actor == actor && (r.Kind == FindingTaken || r.Kind == FindingGivenBack) {
			n++
		}
	}
	if n >= mostHoldings {
		return &Error{http.StatusTooManyRequests, "That was too often for one day. Try again tomorrow."}
	}
	return nil
}
