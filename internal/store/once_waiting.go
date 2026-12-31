package store

import (
	"context"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// What is stored in a form that the program does not read any more gets the form of today here, when the database is opened.
// Each function can run again and in two replicas at once. The files once_*.go go when every installation has been updated.

// waitingCopy is a second table of the findings that wait for a proof. It has some that triage_pending does not: their fix was
// recorded without a proof.
const waitingCopy = "triage_waiting"

// convertWaiting has those findings wait again, with everything that was noted about them. So their fix counts when there is a
// proof of it, like every other one.
func (s *Store) convertWaiting(ctx context.Context) error {
	return s.within(ctx, func(in *Store) error {
		in.pool = s.pool
		if s.pool != nil { // one replica at a time
			if err := in.exec(ctx, "SELECT pg_advisory_xact_lock(712801)"); err != nil {
				return err
			}
		}
		if there, err := in.has(ctx, waitingCopy); err != nil || !there {
			return err
		}
		type row struct{ cve, host, since, noted, text string }
		rows, err := list(ctx, in, "SELECT cve, host, since, noted, payload FROM "+waitingCopy+" w WHERE NOT EXISTS (SELECT 1 FROM triage_pending p WHERE p.cve=w.cve AND p.host=w.host)", func(r *row) []any {
			return []any{&r.cve, &r.host, &r.since, &r.noted, &r.text}
		})
		if err != nil || len(rows) == 0 {
			return err
		}
		fixes, err := in.UnprovenSince(ctx, "")
		if err != nil {
			return err
		}
		fixed := map[Pair]triage.Change{}
		for _, c := range fixes { // the last one of each finding stays
			fixed[Pair{CVE: c.CVE, Host: c.Host}] = c
		}
		var again []triage.Pending
		read := triage.NewPendingReader()
		for _, r := range rows {
			c, ok := fixed[Pair{CVE: r.cve, Host: r.host}]
			if !ok || c.Day < r.noted {
				continue
			}
			p, err := read.Read([]byte(r.text))
			if err != nil {
				return err
			}
			if p.Since, err = time.Parse(time.RFC3339, r.since); err != nil {
				return err
			}
			// Nobody has looked in between, so how long its program was missing is counted anew.
			p.Change, p.Why, p.Proof, p.Away, p.AwaySeen, p.AwayOf = c, "", nil, 0, 0, ""
			again = append(again, p)
		}
		return in.TakeBack(ctx, "", false, nil, again, nil)
	})
}

// DropWaitingCopy removes that table. During the update a replica of the version before still writes to it, so this comes an hour
// after the start and not with it.
func (s *Store) DropWaitingCopy(ctx context.Context) error {
	return s.exec(ctx, "DROP TABLE IF EXISTS "+waitingCopy)
}
