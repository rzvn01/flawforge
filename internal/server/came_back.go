package server

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

const (
	// cameBackDays is how long a removed program is looked for every day. After that, each fix has its turn once a week, so a
	// year of them costs about as much as three months would.
	cameBackDays = 30
	// cameBackEvery is how often that is looked for.
	cameBackEvery = 24 * time.Hour
	// cameBackBlob is the time of the last look. All hosts with such a fix are asked: when one program comes and another one
	// goes, the length of a list says nothing.
	cameBackBlob = "removed:looked"
)

// cameBack looks once a day for programs that are back although a finding was closed because they were missing. It returns
// what has to be saved, with the lock of the reports. Each server is asked about its own hosts, whatever is with the others.
func (s *Server) cameBack(ctx context.Context, now *app.World, key string, before, next *triage.Inventory, several bool) (save func(context.Context, *store.Store) error, err error) {
	nothing := func(context.Context, *store.Store) error { return nil }
	ask, blob := s.asker(ctx, key), blobOf(cameBackBlob, key)
	if now == nil || before == nil || next == nil || ask == nil {
		return nothing, nil
	}
	at, err := s.db.LoadBlob(ctx, blob, new(int))
	if ago := time.Since(at); err != nil || ago >= 0 && ago < cameBackEvery {
		return nothing, err
	}
	removed, err := s.db.Removed(ctx, time.Now(), cameBackDays)
	if err != nil {
		return nothing, err
	}
	if several {
		removed = slices.DeleteFunc(removed, func(p triage.Pending) bool { return triage.ServerOf(p.Host) != key })
	}
	back, asked := now.CameBack(next, removed, ask)
	if !asked {
		return nothing, nil // again with the next read
	}
	return func(ctx context.Context, db *store.Store) error {
		n, err := db.Restore(ctx, next.Updated.UTC().Format(time.DateOnly), back)
		if err != nil {
			return err
		}
		if n > 0 {
			slog.Warn("Findings are open again: they were closed because their program was missing in the list of its host, and it is back", "findings", n)
		}
		return db.SaveBlob(ctx, blob, len(removed))
	}, nil
}
