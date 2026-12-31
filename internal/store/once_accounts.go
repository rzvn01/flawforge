package store

import (
	"cmp"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"time"
)

// What is stored in an earlier form gets the form of today here, when the database is opened. Each function can run again and in
// several replicas at once. The files once_*.go go when every installation has been updated.

// alone does work in one transaction, one replica after the other.
func (s *Store) alone(ctx context.Context, work func(*Store) error) error {
	return s.within(ctx, func(in *Store) error {
		if in.pool = s.pool; s.pool != nil {
			if err := in.exec(ctx, "SELECT pg_advisory_xact_lock(712801)"); err != nil {
				return err
			}
		}
		return work(in)
	})
}

// convertAccounts stores accounts with the role team-reader like all others. They were stored as disabled, and whether they
// really were stood in a field of its own. One with that field that is not disabled was enabled in this version after the
// other replica had written it during the update, so it stays enabled. It also takes the mark of a password that was made
// here from accounts whose owner has chosen another one since.
func (s *Store) convertAccounts(ctx context.Context) error {
	return s.alone(ctx, func(s *Store) error {
		const field = "teamReaderEnabled"
		query := "SELECT username, payload FROM triage_users ORDER BY username"
		if s.pool != nil {
			query += " FOR UPDATE"
		}
		type row struct{ username, payload string }
		rows, err := list(ctx, s, query, func(r *row) []any { return []any{&r.username, &r.payload} })
		if err != nil {
			return err
		}
		for _, r := range rows {
			var u User
			if err := json.Unmarshal([]byte(r.payload), &u); err != nil {
				return err
			}
			enabled, earlier := u.Unknown[field]
			chosen := u.Temporary && !u.MustChange
			if !earlier && !chosen {
				continue
			}
			if earlier && u.Role == "team-reader" && u.Disabled {
				u.Disabled = string(enabled) != "true"
			}
			delete(u.Unknown, field)
			u.Temporary = u.Temporary && !chosen
			if err := s.put(ctx, "UPDATE triage_users SET payload=$2 WHERE username=$1", u, r.username); err != nil {
				return err
			}
		}
		return nil
	})
}

// convertTokens moves who made a token from a table of its own into the token. A token of which nobody knows that
// could not end with an account, so it is deleted, and the audit trail says so.
//
// During the update the other replica still reads that table. So it goes at a start on a later day.
func (s *Store) convertTokens(ctx context.Context) error {
	return s.alone(ctx, func(s *Store) error {
		find, lock := "SELECT name FROM sqlite_master WHERE type='table' AND name='triage_token_makers'", ""
		if s.pool != nil {
			// Not to_regclass: it can still know the table when another replica has just dropped it.
			find, lock = "SELECT tablename FROM pg_tables WHERE schemaname=ANY(current_schemas(false)) AND tablename='triage_token_makers'", " FOR UPDATE OF t"
		}
		if found, err := texts(ctx, s, find); err != nil || len(found) == 0 {
			return err
		}
		type row struct{ hash, payload, maker, at string }
		rows, err := list(ctx, s, `SELECT t.hash, t.payload, COALESCE(m.actor,''), COALESCE(m.at,'') FROM triage_tokens t
			LEFT JOIN triage_token_makers m ON m.hash=t.hash ORDER BY t.hash`+lock,
			func(r *row) []any { return []any{&r.hash, &r.payload, &r.maker, &r.at} })
		if err != nil {
			return err
		}
		now := time.Now()
		var ended []string
		for _, r := range rows {
			var t Token
			if err := json.Unmarshal([]byte(r.payload), &t); err != nil {
				return err
			}
			actor, created := cmp.Or(r.maker, t.Actor), t.Created
			if actor == "" {
				ended = append(ended, t.Name)
				if _, err := s.remove(ctx, &Record{ID: "token-without-maker-" + r.hash[:min(24, len(r.hash))], Kind: TokenDeleted, At: Stamp(now), Actor: "flawforge", Name: "FlawForge", Subject: t.Name,
					Note: "It was not known which account made it, so it could not end with that account"}, "DELETE FROM triage_tokens WHERE hash=$1", r.hash); err != nil {
					return err
				}
				continue
			}
			// An administrator whose account is newer than the token can have answered for it. It counts from that day, because a
			// token does not work for an account that was made after it.
			if name, local := strings.CutPrefix(actor, "local:"); local {
				u, err := s.User(ctx, name)
				if err != nil {
					return err
				}
				if u != nil && created < u.Created && u.Created <= r.at {
					created = r.at
				}
			}
			if t.Actor == actor && t.Created == created {
				continue
			}
			t.Actor, t.Created = actor, created
			if err := s.put(ctx, "UPDATE triage_tokens SET payload=$2 WHERE hash=$1", t, r.hash); err != nil {
				return err
			}
		}
		if len(ended) > 0 {
			slog.Warn("API tokens were deleted because it was not known which account made them. Create new ones for the scripts that used them, in Settings, Access.", "tokens", ended)
		}
		// The row without a hash says when this was done first.
		if n, err := s.affected(ctx, "UPDATE triage_token_makers SET actor='converted', at=$1 WHERE hash='' AND actor=''", Stamp(now)); err != nil || n > 0 {
			return err
		}
		done, err := texts(ctx, s, "SELECT at FROM triage_token_makers WHERE hash='' AND at<$1", Stamp(now.Add(-24*time.Hour)))
		if err != nil || len(done) == 0 {
			return err
		}
		return s.exec(ctx, "DROP TABLE triage_token_makers")
	})
}
