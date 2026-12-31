package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
)

// An API token may not see more than the person who made it. FlawForge hears of a person from the sign-in provider only at a
// sign-in, so the role of the last one is kept for people whose tokens depend on it. Person has its time.

func roleBlob(actor string) string {
	sum := sha256.Sum256([]byte(actor))
	return "role:" + hex.EncodeToString(sum[:16])
}

// RoleOf is the role that somebody from the provider had at the last sign-in, empty when it is not kept.
func (s *Store) RoleOf(ctx context.Context, actor string) (role string, err error) {
	_, err = s.LoadBlob(ctx, roleBlob(actor), &role)
	return role, err
}

// SetRole keeps the role with the records of what it changes, or does neither.
func (s *Store) SetRole(ctx context.Context, actor, role string, records ...*Record) error {
	return s.within(ctx, func(s *Store) error {
		if err := s.SaveBlob(ctx, roleBlob(actor), role); err != nil {
			return err
		}
		for _, r := range records {
			if err := s.addRecord(ctx, r); err != nil {
				return err
			}
		}
		return nil
	})
}

// ForgetRole is for people without any token.
func (s *Store) ForgetRole(ctx context.Context, actor string) error {
	return s.DropBlob(ctx, roleBlob(actor))
}

// movedID begins the ID of the records about hosts that changed their team, and mostMoved is how many are kept: somebody
// with a token for reports can move a host as often as they like.
const (
	movedID   = "host-team-"
	mostMoved = 1000
)

// AddMoved records hosts that changed their team. The replicas find the same changes, so the ID says which one it is.
func (s *Store) AddMoved(ctx context.Context, list []Record) error {
	return s.within(ctx, func(s *Store) error {
		for i := range list {
			r := &list[i]
			r.Kind, r.ID = HostMoved, movedID+r.ID
			if err := s.AddRecordOnce(ctx, r); err != nil {
				return err
			}
		}
		return s.exec(ctx, "DELETE FROM triage_records WHERE id LIKE $1 AND id NOT IN (SELECT id FROM triage_records WHERE id LIKE $1 ORDER BY at DESC, id DESC LIMIT $2)", movedID+"%", mostMoved)
	})
}

// Moved returns the latest of them, the newest first.
func (s *Store) Moved(ctx context.Context, most int) ([]Record, error) {
	return payloads[Record](ctx, s, "SELECT payload FROM triage_records WHERE id LIKE $1 ORDER BY at DESC, id DESC LIMIT $2", movedID+"%", most)
}
