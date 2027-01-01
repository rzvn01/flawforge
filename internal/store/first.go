package store

import (
	"context"

	"github.com/google/uuid"
)

// KnewWazuh tells whether Wazuh was ever read into this database: there is an inventory, or a host or a change that came
// from Wazuh. The inventory alone is not enough, because a failover can empty its table.
func (s *Store) KnewWazuh(ctx context.Context) (yes bool, err error) {
	const own = " WHERE host NOT LIKE 'host:%' AND host NOT LIKE 'image:%' AND host NOT LIKE 'app:%')"
	query := "SELECT EXISTS(SELECT 1 FROM triage_hosts" + own + " OR EXISTS(SELECT 1 FROM triage_changes" + own
	if s.pool != nil {
		query += " OR EXISTS(SELECT 1 FROM triage_cache)"
	}
	rows, err := list(ctx, s, query, func(b *bool) []any { return []any{b} })
	return len(rows) > 0 && rows[0], err
}

// EndPause lets the next round ask Wazuh at once.
func (s *Store) EndPause(ctx context.Context) error {
	if s.pool == nil {
		return nil
	}
	return s.exec(ctx, "UPDATE triage_refresh SET retry_after=now() WHERE id=1")
}

// Open stores an inventory without anything in it, unless there is one. Without a Wazuh server in the configuration, what the
// others know is kept beside it.
func (s *Store) Open(ctx context.Context, vacant []byte) error {
	if s.pool == nil {
		return nil
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO triage_cache(id,version,created,checked,host_count,data,reporting)
		SELECT 1,$1,'epoch','epoch',0,$2,0 WHERE NOT EXISTS (SELECT 1 FROM triage_cache WHERE id=1) ON CONFLICT(id) DO NOTHING`, uuid.New().String(), vacant)
	return err
}

// EndVacant takes that away again when nothing is beside it: there is a server in the configuration now, never read so far.
func (s *Store) EndVacant(ctx context.Context) error {
	if s.pool == nil {
		return nil
	}
	_, err := s.pool.Exec(ctx, "DELETE FROM triage_cache WHERE id=1 AND created<='epoch' AND NOT EXISTS (SELECT 1 FROM triage_parts)")
	return err
}
