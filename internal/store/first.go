package store

import (
	"context"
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
