package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Several Wazuh servers. The first one has the row of triage_cache, and each further one a row in a table of its
// own. All of them have one version, which is that of the first row, and one lock.

// PartRow is what one of the further servers knows, as it is stored.
type PartRow struct {
	Key, Link string
	About     string // JSON, see the caller
	Data      []byte // nil: the row goes
}

type queryer interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func partRows(ctx context.Context, db queryer) ([]PartRow, error) {
	rows, err := db.Query(ctx, "SELECT id, link, about, data FROM triage_parts ORDER BY id")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (p PartRow, err error) {
		err = r.Scan(&p.Key, &p.Link, &p.About, &p.Data)
		return p, err
	})
}

func savePartRows(ctx context.Context, tx pgx.Tx, list []PartRow) error {
	for _, p := range list {
		query, args := "DELETE FROM triage_parts WHERE id=$1", []any{p.Key}
		if p.Data != nil {
			query, args = `INSERT INTO triage_parts(id,link,stored,about,data) VALUES ($1,$2,now(),$3,$4)
				ON CONFLICT(id) DO UPDATE SET link=excluded.link, stored=excluded.stored, about=excluded.about, data=excluded.data`, []any{p.Key, p.Link, p.About, p.Data}
		}
		if _, err := tx.Exec(ctx, query, args...); err != nil {
			return err
		}
	}
	return nil
}

// Links returns the connections of the further servers of which something is stored, with what is said about each.
func (s *Store) Links(ctx context.Context) (map[string]string, error) {
	if s.pool == nil {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, "SELECT link, about FROM triage_parts")
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	var link, about string
	_, err = pgx.ForEachRow(rows, []any{&link, &about}, func() error { out[link] = about; return nil })
	return out, err
}
