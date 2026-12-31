package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"

	"modernc.org/sqlite"
)

// Image is an SQLite database as bytes. Stores in memory can start from it.
type Image struct {
	data     []byte
	pageSize int
}

// Image copies the database.
func (s *Store) Image(ctx context.Context) (*Image, error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	m := &Image{}
	if err := conn.QueryRowContext(ctx, "PRAGMA page_size").Scan(&m.pageSize); err != nil {
		return nil, err
	}
	err = conn.Raw(func(c any) (err error) {
		m.data, err = c.(interface{ Serialize() ([]byte, error) }).Serialize()
		return err
	})
	return m, err
}

// Blank is the image of a database without any entries, with small pages.
func Blank(ctx context.Context) (*Image, error) {
	s, err := OpenSQLite(ctx, "file::memory:?_pragma=page_size(1024)")
	if err != nil {
		return nil, err
	}
	defer s.Close()
	return s.Image(ctx)
}

func (m *Image) open(limit string) *sql.DB {
	db := sql.OpenDB(&imageConnector{m.data, []string{"PRAGMA temp_store=MEMORY", "PRAGMA cache_size=-64", limit}})
	db.SetMaxOpenConns(1)
	return db
}

// Frozen returns a store with what this one holds, in memory, that nobody can change.
func (s *Store) Frozen(ctx context.Context) (*Store, error) {
	m, err := s.Image(ctx)
	if err != nil {
		return nil, err
	}
	return &Store{db: m.open("PRAGMA query_only=ON"), events: s.Events(), sets: s.Sets(), settings: s.Settings(), trend: s.Trend()}, nil
}

// Over returns a store in memory that goes on from another one, which must be frozen and stay open. It holds only what
// is added to it, at most so many bytes; then saving fails, see Full. The history of the findings is that of the other.
func (m *Image) Over(shared *Store, room int) *Store {
	return &Store{db: m.open(fmt.Sprintf("PRAGMA max_page_count=%d", (len(m.data)+room)/m.pageSize)), shared: shared, events: shared.Events(), sets: shared.Sets(), settings: shared.Settings(), trend: shared.Trend()}
}

// past is the store with the history of the findings.
func (s *Store) past() *Store {
	if s.shared != nil {
		return s.shared
	}
	return s
}

// Full tells whether a store has no room left.
func Full(err error) bool {
	const full = 13 // SQLITE_FULL
	e, ok := errors.AsType[*sqlite.Error](err)
	return ok && e.Code()&0xff == full
}

// imageConnector opens every connection with the same content, so a connection that breaks takes nothing shared along.
type imageConnector struct {
	data  []byte
	setup []string
}

func (c *imageConnector) Driver() driver.Driver { return &sqlite.Driver{} }

func (c *imageConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Driver().Open(":memory:")
	if err != nil {
		return nil, err
	}
	err = conn.(interface{ Deserialize([]byte) error }).Deserialize(c.data)
	for _, statement := range c.setup {
		if err == nil {
			_, err = conn.(driver.ExecerContext).ExecContext(ctx, statement, nil)
		}
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}
