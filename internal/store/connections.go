package store

import (
	"context"
	"encoding/json"
	"errors"
	"uuid"
)

// Connection is what administrators set of a connection to another scanner. The payload never has a password that can be read.
type Connection struct {
	ID      string
	Mark    string // another one after every change
	Payload json.RawMessage
}

// ConnectionChange is a line in the history of a connection.
type ConnectionChange struct {
	Connection string          `json:"connection"`
	At         string          `json:"at"`
	Actor      string          `json:"actor"`
	Name       string          `json:"name"` // of the person
	Action     string          `json:"action"`
	Changes    json.RawMessage `json:"changes,omitempty"`
	Removed    *Record         `json:"-"` // when somebody removed it
}

// ErrChanged says that somebody else was faster.
var ErrChanged = errors.New("it was changed in the meantime")

// The tables of the connections to scanners and of those to ticket systems. Each has a second one with the history.
const (
	scannerTable, scannerHistory = "triage_connections", "triage_connection_changes"
	deskTable, deskHistory       = "triage_ticket_systems", "triage_ticket_system_changes"
)

// ConnectionsMark is another one after every change of any connection.
func (s *Store) ConnectionsMark(ctx context.Context) (string, error) {
	return s.connectionsMark(ctx, scannerTable)
}

// Desks, DesksMark, ChangeDesk and DeskChanges are the same as for connections, for ticket systems.
func (s *Store) DesksMark(ctx context.Context) (string, error) {
	return s.connectionsMark(ctx, deskTable)
}

func (s *Store) Desks(ctx context.Context) ([]Connection, error) {
	return s.connections(ctx, deskTable)
}

func (s *Store) ChangeDesk(ctx context.Context, id, before string, payload json.RawMessage, entry *ConnectionChange) error {
	return s.changeConnection(ctx, deskTable, deskHistory, id, before, payload, entry)
}

func (s *Store) DeskChanges(ctx context.Context, id string, most int) ([]ConnectionChange, error) {
	return s.connectionChanges(ctx, deskHistory, id, most)
}

func (s *Store) connectionsMark(ctx context.Context, table string) (string, error) {
	rows, err := texts(ctx, s, "SELECT mark FROM "+table+" WHERE id=''")
	if err != nil || len(rows) == 0 {
		return "", err
	}
	return rows[0], nil
}

func (s *Store) Connections(ctx context.Context) ([]Connection, error) {
	return s.connections(ctx, scannerTable)
}

func (s *Store) connections(ctx context.Context, table string) ([]Connection, error) {
	return list(ctx, s, "SELECT id, mark, payload FROM "+table+" WHERE id<>'' ORDER BY id", func(c *Connection) []any {
		return []any{&c.ID, &c.Mark, (*[]byte)(&c.Payload)}
	})
}

// ChangeConnection saves a connection, or deletes it when the payload is nil. Before is the mark that the change was made
// from, empty for a new one. Entry can be nil.
func (s *Store) ChangeConnection(ctx context.Context, id, before string, payload json.RawMessage, entry *ConnectionChange) error {
	return s.changeConnection(ctx, scannerTable, scannerHistory, id, before, payload, entry)
}

func (s *Store) changeConnection(ctx context.Context, table, history, id, before string, payload json.RawMessage, entry *ConnectionChange) error {
	return s.within(ctx, func(s *Store) error {
		mark := uuid.New().String()
		var n int64 = 1
		var err error
		switch {
		case payload == nil:
			n, err = s.affected(ctx, "DELETE FROM "+table+" WHERE id=$1 AND mark=$2", id, before)
		case before == "":
			n, err = s.affected(ctx, "INSERT INTO "+table+"(id,mark,payload) VALUES ($1,$2,$3) ON CONFLICT(id) DO NOTHING", id, mark, string(payload))
		default:
			n, err = s.affected(ctx, "UPDATE "+table+" SET mark=$1, payload=$2 WHERE id=$3 AND mark=$4", mark, string(payload), id, before)
		}
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrChanged
		}
		if entry != nil {
			if err := s.put(ctx, "INSERT INTO "+history+"(id,connection,at,payload) VALUES ($1,$2,$3,$4)", entry, uuid.New().String(), id, entry.At); err != nil {
				return err
			}
			if entry.Removed != nil {
				if err := s.addRecord(ctx, entry.Removed); err != nil {
					return err
				}
			}
		}
		return s.exec(ctx, "INSERT INTO "+table+"(id,mark,payload) VALUES ('',$1,'{}') ON CONFLICT(id) DO UPDATE SET mark=excluded.mark", mark)
	})
}

// ConnectionChanges is the history of a connection, the newest first.
func (s *Store) ConnectionChanges(ctx context.Context, id string, most int) ([]ConnectionChange, error) {
	return s.connectionChanges(ctx, scannerHistory, id, most)
}

func (s *Store) connectionChanges(ctx context.Context, history, id string, most int) ([]ConnectionChange, error) {
	return payloads[ConnectionChange](ctx, s, "SELECT payload FROM "+history+" WHERE connection=$1 ORDER BY at DESC, id LIMIT $2", id, most)
}
