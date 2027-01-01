package store

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
)

var tables = []string{
	"CREATE TABLE IF NOT EXISTS triage_events (seq INTEGER PRIMARY KEY, payload TEXT NOT NULL)",
	// See sets.go.
	"CREATE TABLE IF NOT EXISTS triage_sets (seq INTEGER PRIMARY KEY, payload TEXT NOT NULL)",
	// See ratings.go.
	"CREATE TABLE IF NOT EXISTS triage_ratings (seq INTEGER PRIMARY KEY, payload TEXT NOT NULL)",
	"CREATE TABLE IF NOT EXISTS triage_trend (day TEXT PRIMARY KEY, payload TEXT NOT NULL)",
	// Rows are only added. The latest one holds every value that overrides the defaults.
	"CREATE TABLE IF NOT EXISTS triage_settings (seq INTEGER PRIMARY KEY, payload TEXT NOT NULL)",
	// Every replica may record the same change; the key keeps one. The columns at, pkg and found say when it was recorded, the
	// package of the finding on its host, and who found it again: changes from the first days have none of these. Code is the
	// severity and the score of a finding that came back, as in triage.Inventory.Code.
	"CREATE TABLE IF NOT EXISTS triage_changes (day TEXT NOT NULL, cve TEXT NOT NULL, host TEXT NOT NULL, kind TEXT NOT NULL, severity INTEGER NOT NULL, days INTEGER, ontime INTEGER, name TEXT NOT NULL, grp TEXT, at TEXT, pkg TEXT, found TEXT, code INTEGER, PRIMARY KEY (cve, host, kind, day))",
	"CREATE INDEX IF NOT EXISTS triage_changes_day ON triage_changes(day)",
	"CREATE INDEX IF NOT EXISTS triage_changes_host ON triage_changes(host)",
	"CREATE TABLE IF NOT EXISTS triage_left (day TEXT NOT NULL, cve TEXT NOT NULL, host TEXT NOT NULL, severity INTEGER NOT NULL, days INTEGER, name TEXT NOT NULL, grp TEXT, why TEXT NOT NULL, pkg TEXT, PRIMARY KEY (cve, host, day))",
	"CREATE INDEX IF NOT EXISTS triage_left_host ON triage_left(host)",
	// What was seen when something counted as fixed, or left without that. Changes from the first days have none.
	"CREATE TABLE IF NOT EXISTS triage_proofs (day TEXT NOT NULL, cve TEXT NOT NULL, host TEXT NOT NULL, proof TEXT NOT NULL, PRIMARY KEY (cve, host, day))",
	"CREATE INDEX IF NOT EXISTS triage_proofs_host ON triage_proofs(host)",
	"CREATE TABLE IF NOT EXISTS triage_pending (cve TEXT NOT NULL, host TEXT NOT NULL, since TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY (cve, host))",
	// See removed.go.
	"CREATE TABLE IF NOT EXISTS triage_removed (cve TEXT NOT NULL, host TEXT NOT NULL, day TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY (cve, host))",
	"CREATE TABLE IF NOT EXISTS triage_restored (day TEXT NOT NULL, cve TEXT NOT NULL, host TEXT NOT NULL, severity INTEGER NOT NULL, name TEXT NOT NULL, grp TEXT, pkg TEXT, proof TEXT NOT NULL, PRIMARY KEY (cve, host, day))",
	"CREATE INDEX IF NOT EXISTS triage_restored_host ON triage_restored(host)",
	"CREATE TABLE IF NOT EXISTS triage_team_trend (day TEXT NOT NULL, team TEXT NOT NULL, open INTEGER NOT NULL, overdue INTEGER NOT NULL, PRIMARY KEY (day, team))",
	"CREATE TABLE IF NOT EXISTS triage_users (username TEXT PRIMARY KEY, payload TEXT NOT NULL)",
	"CREATE TABLE IF NOT EXISTS triage_tokens (hash TEXT PRIMARY KEY, payload TEXT NOT NULL)",
	// See files.go.
	"CREATE TABLE IF NOT EXISTS triage_files (path TEXT PRIMARY KEY, used TEXT NOT NULL, data BYTEA NOT NULL)",
	"CREATE TABLE IF NOT EXISTS triage_views (owner TEXT NOT NULL, name TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY (owner, name))",
	// How the pages look for a person.
	"CREATE TABLE IF NOT EXISTS triage_looks (owner TEXT PRIMARY KEY, payload TEXT NOT NULL)",
	// See persons.go.
	"CREATE TABLE IF NOT EXISTS triage_persons (actor TEXT PRIMARY KEY, payload TEXT NOT NULL)",
	"CREATE TABLE IF NOT EXISTS triage_comments (id TEXT PRIMARY KEY, cve TEXT NOT NULL, at TEXT NOT NULL, payload TEXT NOT NULL)",
	"CREATE INDEX IF NOT EXISTS triage_comments_cve ON triage_comments(cve)",
	// See holders.go. The row without a CVE has a mark that is another one after every change.
	"CREATE TABLE IF NOT EXISTS triage_holders (cve TEXT NOT NULL, host TEXT NOT NULL, actor TEXT NOT NULL, name TEXT NOT NULL, at TEXT NOT NULL, PRIMARY KEY (cve, host))",
	// What people did beside the rest, such as deleting a comment or making an account.
	"CREATE TABLE IF NOT EXISTS triage_records (id TEXT PRIMARY KEY, cve TEXT NOT NULL, at TEXT NOT NULL, payload TEXT NOT NULL)",
	"CREATE INDEX IF NOT EXISTS triage_records_cve ON triage_records(cve)",
	// What was sent to the SIEM, see sent.go.
	"CREATE TABLE IF NOT EXISTS triage_sent (key TEXT PRIMARY KEY, at TEXT NOT NULL, cve TEXT NOT NULL, host TEXT NOT NULL, day TEXT NOT NULL)",
	// New findings that wait for the SIEM, see sent.go.
	"CREATE TABLE IF NOT EXISTS triage_new (day TEXT NOT NULL, cve TEXT NOT NULL, host TEXT NOT NULL, severity INTEGER NOT NULL, name TEXT NOT NULL, grp TEXT, pkg TEXT, at TEXT NOT NULL, PRIMARY KEY (cve, host, day))",
	"CREATE INDEX IF NOT EXISTS triage_new_at ON triage_new(at)",
	// See taken.go.
	"CREATE TABLE IF NOT EXISTS triage_taken (id TEXT PRIMARY KEY, host TEXT NOT NULL, at TEXT NOT NULL, payload TEXT NOT NULL)",
	"CREATE INDEX IF NOT EXISTS triage_taken_host ON triage_taken(host, at)",
	"CREATE INDEX IF NOT EXISTS triage_taken_at ON triage_taken(at)",
	"CREATE TABLE IF NOT EXISTS triage_tickets (id TEXT PRIMARY KEY, cve TEXT NOT NULL, at TEXT NOT NULL, payload TEXT NOT NULL)",
	"CREATE INDEX IF NOT EXISTS triage_tickets_cve ON triage_tickets(cve)",
	"CREATE TABLE IF NOT EXISTS triage_blobs (name TEXT PRIMARY KEY, claimed TEXT, created TEXT, data TEXT)",
	// The latest report of each scanner about each asset. The row without an ID gets another mark with every change.
	"CREATE TABLE IF NOT EXISTS triage_reports (id TEXT PRIMARY KEY, mark TEXT NOT NULL, payload TEXT NOT NULL, findings BYTEA, texts BYTEA)",
	// The packages that the last report about an asset lists. The name is in the payload of the report: a list that belongs to
	// another report proves nothing.
	"CREATE TABLE IF NOT EXISTS triage_report_packages (id TEXT PRIMARY KEY, name TEXT NOT NULL, data BYTEA NOT NULL)",
	// What administrators set of the connections to other scanners. The row without an ID is as above.
	"CREATE TABLE IF NOT EXISTS triage_connections (id TEXT PRIMARY KEY, mark TEXT NOT NULL, payload TEXT NOT NULL)",
	"CREATE TABLE IF NOT EXISTS triage_connection_changes (id TEXT PRIMARY KEY, connection TEXT NOT NULL, at TEXT NOT NULL, payload TEXT NOT NULL)",
	// The same for ticket systems.
	"CREATE TABLE IF NOT EXISTS triage_ticket_systems (id TEXT PRIMARY KEY, mark TEXT NOT NULL, payload TEXT NOT NULL)",
	"CREATE TABLE IF NOT EXISTS triage_ticket_system_changes (id TEXT PRIMARY KEY, connection TEXT NOT NULL, at TEXT NOT NULL, payload TEXT NOT NULL)",
	// See asks.go. A request without an answer has one of the places of its person, and one with an answer a place of its own.
	"CREATE TABLE IF NOT EXISTS triage_asks (id TEXT PRIMARY KEY, place TEXT NOT NULL UNIQUE, actor TEXT NOT NULL, at TEXT NOT NULL, answered TEXT NOT NULL, payload TEXT NOT NULL)",
	"CREATE INDEX IF NOT EXISTS triage_asks_actor ON triage_asks(actor)",
	"CREATE TABLE IF NOT EXISTS triage_accepted_checks (id TEXT PRIMARY KEY, at TEXT NOT NULL, payload TEXT NOT NULL)",
}

// The demo runs alone and without sign-in, so it does not need these.
var sharedTables = []string{
	"CREATE TABLE IF NOT EXISTS triage_sessions (sid TEXT PRIMARY KEY, expires TIMESTAMPTZ NOT NULL, payload JSONB NOT NULL)",
	"CREATE INDEX IF NOT EXISTS triage_sessions_expiry ON triage_sessions(expires)",
	// Reporting is the number of hosts with findings, previous the version of the inventory before, and checked the time when the
	// scanner was last looked at, with or without news.
	"CREATE UNLOGGED TABLE IF NOT EXISTS triage_cache (id INTEGER PRIMARY KEY CHECK(id=1), version UUID NOT NULL, created TIMESTAMPTZ NOT NULL, host_count INTEGER NOT NULL, data BYTEA NOT NULL, reporting INTEGER, previous UUID, checked TIMESTAMPTZ)",
	// A copy of it from the last day, which a crash of PostgreSQL does not empty.
	"CREATE TABLE IF NOT EXISTS triage_cache_saved (id INTEGER PRIMARY KEY, saved TIMESTAMPTZ NOT NULL, data BYTEA NOT NULL)",
	// What further Wazuh servers know, see parts.go.
	"CREATE TABLE IF NOT EXISTS triage_parts (id TEXT PRIMARY KEY, link TEXT NOT NULL, stored TIMESTAMPTZ NOT NULL, about TEXT NOT NULL, data BYTEA NOT NULL)",
	// Failures is how often in a row the scanner was too busy.
	"CREATE TABLE IF NOT EXISTS triage_refresh (id INTEGER PRIMARY KEY CHECK(id=1), retry_after TIMESTAMPTZ NOT NULL, failures INTEGER NOT NULL DEFAULT 0)",
}

// OpenSQLite opens the database of the demo. The file ":memory:" is gone after Close.
func OpenSQLite(ctx context.Context, file string) (*Store, error) {
	db, err := sql.Open("sqlite", file)
	if err != nil {
		return nil, err
	}
	// Each connection to ":memory:" would be a database of its own.
	db.SetMaxOpenConns(1)
	return start(ctx, &Store{db: db})
}

// dialer makes connections that notice within half a minute that the server is gone, also while a query is running.
var dialer = net.Dialer{
	KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 10 * time.Second, Interval: 5 * time.Second, Count: 4},
	Control:         func(_, _ string, c syscall.RawConn) error { return giveUp(c, 30*time.Second) },
}

// OpenPostgres connects to a postgres:// address and creates the tables that are missing. Roots are the certificate
// authorities to trust when the address names none; nil means those of the system.
func OpenPostgres(ctx context.Context, address string, roots *x509.CertPool) (*Store, error) {
	config, err := pgxpool.ParseConfig(sameTLS(address))
	if err != nil {
		return nil, err
	}
	secure := []*tls.Config{config.ConnConfig.TLSConfig}
	for _, f := range config.ConnConfig.Fallbacks {
		secure = append(secure, f.TLSConfig)
	}
	for _, c := range secure {
		if c != nil && c.RootCAs == nil {
			c.RootCAs = roots
		}
	}
	open := unchecked(config.ConnConfig)
	config.MaxConns = 8
	config.ConnConfig.ConnectTimeout = 5 * time.Second
	config.ConnConfig.DialFunc = dialer.DialContext
	// Lists make statements of many different lengths. Prepared ones would pile up in the memory of the server.
	config.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, err
	}
	s := &Store{db: stdlib.OpenDBFromPool(pool), pool: pool, silence: silence, beat: beat}
	if err := s.ownSessions(ctx); err != nil {
		s.Close()
		return nil, err
	}
	s, err = start(ctx, s)
	if err == nil && open {
		warnUnchecked(address)
	}
	return s, err
}

// unchecked tells whether somebody between here and a server of the address could read or change what is sent: the
// certificate is not checked, or a server without TLS is accepted.
func unchecked(c *pgx.ConnConfig) bool {
	bad := func(host string, t *tls.Config) bool {
		if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() || strings.EqualFold(host, "localhost") || strings.HasPrefix(host, "/") {
			return false
		}
		return t == nil || t.InsecureSkipVerify && t.VerifyPeerCertificate == nil && t.VerifyConnection == nil
	}
	return bad(c.Host, c.TLSConfig) || slices.ContainsFunc(c.Fallbacks, func(f *pgconn.FallbackConfig) bool { return bad(f.Host, f.TLSConfig) })
}

// Undecided tells whether an address leads to another computer and does not say how the connection is protected. The driver
// would then take any certificate, and a server without TLS.
func Undecided(address string) bool {
	u, err := url.Parse(address)
	if err != nil || u.Query().Get("sslmode") != "" {
		return false
	}
	c, err := pgx.ParseConfig(sameTLS(address))
	return err == nil && unchecked(c) // the driver reports a wrong address itself
}

// warnUnchecked says it once at the start.
func warnUnchecked(address string) {
	mode := ""
	if u, err := url.Parse(address); err == nil {
		mode = u.Query().Get("sslmode")
	}
	if mode == "allow" {
		slog.Warn("The connection to PostgreSQL is not protected: sslmode=allow in DATABASE_URL accepts any certificate, and a server without TLS. Write sslmode=verify-full instead, or sslmode=disable if nobody else can reach the network in between.")
		return
	}
	slog.Info("The certificate of PostgreSQL is not checked, as DATABASE_URL says", "sslmode", mode)
}

func start(ctx context.Context, s *Store) (*Store, error) {
	for _, step := range []func(context.Context) error{s.createTables, s.convertAccounts, s.convertTokens, s.convertWaiting, s.convertViews, s.Sync, s.SyncTrend} {
		if err := step(ctx); err != nil {
			s.Close()
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) createTables(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	statements := slices.Concat(tables, periodTables)
	in := &Store{db: s.db, tx: tx}
	if s.pool != nil {
		// Replicas that start together would create the same table twice.
		if err := in.exec(ctx, "SELECT pg_advisory_xact_lock(712801)"); err != nil {
			return err
		}
		statements = slices.Concat(statements, sharedTables)
	}
	// Another replica can be at work. An index takes a lock on its table, even when it is there already, and so would a column that
	// is added later.
	var later []index
	for _, statement := range statements {
		if m := addsIndex.FindStringSubmatch(statement); m != nil {
			later = append(later, index{m[1], statement})
		} else if err := in.exec(ctx, statement); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, x := range later {
		if err := s.add(ctx, x); err != nil {
			return err
		}
	}
	return nil
}

type index struct{ name, statement string }

var addsIndex = regexp.MustCompile(`^CREATE INDEX IF NOT EXISTS (\w+) `)

// add makes an index when it is missing. Each has a transaction of its own: whoever holds one table and waits for the
// next one can stand in the way of a replica that has the second and waits for the first, and PostgreSQL ends one of them.
func (s *Store) add(ctx context.Context, x index) error {
	if yes, err := s.has(ctx, x.name); err != nil || yes {
		return err
	}
	return s.within(ctx, func(in *Store) error {
		in.pool = s.pool
		if s.pool != nil { // a replica that starts at the same time can be faster
			if err := in.exec(ctx, "SELECT pg_advisory_xact_lock(712801)"); err != nil {
				return err
			}
			if yes, err := in.has(ctx, x.name); err != nil || yes {
				return err
			}
		}
		return in.exec(ctx, x.statement)
	})
}

// has tells whether there is a table or an index with a name.
func (s *Store) has(ctx context.Context, name string) (bool, error) {
	query := "SELECT name FROM sqlite_master WHERE name=$1"
	if s.pool != nil {
		query = "SELECT 'x' WHERE to_regclass($1) IS NOT NULL"
	}
	found, err := texts(ctx, s, query, name)
	return len(found) > 0, err
}

// sameTLS gives the TLS options of an address their documented meaning: prefer, require and verify-ca check the certificate
// and the host name too, and so does ssl=true. With no-verify or uselibpqcompat=true, the mode is the one of the driver. An
// address without a mode, and allow, keep the way of the driver as well.
func sameTLS(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return address // the driver reports it without the password
	}
	q := u.Query()
	mode := q.Get("sslmode")
	switch {
	case q.Get("uselibpqcompat") == "true":
	case mode == "no-verify":
		q.Set("sslmode", "require")
		q.Del("sslrootcert") // with it, "require" checks the certificate
	case mode == "prefer", mode == "require", mode == "verify-ca", mode == "" && (q.Has("sslrootcert") || q.Get("ssl") == "true"):
		q.Set("sslmode", "verify-full")
		q.Del("ssl")
	default:
		return address
	}
	q.Del("uselibpqcompat")
	return withQuery(u, q)
}

// withQuery writes spaces as %20: the driver takes a plus sign in an address as it is.
func withQuery(u *url.URL, q url.Values) string {
	u.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
	return u.String()
}
