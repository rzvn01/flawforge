package store

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"
	"uuid"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Report is the latest report of one scanner about one asset. Payload describes the asset, Findings is what every
// replica holds in memory, and Texts is only read when somebody asks for the details of a CVE.
type Report struct {
	ID       string
	Mark     string // another one after every change
	Payload  json.RawMessage
	Findings []byte
	Texts    []byte
	Packages *PackageList // nil keeps what is stored, which then has another name than the report says
}

// Reports is what the table holds.
type Reports struct {
	Mark    string            // another one after every change of any report
	Former  map[string]string // host IDs that are not used any more, and the ID of the same host now
	Changed []Report          // without the texts
	Marks   map[string]string // of all reports, by ID
}

// ReportsChange is everything that follows from a change of the reports. All of it is saved, or nothing.
// PackageList are the packages of one report, packed.
type PackageList struct {
	Name string
	Data []byte
}

type ReportsChange struct {
	Save    []Report // one without Findings or Texts keeps those that are stored
	Delete  []string
	Gone    []string // hosts whose asset was removed and that no report names any more, see Store.removeFromSets
	Removed []Record // what somebody deleted by hand
	Taken   []Taken  // which reports opened or closed something
	Former  map[string]string
	Renamed map[string]string // host IDs in the history to replace

	Day             string
	Fixed, Reopened []triage.Change
	Left            []triage.Change // see Unreported
	Pending         []triage.Pending
	Settled         []triage.Pending // to delete
	// The packages of CVEs that a scanner does not report any more.
	Packages map[string]string

	Before string // the mark of the reports that the change was worked out from
	Mark   string // set when it is saved, like those in Save
}

type reportsHead struct {
	Former map[string]string `json:"former"`
}

// Reports returns nil when nothing changed since mark. Otherwise it reads the reports whose mark is not the one in have.
func (s *Store) Reports(ctx context.Context, mark string, have map[string]string) (*Reports, error) {
	type row struct{ id, mark, payload string }
	head := func() (row, error) {
		rows, err := list(ctx, s, "SELECT mark, payload FROM triage_reports WHERE id=''", func(r *row) []any { return []any{&r.mark, &r.payload} })
		if err != nil || len(rows) == 0 {
			return row{payload: "{}"}, err
		}
		return rows[0], nil
	}
	for range 10 {
		before, err := head()
		if err != nil || before.mark == mark {
			return nil, err
		}
		out := &Reports{Mark: before.mark, Marks: map[string]string{}}
		var h reportsHead
		if err := json.Unmarshal([]byte(before.payload), &h); err != nil {
			return nil, err
		}
		out.Former = h.Former
		all, err := list(ctx, s, "SELECT id, mark FROM triage_reports WHERE id<>''", func(r *row) []any { return []any{&r.id, &r.mark} })
		if err != nil {
			return nil, err
		}
		for _, r := range all {
			out.Marks[r.id] = r.mark
			if have[r.id] == r.mark {
				continue
			}
			found, err := list(ctx, s, "SELECT id, mark, payload, findings FROM triage_reports WHERE id=$1", func(r *Report) []any {
				return []any{&r.ID, &r.Mark, (*[]byte)(&r.Payload), &r.Findings}
			}, r.id)
			if err != nil {
				return nil, err
			}
			out.Changed = append(out.Changed, found...)
		}
		// Somebody may have changed something in between.
		after, err := head()
		if err != nil {
			return nil, err
		}
		if after.mark == before.mark {
			return out, nil
		}
	}
	return nil, errors.New("the reports change all the time")
}

// ReportTexts returns the texts of a report, nil when it is gone.
func (s *Store) ReportTexts(ctx context.Context, id string) ([]byte, error) {
	rows, err := list(ctx, s.past(), "SELECT texts FROM triage_reports WHERE id=$1", func(b *[]byte) []any { return []any{b} }, id)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0], nil
}

// ReportPackages returns the list with this name, or nil when it is gone.
func (s *Store) ReportPackages(ctx context.Context, id, name string) ([]byte, error) {
	rows, err := list(ctx, s.past(), "SELECT data FROM triage_report_packages WHERE id=$1 AND name=$2", func(b *[]byte) []any { return []any{b} }, id, name)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0], nil
}

// PendingOf returns the findings of a host that are gone and wait to count as fixed.
func (s *Store) PendingOf(ctx context.Context, host string) ([]triage.Pending, error) {
	return s.pending(ctx, "WHERE host=$1", host)
}

// ChangeReports saves a change and sets the marks of its reports. The caller holds the lock of LockReports. That goes with
// its database session, so the change is refused with ErrChanged when the reports are not what it was worked out from.
func (s *Store) ChangeReports(ctx context.Context, c *ReportsChange) error {
	return s.within(ctx, func(s *Store) error {
		c.Mark = uuid.New().String()
		head, err := pack(reportsHead{c.Former})
		if err != nil {
			return err
		}
		n, err := s.affected(ctx, `INSERT INTO triage_reports(id,mark,payload) VALUES ('',$1,$2) ON CONFLICT(id) DO UPDATE SET mark=excluded.mark, payload=excluded.payload
			WHERE triage_reports.mark=$3`, c.Mark, head, c.Before)
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrChanged
		}
		for i := range c.Save {
			r := &c.Save[i]
			if !json.Valid(r.Payload) {
				return errors.New("a report without a description of its asset is not stored")
			}
			r.Mark = uuid.New().String()
			var err error
			if r.Findings == nil {
				err = s.exec(ctx, "UPDATE triage_reports SET mark=$1, payload=$2 WHERE id=$3", r.Mark, string(r.Payload), r.ID)
			} else {
				err = s.exec(ctx, `INSERT INTO triage_reports(id,mark,payload,findings,texts) VALUES ($1,$2,$3,$4,$5)
					ON CONFLICT(id) DO UPDATE SET mark=excluded.mark, payload=excluded.payload, findings=excluded.findings, texts=COALESCE(excluded.texts,triage_reports.texts)`, r.ID, r.Mark, string(r.Payload), r.Findings, r.Texts)
			}
			if err != nil {
				return err
			}
		}
		for i := range c.Save {
			if p := c.Save[i].Packages; p != nil {
				if err := s.exec(ctx, "INSERT INTO triage_report_packages(id,name,data) VALUES ($1,$2,$3) ON CONFLICT(id) DO UPDATE SET name=excluded.name, data=excluded.data", c.Save[i].ID, p.Name, p.Data); err != nil {
					return err
				}
			}
		}
		for _, id := range c.Delete {
			if err := s.exec(ctx, "DELETE FROM triage_report_packages WHERE id=$1", id); err != nil {
				return err
			}
			if err := s.exec(ctx, "DELETE FROM triage_reports WHERE id=$1", id); err != nil {
				return err
			}
		}
		if err := s.removeFromSets(ctx, c.Gone); err != nil {
			return err
		}
		for i := range c.Removed {
			if err := s.addRecord(ctx, &c.Removed[i]); err != nil {
				return err
			}
		}
		if err := s.addTaken(ctx, c.Taken); err != nil {
			return err
		}
		if err := s.KeepPackages(ctx, c.Packages); err != nil {
			return err
		}
		if err := s.DropPending(ctx, c.Settled); err != nil {
			return err
		}
		if err := s.AddPending(ctx, c.Pending); err != nil {
			return err
		}
		if err := s.AddChanges(ctx, Fixed, c.Day, c.Fixed); err != nil {
			return err
		}
		if err := s.AddChanges(ctx, Reopened, c.Day, c.Reopened); err != nil {
			return err
		}
		if err := s.AddLeft(ctx, c.Day, c.Left); err != nil {
			return err
		}
		for old, now := range c.Renamed {
			if err := s.exec(ctx, `UPDATE triage_proofs SET host=$1 WHERE host=$2 AND NOT EXISTS (SELECT 1 FROM triage_proofs o WHERE o.host=$1 AND o.cve=triage_proofs.cve AND o.day=triage_proofs.day)`, now, old); err != nil {
				return err
			}
			if err := s.exec(ctx, `UPDATE triage_left SET host=$1 WHERE host=$2 AND NOT EXISTS (SELECT 1 FROM triage_left o WHERE o.host=$1 AND o.cve=triage_left.cve AND o.day=triage_left.day)`, now, old); err != nil {
				return err
			}
			if err := s.exec(ctx, `UPDATE triage_changes SET host=$1 WHERE host=$2 AND NOT EXISTS (SELECT 1 FROM triage_changes o
				WHERE o.host=$1 AND o.cve=triage_changes.cve AND o.kind=triage_changes.kind AND o.day=triage_changes.day)`, now, old); err != nil {
				return err
			}
			if err := s.exec(ctx, `UPDATE triage_removed SET host=$1 WHERE host=$2 AND NOT EXISTS (SELECT 1 FROM triage_removed o WHERE o.host=$1 AND o.cve=triage_removed.cve)`, now, old); err != nil {
				return err
			}
			if err := s.exec(ctx, `UPDATE triage_restored SET host=$1 WHERE host=$2 AND NOT EXISTS (SELECT 1 FROM triage_restored o WHERE o.host=$1 AND o.cve=triage_restored.cve AND o.day=triage_restored.day)`, now, old); err != nil {
				return err
			}
			if err := s.exec(ctx, "UPDATE triage_taken SET host=$1 WHERE host=$2", now, old); err != nil {
				return err
			}
			if err := s.renameKnown(ctx, old, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// LockReports lets one replica at a time work out what a new report or a new read of Wazuh changes, because each has to
// know the other. SQLite has one user only.
func (s *Store) LockReports(ctx context.Context) (unlock func(), err error) {
	if s.pool == nil {
		return func() {}, nil
	}
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	claim, err := s.waitLock(ctx, conn, reportsLock)
	if err != nil {
		end(conn)
		conn.Release()
		return nil, err
	}
	// Without the lock, a change is refused when somebody else was faster: see ChangeReports.
	_, stop := s.keep(context.WithoutCancel(ctx), conn, claim)
	return sync.OnceFunc(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := stop(); err != nil {
			end(conn)
		} else if _, err := conn.Exec(ctx, "SELECT pg_advisory_unlock($1)", reportsLock); err != nil {
			end(conn) // the lock goes with the session
		} else if _, err := conn.Exec(ctx, "RESET application_name"); err != nil {
			end(conn)
		}
		conn.Release()
	}), nil
}

// Latest returns the stored inventory of Wazuh when it is another one than version, or nil. It never reads Wazuh.
func (s *Store) Latest(ctx context.Context, version string, src Source) (*Snapshot, error) {
	if s.pool == nil {
		return nil, nil
	}
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Release()
	last, err := s.lastStored(ctx, conn, 0)
	if err != nil || last == nil || last.version == version {
		return nil, err
	}
	return load(ctx, conn, src)
}
