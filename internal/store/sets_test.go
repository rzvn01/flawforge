package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

func setEntry(id string) triage.SetEntry {
	return triage.SetEntry{ID: id, Kind: triage.SetSaved, At: "2027-03-01T12:00:00.000Z", Actor: "ann", Choice: &triage.Choice{Package: "openssl <3>", Severity: "Medium"}, Count: 1, Pairs: &triage.Pairs{Hosts: []triage.SetHost{{ID: "1", Name: "web"}}, CVEs: []string{"CVE-1"}, Names: [][]string{{"openssl"}}, Packed: []byte{1, 18, 0}}}
}

// Entries about decisions for many findings are only added, without a gap, and never past what somebody else saved.
func TestSets(t *testing.T) {
	file := filepath.Join(t.TempDir(), "sets.db")
	a := must(OpenSQLite(t.Context(), file))(t)
	b := must(OpenSQLite(t.Context(), file))(t)
	defer a.Close()
	defer b.Close()
	setsOfTwo(t, a, b)
}

func TestSetsOnTwoReplicas(t *testing.T) {
	a, b := two(t)
	setsOfTwo(t, a, b)
}

func setsOfTwo(t *testing.T, a, b *Store) {
	t.Helper()
	ctx := t.Context()
	refused(t, a.AppendSets(ctx, nil, 0, 0, ""), 400)
	ok(t, a.AppendSets(ctx, []triage.SetEntry{setEntry("one")}, 0, 0, ""))
	if err := b.AppendSets(ctx, []triage.SetEntry{setEntry("two")}, 0, 0, ""); !Behind(err) {
		t.Fatalf("somebody else was first: %v", err)
	}
	ok(t, b.Sync(ctx))
	equal(t, "read", b.Sets(), a.Sets())
	if err := b.AppendSets(ctx, []triage.SetEntry{setEntry("two")}, 0, 0, ""); !Behind(err) {
		t.Fatalf("an old revision: %v", err)
	}
	ok(t, b.AppendSets(ctx, []triage.SetEntry{{ID: "x", Kind: triage.SetBack, Set: "one"}, {ID: "y", Kind: triage.SetEnded, Set: "one"}}, 1, 0, ""))
	// A decision that the other replica saved, and that nobody here knows yet.
	ok(t, a.Append(ctx, []triage.Event{{ID: "e1", CVE: "CVE-1"}}, 0, ""))
	if err := b.AppendSets(ctx, []triage.SetEntry{setEntry("two")}, 3, 0, ""); !Behind(err) {
		t.Fatalf("a decision came in between: %v", err)
	}
	ok(t, b.Sync(ctx))
	ok(t, b.AppendSets(ctx, []triage.SetEntry{setEntry("two")}, 3, 1, ""))
	ok(t, a.Sync(ctx))
	equal(t, "both", a.Sets(), b.Sets())
	equal(t, "all", fmt.Sprint(len(a.Sets()), a.Sets()[3].ID), "4two")

	// A copy that lost the last ones is read anew, and with a gap nothing is used.
	ok(t, a.exec(ctx, "DELETE FROM triage_sets WHERE seq=4"))
	ok(t, b.Sync(ctx))
	equal(t, "after the loss", len(b.Sets()), 3)
	ok(t, a.exec(ctx, "DELETE FROM triage_sets WHERE seq=2"))
	fresh := &Store{db: a.db, pool: a.pool}
	refused(t, fresh.Sync(ctx), 503)
}

// A finding that is fixed, or leaves, goes out of its set in the same transaction: both are saved, or neither.
func TestSetsLoseWhatIsFixed(t *testing.T) { setsLose(t, demo(t)) }

func TestSetsLoseWhatIsFixedWithPostgres(t *testing.T) {
	a, _ := two(t)
	setsLose(t, a)
}

func setsLose(t *testing.T, s *Store) {
	t.Helper()
	ctx, now := t.Context(), time.Now().UTC()
	e := triage.SetEntry{ID: "one", Kind: triage.SetSaved, At: Stamp(now), Expires: now.AddDate(0, 0, 20).Format(time.DateOnly), Choice: &triage.Choice{Package: "a", Severity: "Medium"}, Count: 4,
		Pairs: &triage.Pairs{Hosts: []triage.SetHost{{ID: "1"}, {ID: "2"}, {ID: "image:shop:1", Image: "shop"}}, CVEs: []string{"CVE-1", "CVE-2"}, Names: [][]string{{"a"}}}}
	e.Pairs.Pack([]triage.Pair{{CVE: 0, Host: 0, Level: 2}, {CVE: 0, Host: 1, Level: 2}, {CVE: 0, Host: 2, Level: 2}, {CVE: 1, Host: 0, Level: 2}})
	ok(t, s.AppendSets(ctx, []triage.SetEntry{e}, 0, 0, ""))
	left := func() string {
		t.Helper()
		ok(t, s.SyncSets(ctx))
		out, _, err := triage.SetsOf(s.Sets())[0].Fates()
		ok(t, err)
		return fmt.Sprint(out, len(s.Sets()))
	}
	row := func(cve, host string) []triage.Change {
		return []triage.Change{{CVE: cve, Host: host, Severity: 2, Name: host}}
	}
	broken := errors.New("it broke off")
	if err := s.within(ctx, func(s *Store) error {
		return errors.Join(s.AddChanges(ctx, Fixed, "2027-03-01", row("CVE-1", "1")), broken)
	}); !errors.Is(err, broken) {
		t.Fatal(err)
	}
	equal(t, "nothing of what broke off", left(), "[0 0 0 0] 1")
	ok(t, s.AddChanges(ctx, Reopened, "2027-03-01", row("CVE-1", "1")))
	ok(t, s.AddChanges(ctx, Fixed, "2027-03-01", row("CVE-9", "1")))
	equal(t, "another finding", left(), "[0 0 0 0] 1")
	ok(t, s.within(ctx, func(s *Store) error {
		return errors.Join(s.AddChanges(ctx, Fixed, "2027-03-01", row("CVE-1", "1")), s.AddLeft(ctx, "2027-03-01", row("CVE-1", "2")), s.AddChanges(ctx, Fixed, "2027-03-02", row("CVE-1", "1")))
	}))
	equal(t, "one fixed and one left", left(), "[1 1 0 0] 3")
	ok(t, s.AddLeft(ctx, "2027-03-01", row("CVE-1", "image:shop")))
	equal(t, "an image by its name", left(), "[1 1 1 0] 4")
	ok(t, s.AppendSets(ctx, []triage.SetEntry{{ID: "end", Kind: triage.SetEnded, Set: "one"}}, 4, 0, ""))
	ok(t, s.AddChanges(ctx, Fixed, "2027-03-01", row("CVE-2", "1")))
	equal(t, "after its end", left(), "[1 1 1 0] 5")
}
