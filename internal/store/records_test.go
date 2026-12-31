package store

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/triage"
)

// A database of the version before has no table for these entries. It gets one, and that version still finds its own.
func TestRecordsInAnEarlierDatabase(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f.db")
	open := func() *Store {
		s, err := OpenSQLite(t.Context(), file)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	ok(t, s.exec(t.Context(), "DROP TABLE triage_records"))
	x := Comment{ID: "1", CVE: "CVE-1", At: "2026-12-22T10:00:00.000Z", Text: "x"}
	ok(t, s.AddComment(t.Context(), x))
	// Nothing to note it in: the comment stays.
	if _, err := s.DeleteComment(t.Context(), "1", &Record{ID: "1"}); err == nil {
		t.Error("deleted without an entry")
	}
	equal(t, "comments", must(s.Comments(t.Context(), "CVE-1"))(t), []Comment{x})
	ok(t, s.Close())
	s = open()
	equal(t, "deleted", must(s.DeleteComment(t.Context(), "1", &Record{ID: "1", CVE: "CVE-1"}))(t), true)
	equal(t, "comments left", len(must(s.Comments(t.Context(), "CVE-1"))(t)), 0)
	ok(t, s.Close())
}

// A row that somebody deleted from the history is noticed at the start, and the error says which one it is.
func TestMissingEntryOfTheHistory(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f.db")
	s := must(OpenSQLite(t.Context(), file))(t)
	for i := range 3 {
		ok(t, s.Append(t.Context(), []triage.Event{{ID: string(rune('a' + i)), CVE: "CVE-1"}}, i, ""))
	}
	ok(t, s.exec(t.Context(), "DELETE FROM triage_events WHERE seq=2"))
	ok(t, s.Close())
	_, err := OpenSQLite(t.Context(), file)
	if err == nil || !strings.Contains(err.Error(), "entry 2 is missing in the table triage_events") {
		t.Error(err)
	}
}
