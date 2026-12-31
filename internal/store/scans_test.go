package store

import "testing"

// A host that gets another ID takes the days of its scans along, also when that ID has some already.
func TestScansMoveWithTheHost(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	ok(t, s.RecordScans(ctx, []ScanDay{{"old", "Wazuh", "2026-12-01"}, {"old", "Trivy", "2026-12-05"}, {"new", "Wazuh", "2026-12-02"}}))
	ok(t, s.renameKnown(ctx, "old", "new"))
	rows, err := s.Scans(ctx, "2026-12-01", "2026-12-31")
	ok(t, err)
	equal(t, "days", rows, []ScanMonth{{"new", "Trivy", "2026-12", 1 << 4}, {"new", "Wazuh", "2026-12", 3}})
}
