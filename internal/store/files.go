package store

import (
	"context"
	"maps"
	"slices"
	"time"
)

// The scripts and styles of the pages, by the path they are served under. During an update two versions answer side by
// side, and a tab can stay open for days after it: with the files here, each replica can give also those of the others.

// KeepFiles stores the files of this version and forgets those that no replica had for some time.
func (s *Store) KeepFiles(ctx context.Context, files map[string][]byte, unused time.Duration) error {
	now := time.Now()
	for _, path := range slices.Sorted(maps.Keys(files)) {
		// The name changes with the content, so only the time can be another one.
		n, err := s.affected(ctx, "UPDATE triage_files SET used=$1 WHERE path=$2", Stamp(now), path)
		if err == nil && n == 0 {
			err = s.exec(ctx, "INSERT INTO triage_files(path,used,data) VALUES ($1,$2,$3) ON CONFLICT(path) DO NOTHING", path, Stamp(now), files[path])
		}
		if err != nil {
			return err
		}
	}
	return s.exec(ctx, "DELETE FROM triage_files WHERE used<$1", Stamp(now.Add(-unused)))
}

// File returns nil for a path that no version had.
func (s *Store) File(ctx context.Context, path string) ([]byte, error) {
	found, err := list(ctx, s, "SELECT data FROM triage_files WHERE path=$1", func(data *[]byte) []any { return []any{data} }, path)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return found[0], nil
}
