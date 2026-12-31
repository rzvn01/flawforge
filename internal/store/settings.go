package store

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
)

// SettingsChange is one save by an administrator. Values holds everything that differs from the defaults since then.
type SettingsChange struct {
	Values  map[string]json.RawMessage `json:"values"`
	Changed []string                   `json:"changed"`
	Actor   string                     `json:"actor"`
	Name    string                     `json:"name"`
	At      string                     `json:"at"`
}

// Saves is what every replica has in memory about the saves of the settings: the one in force, and how many there were. A
// save can have half a megabyte and is never deleted, so the earlier ones are only read when somebody asks for them.
type Saves struct {
	N     int            // also the revision that SaveSettings asks for
	Last  SettingsChange // the one in force
	named map[string]savedAt
}

type savedAt struct {
	n  int
	at string
}

// At is when a setting was saved last with another value, or empty.
func (s *Saves) At(key string) string { return s.named[key].at }

// Place tells apart when a setting was saved with another value, by the number of the save and its time, or is empty.
func (s *Saves) Place(key string) string {
	x, ok := s.named[key]
	if !ok {
		return ""
	}
	return strconv.Itoa(x.n) + "-" + x.at
}

// with returns the saves with one more. Whoever has the earlier ones keeps them as they were.
func (s Saves) with(c SettingsChange) Saves {
	named := maps.Clone(s.named)
	if named == nil {
		named = map[string]savedAt{}
	}
	for _, key := range c.Changed {
		named[key] = savedAt{s.N + 1, c.At}
	}
	return Saves{s.N + 1, c, named}
}

// Settings returns what is known of the saves without a question to the database.
func (s *Store) Settings() Saves {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.settings
}

// fewSaves is how many are in memory at once while all are gone through.
const fewSaves = 5

// EachSave calls do for the saves after a number, the oldest first. Those that Settings does not count yet are left out.
func (s *Store) EachSave(ctx context.Context, after int, do func(n int, c *SettingsChange) error) error {
	most := s.Settings().N
	if s.shared != nil {
		if err := s.shared.EachSave(ctx, after, do); err != nil {
			return err
		}
		after = max(after, s.shared.Settings().N)
	}
	for after < most {
		part, err := list(ctx, s, "SELECT seq, payload FROM triage_settings WHERE seq>$1 AND seq<=$2 ORDER BY seq LIMIT $3", func(e *entry) []any { return []any{&e.seq, &e.payload} }, after, most, fewSaves)
		if err != nil || len(part) == 0 {
			return err
		}
		for _, e := range part {
			var c SettingsChange
			if err := unpack(e.payload, &c); err != nil {
				return err
			}
			if err := do(e.seq, &c); err != nil {
				return err
			}
			after = e.seq
		}
	}
	return nil
}

// syncSettings reads the saves since the last call. Of all but the last one, the values are let go at once.
func (s *Store) syncSettings(ctx context.Context) (more []added[SettingsChange], lost bool, err error) {
	s.mu.RLock()
	have, last := s.settings.N, s.lastSetting
	s.mu.RUnlock()
	var newest SettingsChange
	more, lost, err = entries(ctx, s, "triage_settings", have, last, fewSaves, func(c *SettingsChange) {
		newest = *c
		c.Values = nil
	})
	if len(more) > 0 {
		more[len(more)-1].value = newest
	}
	return more, lost, err
}

// addSettings adds the saves that are not known yet: another call may have added some of them meanwhile. The caller has the
// lock.
func (s *Store) addSettings(more []added[SettingsChange]) error {
	for _, e := range more {
		if e.seq <= s.settings.N {
			continue
		}
		if e.seq != s.settings.N+1 {
			return gap("The history of the settings", "triage_settings", s.settings.N+1, e.seq)
		}
		s.settings, s.lastSetting = s.settings.with(e.value), e.mark
	}
	return nil
}

// SaveSettings fails with status 409 when somebody else saved after revision.
func (s *Store) SaveSettings(ctx context.Context, c SettingsChange, revision int) error {
	if s.Settings().N != revision {
		return conflict("Settings changed. Reload and retry.")
	}
	text, err := pack(c)
	if err != nil {
		return err
	}
	err = s.exec(ctx, "INSERT INTO triage_settings(seq,payload) VALUES ($1,$2)", revision+1, text)
	if taken(err) {
		return conflict("Another administrator saved settings. Reload and retry.")
	}
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.settings.N == revision {
		c.Changed = slices.Clone(c.Changed)
		s.settings, s.lastSetting = s.settings.with(c), mark(text)
	}
	return nil
}
