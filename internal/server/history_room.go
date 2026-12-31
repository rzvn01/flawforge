package server

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Every finding that a report closes, lets go or brings back is a line of the history, and those stay for HISTORY_DAYS.
// Reports that name other vulnerabilities each time would fill the database with them. So the reports that are handed in
// can add only so many lines for one asset on one day (UTC), and one that would add more is refused as a whole, before
// anything of it is stored. The first report of a day that changes an asset always fits, whatever its size: so a report
// that was refused is taken over on the next day, and no honest one is refused for ever.

// refusedAsset is an asset whose reports were refused because its history of the day was full.
type refusedAsset struct {
	Asset string `json:"asset"`
	Times int    `json:"times" about:"So many reports about it were refused on that day by the replica that answers."`
	Last  string `json:"last"`
	Until string `json:"until" about:"Its reports are imported again from then on."`
}

// refusals remembers them for the day. Only assets that have a full history get in, so it stays small.
type refusals struct {
	mu  sync.Mutex
	day string
	of  map[string]*refusedAsset
}

// note returns how often the asset was refused on the day.
func (r *refusals) note(day, host, name string, until, at time.Time) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.day != day {
		r.day, r.of = day, map[string]*refusedAsset{}
	}
	a := r.of[host]
	if a == nil {
		a = &refusedAsset{Asset: name, Until: moment(until)}
		r.of[host] = a
	}
	a.Times++
	a.Last = moment(at)
	return a.Times
}

// refusedReports are the refusals of today, for administrators: others may not know every asset.
func (s *Server) refusedReports(c *call) (out []refusedAsset) {
	if !c.user.Admin {
		return nil
	}
	r := &s.full
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.day != time.Now().UTC().Format(time.DateOnly) {
		return nil
	}
	for _, a := range r.of {
		out = append(out, *a)
	}
	slices.SortFunc(out, func(a, b refusedAsset) int { return triage.CompareText(a.Asset, b.Asset) })
	return out
}

// roomInHistory refuses a change of the reports that gives one asset more lines of history than fit on a day. Nothing is
// stored yet when it is asked.
func (s *Server) roomInHistory(ctx context.Context, db *store.Store, rows *store.ReportsChange, by handedBy) error {
	if by.most <= 0 {
		return nil
	}
	lines, names := map[string]map[string]bool{}, map[string]string{}
	add := func(kind string, list []triage.Change) {
		for i := range list {
			x := &list[i]
			if lines[x.Host] == nil {
				lines[x.Host], names[x.Host] = map[string]bool{}, x.Name
			}
			lines[x.Host][store.HistoryLine(kind, x.CVE)] = true
		}
	}
	add(store.Fixed, rows.Fixed)
	add(store.Reopened, rows.Reopened)
	add(store.Unreported, rows.Left)
	if len(lines) == 0 {
		return nil
	}
	hosts := make([]string, 0, len(lines))
	for h := range lines {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)
	have, err := db.HistoryOn(ctx, rows.Day, hosts)
	if err != nil {
		return err
	}
	for _, h := range hosts {
		if have[h] == 0 || have[h]+len(lines[h]) <= by.most {
			continue
		}
		// Some of them can be there already: a finding has one line for each kind on a day, however often it goes and comes.
		there, err := db.HistoryOf(ctx, rows.Day, h)
		if err != nil {
			return err
		}
		more := 0
		for line := range lines[h] {
			if !there[line] {
				more++
			}
		}
		if len(there)+more <= by.most {
			continue
		}
		next, until := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, 1), "the next day"
		if day, err := time.Parse(time.DateOnly, rows.Day); err == nil {
			next = day.AddDate(0, 0, 1)
			until = next.Format("2006-01-02 15:04 UTC")
		}
		if times := s.full.note(rows.Day, h, names[h], next, time.Now()); times == 1 || times%100 == 0 {
			slog.Warn("Reports are refused: the history of this asset is full for the day", "asset", names[h], "by", by.actor, "linesToday", len(there), "more", more, "most", by.most, "until", until, "refusedToday", times)
		}
		return errorf(conflict, "Refused: %d findings of %s were fixed, came back or left today already, and this report would add %d. Reports can change at most %d findings of one asset in a day, because each change stays in the history for %d days. Nothing of this report was stored: the findings are as the last accepted report left them, and none counts as fixed. Reports about it are imported again from %s.",
			len(there), names[h], more, by.most, s.cfg.HistoryDays, until)
	}
	return nil
}
