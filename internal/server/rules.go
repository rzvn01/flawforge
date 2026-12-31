package server

import (
	"context"
	"slices"
	"sync"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/store"
)

// mostRules is how many changes of the settings the page shows.
const mostRules = 50

// ruleLog knows how often the settings were changed, and the last changes in words. The database is only asked for the saves
// that came since the last question.
type ruleLog struct {
	mu    sync.Mutex
	conf  int // how many configurations it was made with
	n     int // saves
	at    string
	rules *app.Rules
	count int
	last  []app.RuleChange
}

// upTo returns the number of all changes and the last of them, the oldest first.
func (l *ruleLog) upTo(ctx context.Context, conf []app.Configured, db *store.Store) (count int, last []app.RuleChange, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	saves := db.Settings()
	note := func(to *int, list *[]app.RuleChange) func(*app.RuleChange) {
		return func(x *app.RuleChange) {
			*to++
			if len(*list) == mostRules {
				*list = slices.Delete(*list, 0, 1)
			}
			*list = append(*list, x.Words())
		}
	}
	if l.rules == nil || l.conf != len(conf) || saves.N < l.n || saves.N == l.n && saves.Last.At != l.at {
		l.reset(conf)
	}
	for l.n < saves.N {
		again := false
		// The last one that is known is read once more: after a database has lost some, another one can have its number.
		err := db.EachSave(ctx, max(0, l.n-1), func(n int, save *store.SettingsChange) error {
			switch {
			case again:
			case n > l.n:
				l.rules.Save(save, note(&l.count, &l.last))
				l.n, l.at = n, save.At
			case n == l.n:
				again = save.At != l.at
			}
			return nil
		})
		if err != nil {
			l.rules = nil // it can be in the middle of one
			return 0, nil, err
		}
		if !again {
			break
		}
		l.reset(conf)
	}
	count, last = l.count, slices.Clone(l.last)
	l.rules.Rest(note(&count, &last))
	return count, last, nil
}

func (l *ruleLog) reset(conf []app.Configured) {
	l.conf, l.n, l.at, l.rules, l.count, l.last = len(conf), 0, "", app.NewRules(conf), 0, nil
}
