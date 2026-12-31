package scan

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"
)

// A list of programs can be incomplete: the index is built again, or the agent has moved and writes its programs anew. A
// program that is not in such a list would look removed. So FlawForge remembers how many programs each agent had, and
// does not believe a list that is suddenly much shorter, or that is still growing.

// ListSize is what is known about the length of the list of an agent.
type ListSize struct {
	N int `json:"n"` // the whole list. It falls only after a smaller length has stayed, so that many small steps count as one
	// A smaller length, and since when it has stayed like that.
	Short int   `json:"short,omitempty"`
	Since int64 `json:"since,omitempty"`
	// Since when a length is known that nothing confirms yet: the host is new, or its list has become a lot longer.
	Fresh int64 `json:"fresh,omitempty"`
	// A longer length, and since when it is there. It counts from the second look on: during a large update, the old and the
	// new versions are in the list together for some minutes.
	Long      int   `json:"long,omitempty"`
	LongSince int64 `json:"longSince,omitempty"`
	// The length at the last look, whatever it is worth.
	Last int `json:"last,omitempty"`
	// The last look, to half an hour. Time in which nobody looked does not count.
	Seen int64 `json:"seen,omitempty"`
	// The release of its system, which packages of coreOf the host has shown, and which of these are missing now.
	OS    string `json:"os,omitempty"`
	Core  uint64 `json:"core,omitempty"`
	Lacks uint64 `json:"lacks,omitempty"`
	// Those that most hosts with this system are without, see forgive.
	Without uint64 `json:"without,omitempty"`
	// Programs that are reported on the host and are not in its list, at most three with a line each, and since when. For which
	// names and length that was asked is in Told and ToldOf.
	Absent      string `json:"absent,omitempty"`
	AbsentSince int64  `json:"absentSince,omitempty"`
	AbsentSure  bool   `json:"absentSure,omitempty"` // a second look found it too
	AbsentMany  bool   `json:"absentMany,omitempty"` // more than a person removes, or something else says that the list was cut
	AbsentFit   int64  `json:"absentFit,omitempty"`  // since when nothing of it is reported any more
	AbsentSeen  int64  `json:"absentSeen,omitempty"` // the last look
	Told        uint64 `json:"told,omitempty"`
	ToldOf      int    `json:"toldOf,omitempty"`
}

// twoLooks is how many seconds lie between two looks at least.
const twoLooks = 30 * 60

// shortFor is how long a much shorter list must stay as it is before it is believed. Somebody can really remove most
// programs of a host. Until then what came from them stays open, which is the safe side.
const shortFor = 7 * 24 * time.Hour

// NewFor is how long a new length must stay at least, whatever the time to confirm a fix is. Wazuh writes the first list of
// a host for some minutes, and after a break for up to an hour. Until then a version can be missing that stays beside the
// new one. Only tests change it.
var NewFor = 6 * time.Hour

// much tells whether a list lost so many programs that it may be incomplete. One program less is a normal day, also on a
// host that has only a few.
func much(had, has int) bool {
	lost := had - has
	return lost >= 2 && lost*10 > had
}

// judge says whether a list with n programs can be believed, and what to remember. A new length has to stay for as long as a
// fix is confirmed: the list can be one that is still growing, or that was short when it was counted first. A much shorter
// one has to stay for shortFor, or for as long as a fix is confirmed when that is longer. See mostOfGap.
func (s ListSize) judge(n int, now time.Time, confirm time.Duration) (next ListSize, believed bool) {
	at := now.Unix()
	switch {
	case n <= s.N:
		s.Long, s.LongSince = 0, 0
	case s.Long == 0 || n > s.Long && much(n, s.Long) || s.Seen > at || s.LongSince > at:
		s.Long, s.LongSince = n, at // the first look at it, or it goes on growing
	case at-s.LongSince >= twoLooks:
		longer := min(n, s.Long)
		if much(longer, s.N) {
			s.Fresh = s.LongSince // a lot longer: it was not complete before, and nobody knows whether it is now
		}
		s.N, s.Short, s.Since, s.Long, s.LongSince = longer, 0, 0, 0, 0
	}
	next = s
	waited := func(since int64, needed time.Duration) int64 { // moves the beginning by the time that does not count
		switch {
		case since == 0:
			return 0
		case s.Seen == 0 || s.Seen > at || since > at: // nobody knows, or a clock was ahead
			return at
		}
		return min(at, since+max(0, at-s.Seen-int64(min(mostOfGap, needed/2)/time.Second)))
	}
	next.Since, next.Fresh = waited(s.Since, max(shortFor, confirm)), waited(s.Fresh, max(NewFor, confirm))
	if s.Seen > 0 && at-s.Seen > int64(standstill/time.Second) && next.Fresh == 0 {
		next.Fresh = at
	}
	long := func(since int64, d time.Duration) bool { return at-since >= int64(d/time.Second) }
	switch {
	case n >= s.N: // it is whole; whether N rises, see Long
		next.Short, next.Since = 0, 0
	case next.Since == 0 || much(max(s.Short, n), min(s.Short, n)):
		next.Short, next.Since = n, at
	case long(next.Since, max(shortFor, confirm)):
		return ListSize{N: n, Seen: at}, true
	}
	if next.Fresh > 0 && long(next.Fresh, max(NewFor, confirm)) {
		next.Fresh = 0
	}
	if s.Seen == 0 || s.Seen > at || at-s.Seen >= twoLooks { // each change is saved
		next.Seen = at
	}
	return next, next.Fresh == 0 && !much(next.N, n) && !much(n, next.N)
}

// sizes returns what is remembered. Before the first time, all agents are counted at once.
func (w *Wazuh) sizes(ctx context.Context) (map[string]ListSize, error) {
	if w.Memory != nil { // another replica can have learned more
		saved, err := w.Memory.Sizes(ctx)
		if err != nil {
			return nil, err
		}
		w.lists = saved
	}
	if len(w.lists) == 0 {
		_, err := w.count(ctx)
		return w.lists, err
	}
	return w.lists, nil
}

// countEvery is how often the lists of all agents are counted, so that what is remembered is from before something
// happened. It is one small question.
const countEvery = time.Hour

// mostOfGap is how much of the time between two looks counts. Nobody knows what was in between, but nothing depends on how
// often somebody looks, and it always comes to an end. At most half of what is needed comes from one gap, so that takes
// three looks.
const mostOfGap = 12 * time.Hour

// standstill is a break after which also a length that was certain has to stay once more. A night or a weekend is none: with
// some hours of work a day, a list would lose its certainty as fast as it gets it.
const standstill = 3 * 24 * time.Hour

// count looks at the lists of all agents, and returns how many there are.
func (w *Wazuh) count(ctx context.Context) (lists int, err error) {
	var got struct {
		page[struct{}]
		Aggregations struct {
			Nobody struct {
				Count int `json:"doc_count"`
			}
			Agents struct {
				Other   *int `json:"sum_other_doc_count"`
				Buckets []sized
			}
		}
	}
	err = w.send(ctx, http.MethodPost, "/"+w.form.programs+"/_search", object{"size": 0, "aggs": object{"nobody": object{"missing": object{"field": w.form.id}}, "agents": object{"terms": object{"field": w.form.id, "size": 60000}}}}, &got, time.Minute)
	if err != nil {
		return 0, err
	}
	if !got.complete() {
		return 0, errors.New("partial index result")
	}
	if got.Aggregations.Nobody.Count > 0 {
		return 0, w.ofNobody(ctx, w.form, w.form.programs, errNobody)
	}
	w.name(got.Aggregations.Agents.Buckets)
	if len(got.Aggregations.Agents.Buckets) > 0 {
		if err := w.sawLists(ctx); err != nil {
			return 0, err
		}
	}
	return len(got.Aggregations.Agents.Buckets), w.remember(ctx, got.Aggregations.Agents.Buckets, nil)
}

type sized struct {
	Key   string
	Count int `json:"doc_count"`
}

// name gives the agents of an answer their IDs among all servers.
func (w *Wazuh) name(some []sized) {
	for i := range some {
		some[i].Key = w.own(some[i].Key)
	}
}

// remember judges the lists of some agents. Believed gets those that can be used.
func (w *Wazuh) remember(ctx context.Context, some []sized, believed map[string]bool) error {
	next := make(map[string]ListSize, len(w.lists)+len(some))
	for id, s := range w.lists {
		next[id] = s
	}
	changed := false
	for _, b := range some {
		old, known := next[b.Key]
		s, yes := ListSize{N: b.Count, Fresh: w.Now().Unix(), Seen: w.Now().Unix()}, false // one that nobody has seen before can still be growing
		if known {
			s, yes = old.judge(b.Count, w.Now(), w.Pace.Confirm)
			s.absentAs(old)
			if s.OS, s.Core, s.Lacks, s.Without = old.OS, old.Core, old.Lacks, old.Without; s.Lacks > 0 || s.Absent != "" {
				yes = false // see core.go and reported.go; and however long it stays, this is not the whole list
				if s.N < old.N {
					s.N, s.Short, s.Since = old.N, b.Count, w.Now().Unix()
				}
			}
		}
		s.Last = b.Count
		if believed != nil && yes {
			believed[b.Key] = true
		}
		if s != old || !known {
			next[b.Key], changed = s, true
		}
	}
	if !changed {
		return nil
	}
	if w.Memory != nil {
		if err := w.Memory.SetSizes(ctx, next); err != nil {
			return err
		}
	}
	w.lists = next
	return nil
}

// countLists counts when it is time. That it fails is no reason to give up a read.
func (w *Wazuh) countLists(ctx context.Context) {
	if since := w.Now().Sub(w.counted); since >= 0 && since < countEvery {
		return
	}
	w.counted = w.Now()
	if w.Memory != nil {
		if saved, err := w.Memory.Sizes(ctx); err == nil {
			w.lists = saved
		}
	}
	lists, err := w.count(ctx)
	if err == nil && lists > 0 {
		err = cmp.Or(w.lookForCore(ctx), w.lookForReported(ctx))
	}
	if ctx.Err() != nil {
		return
	}
	if lists == 0 && (err == nil || errors.Is(err, errNoIndex)) {
		gone, failed := w.missesPrograms(ctx)
		if !gone || failed != nil {
			return // there never were any
		}
		err = cmp.Or(err, errListsGone)
	}
	if err != nil {
		slog.Warn("The programs of the hosts could not be counted", "detail", err.Error())
	}
	w.unread(ctx, err)
}
