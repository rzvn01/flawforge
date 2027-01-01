package scan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Wazuh deletes a finding that was fixed, and it dates records earlier than it writes them. So no date tells what is
// new. But the indexer numbers its writes (_seq_no), and counting the records of each agent together with the highest
// number and the sum of them takes it a few seconds. A round compares that with the round before, then reads the new
// records and the agents that changed.
//
// New records only add findings. That one is gone, or less severe, is believed only after reading everything of an agent
// whose records stayed as they are for two looks: Wazuh takes hours to scan a host anew.

const (
	// As many write numbers as the indexer returns records at once, so that one question gets all of them.
	window = 10000
	// Hosts that are read together. On a large site they may have more records, up to this part of all: each group is then
	// merged with everything that is known, which takes longer than reading a small one.
	mostAgents, mostRecords, partOfAll = 100, 100000, 50
	// The status of the agents is not worth a question in every round.
	listEvery = time.Hour
	// A full read that failed is not tried again at once, so that the rounds go on.
	fullRetry = time.Hour
	onPrimary = "preference=_primary" // copies can be behind
)

// look is the state of the index in numbers.
type look struct {
	index  string
	shards int
	max    int64
	marks  map[string]triage.Mark
	took   time.Duration
	empty  bool // the index is there and answers, but it has no records
}

func (w *Wazuh) look(ctx context.Context) (*look, error) {
	var got struct {
		TimedOut *bool  `json:"timed_out"`
		Shards   shards `json:"_shards"`
		Hits     struct {
			Total struct {
				Value    int
				Relation string
			}
			Hits []struct {
				Index string `json:"_index"`
			}
		}
		Aggregations struct {
			Agents struct {
				Other   *int `json:"sum_other_doc_count"`
				Buckets []struct {
					Key      string
					Count    int `json:"doc_count"`
					Max, Sum struct{ Value float64 }
				}
			}
		}
	}
	began := w.Now()
	number := func(kind string) object { return object{kind: object{"field": "_seq_no"}} }
	err := w.send(ctx, http.MethodPost, "/"+w.form.findings+"/_search?"+onPrimary, object{
		"size": 1, "_source": false, "track_total_hits": true,
		"aggs": object{"agents": object{"terms": object{"field": w.form.id, "size": 60000}, "aggs": object{"max": number("max"), "sum": number("sum")}}},
	}, &got, 5*time.Minute)
	if err != nil {
		return nil, err
	}
	agents := &got.Aggregations.Agents
	if got.TimedOut != nil && *got.TimedOut {
		return nil, fmt.Errorf("partial index result: %w", ErrBusy)
	}
	if got.TimedOut != nil && got.Shards.Total != nil && *got.Shards.Total == 0 {
		return nil, ErrNoFindingsIndex // the answer is one without numbers
	}
	if got.TimedOut == nil || got.Shards.Failed == nil || got.Shards.Total == nil || got.Shards.missing() || agents.Other == nil || *agents.Other > 0 {
		return nil, errors.New("partial index result")
	}
	// The numbers of the agents have to add up to all records. Otherwise some belong to nobody, and nothing else tells.
	all := 0
	for _, b := range agents.Buckets {
		all += b.Count
	}
	if got.Hits.Total.Relation == "eq" && got.Hits.Total.Value > all {
		// A record that was written in between makes a difference too, but then there is none without an agent.
		if why, err := w.unknown(ctx, w.form, w.form.findings); err != nil {
			return nil, err
		} else if why != nil {
			return nil, why
		}
	}
	empty := len(agents.Buckets) == 0 && len(got.Hits.Hits) == 0 && *got.Shards.Total > 0
	if empty {
		if err := w.newFields(ctx); err != nil {
			return nil, err
		}
	} else if len(agents.Buckets) == 0 || len(got.Hits.Hits) == 0 {
		return nil, errors.New("no findings in the index")
	}
	l := &look{shards: *got.Shards.Total, marks: make(map[string]triage.Mark, len(agents.Buckets)), took: w.Now().Sub(began), empty: empty}
	if l.shards == 1 && !empty {
		l.index = got.Hits.Hits[0].Index // with more, any of them may come first
	}
	for _, b := range agents.Buckets {
		// The sums stay far below 2^53, so nothing is lost.
		l.marks[w.own(b.Key)] = triage.Mark{N: b.Count, Max: int64(b.Max.Value), Sum: int64(b.Sum.Value)}
		l.max = max(l.max, int64(b.Max.Value))
	}
	return l, nil
}

// Try signs in and counts the agents with findings and their records. It is much cheaper than a read.
func (w *Wazuh) Try(ctx context.Context) (agents, records int, err error) {
	var l *look
	if _, err = w.inForm(ctx, nil, func() (*triage.Inventory, error) {
		l, err = w.look(ctx)
		return nil, err
	}); err != nil {
		return 0, 0, err
	}
	for _, m := range l.marks {
		records += m.N
	}
	return len(l.marks), records, nil
}

// ErrNoFindingsIndex means that no index has a name like the one that is asked for.
var ErrNoFindingsIndex = errors.New("no index has this name")

// Empty means that Wazuh has no findings at all, and that nothing shows that they were repaired.
type Empty struct{ Had, Open int }

// Short implements Refusal.
func (e *Empty) Short() string {
	if e.Had == 0 {
		return "Wazuh has no findings at all."
	}
	return "Wazuh has no findings at all any more, and nothing shows that they were repaired."
}

func (e *Empty) Error() string {
	if e.Had == 0 {
		return "Wazuh has no findings at all. Nothing is known about what it had before, so this proves nothing."
	}
	return fmt.Sprintf("Wazuh has no findings at all any more. Of the last %d, the installed programs do not show that %d were repaired, so all of them stay.", e.Had, e.Open)
}

// reallyEmpty believes an index without findings only when the installed programs show for each of the last ones that it
// was repaired. An index that was emptied, or whose scanner is off, looks the same otherwise.
func (r *round) reallyEmpty(ctx context.Context) error {
	if r.before == nil || r.before.Watch == nil {
		return &Empty{}
	}
	old := r.before.Watch
	had, open := r.before.Proven(Asker(ctx, r.Wazuh), func(h *triage.Host) bool {
		a := old.Agents[triage.AgentID(h.ID)]
		return a != nil && a.Look.N > 0 // the others were empty before, and are waited for one by one
	})
	if open > 0 {
		return &Empty{had, open}
	}
	// It has no number to go by. A new index will show by its name, or by lower ones.
	r.look.index, r.look.shards, r.look.max = old.Index, old.Shards, old.Max
	return nil
}

// notes is the number of what a read takes of each record. When a version takes more, everything is read once after the
// update. 1: the versions of the packages. 2: whether a record had no package. 3: which packages a finding comes from on
// its own host. 4: how many records have none on the whole site.
// See also marksSince in triage.
const notes = 4

// round is one run of Round.
type round struct {
	*Wazuh
	began  time.Time
	look   *look
	before *triage.Inventory // nil at the very first start
	next   *triage.Inventory
	watch  *triage.Watch
	list   []*wazuhAgent
}

// Round implements Listener.
func (w *Wazuh) Round(ctx context.Context, before *triage.Inventory, waiting []triage.Pending, asked bool) (*triage.Inventory, error) {
	return w.inForm(ctx, before, func() (*triage.Inventory, error) { return w.oneRound(ctx, before, waiting, asked) })
}

func (w *Wazuh) oneRound(ctx context.Context, before *triage.Inventory, waiting []triage.Pending, asked bool) (*triage.Inventory, error) {
	w.knowSystems(before)
	defer w.letGo()
	w.countLists(ctx)
	r := &round{Wazuh: w, began: w.Now(), before: before, next: before}
	var err error
	if r.look, err = w.look(ctx); err != nil {
		return nil, err
	}
	if r.look.empty {
		if err = r.reallyEmpty(ctx); err != nil {
			return nil, err
		}
	}
	var old *triage.Watch
	if before != nil {
		old = before.Watch
		reporting := before.AgentsReporting()
		if old != nil {
			// A host that is held has findings here, but whether it was empty at the last look is what counts.
			maps.DeleteFunc(reporting, func(id string, _ bool) bool { return old.Agents[id] == nil || old.Agents[id].Look.N == 0 })
		}
		if !r.look.empty {
			err = w.dropped(ctx, reporting, len(r.look.marks))
		}
		if err != nil {
			return nil, err
		}
	}
	now := r.look
	// The numbers begin again in a new index. Then no agent is as it was, so the full read only adds, and the rounds
	// after it read one agent after the other.
	fresh := old == nil || now.index != old.Index || now.shards != old.Shards || now.max < old.Max
	// Without an earlier look, a write that is not visible yet is a little below the highest number.
	r.watch = &triage.Watch{Index: now.index, Shards: now.shards, Max: now.max, Next: max(-1, now.max-window), Took: now.took, Agents: make(map[string]*triage.Reading, len(now.marks))}
	if !fresh {
		r.watch.Next = old.Next
	}
	if old != nil {
		// A clock that was ahead for a while must not put anything off until that time comes.
		past := func(at int64) int64 { return min(at, r.began.Unix()) }
		r.watch.Full, r.watch.Listed, r.watch.Drift = past(old.Full), past(old.Listed), old.Drift
		r.watch.Notes, r.watch.Checks = old.Notes, old.Checks
		for id, a := range old.Agents {
			known := *a
			known.Since, known.Moved, known.At, known.Tried = past(a.Since), past(a.Moved), past(a.At), past(a.Tried)
			r.watch.Agents[id] = &known
			r.see(id)
		}
	}
	if old == nil {
		r.watch.Listed = min(before.AgentsListed(), r.began.Unix()) // from before the rounds were turned on
	}
	news := false
	for id := range now.marks {
		news = news || old != nil && old.Agents[id] == nil
		r.see(id)
	}
	for _, a := range r.watch.Agents {
		a.Asked = a.Behind() && (a.Asked || asked)
	}
	if news {
		w.counted = time.Time{} // of a new host the whole list has to be known before Wazuh can lose a part of it
		w.countLists(ctx)
	}
	// How many CVEs have no package on the whole site is unknown when much was missing. Only a complete read counts them.
	if fresh || (r.watch.Notes < notes || before.Unnamed == nil) && w.tried.IsZero() || r.began.Sub(time.Unix(r.watch.Full, 0)) >= w.Pace.Full && r.began.Sub(w.tried) >= fullRetry {
		reading, done, mine := ctx, func() {}, true
		if w.Turn != nil {
			reading, done, mine = w.Turn(ctx)
		}
		switch {
		case mine:
			w.tried = r.began
			if err = r.full(reading, fresh); err == nil {
				w.tried = time.Time{}
			}
		case fresh:
			err = ErrTurn // there is nothing to go on from
		default:
			err = r.changed(ctx, waiting, old.Max) // the complete read has to wait
		}
		done()
	} else {
		err = r.changed(ctx, waiting, old.Max)
	}
	if err != nil && (ctx.Err() != nil || r.next == before) {
		return nil, err
	}
	for _, a := range r.watch.Agents {
		a.Moved, a.Asked = r.moved(a), a.Asked && a.Behind()
	}
	r.next.Watch = r.watch
	if failed := r.systems(ctx); failed != nil {
		if ctx.Err() != nil {
			return nil, failed
		}
		warnSystems(failed)
	}
	r.next.Updated = w.Now().UTC().Truncate(time.Millisecond)
	r.next.Records = 0
	for _, m := range now.marks {
		r.next.Records += m.N
	}
	triage.CarrySeen(before, r.next, waiting)
	return r.next, err
}

// dropFor is how long an index with far fewer agents has to stay like that before it is taken over. On a small site, a
// third of the hosts can be patched completely. Nothing closes by it: every host is held, and then its findings wait for
// a proof.
const dropFor = 24 * time.Hour

// dropped refuses an index that lost many agents. Those that were removed from Wazuh on purpose do not count.
func (w *Wazuh) dropped(ctx context.Context, before map[string]bool, now int) error {
	if !triage.Dropped(len(before), now) {
		w.fewer, w.fewerSince = 0, time.Time{}
		return nil
	}
	left := 0
	for _, a := range w.agents(ctx) {
		if before[a.ID] {
			left++
		}
	}
	if left > 0 && !triage.Dropped(left, now) {
		return nil
	}
	if w.fewer != now || w.fewerSince.IsZero() || w.fewerSince.After(w.Now()) {
		w.fewer, w.fewerSince = now, w.Now()
	}
	if left > 0 && w.Now().Sub(w.fewerSince) >= dropFor {
		slog.Warn("Far fewer agents have findings than before, and that has not changed for a day, so it is taken over. What went stays open until something proves that it was repaired.", "before", len(before), "now", now)
		return nil
	}
	return errors.New("large inventory drop")
}

// agent returns what is known about the records of an agent, to be changed.
func (r *round) agent(id string) *triage.Reading {
	a := r.watch.Agents[id]
	if a == nil {
		a = &triage.Reading{Since: r.began.Unix()}
		r.watch.Agents[id] = a
	}
	return a
}

// see notes the result of the look for an agent.
func (r *round) see(id string) {
	if a := r.agent(id); a.Look != r.look.marks[id] {
		a.Look, a.Since = r.look.marks[id], r.began.Unix()
	}
}

// moved returns since when an agent is behind.
func (r *round) moved(a *triage.Reading) int64 {
	if !a.Behind() {
		return 0
	}
	return cmp.Or(a.Moved, r.began.Unix())
}

// quiet tells whether the records of an agent stayed as they are since an earlier look.
func (r *round) quiet(a *triage.Reading) bool {
	need := r.Pace.Quiet
	if a.Look.N == 0 && a.Behind() {
		// Nothing looks like nothing: the records may have come and gone again in between. So it takes more looks.
		need *= 12
	}
	return r.began.Sub(time.Unix(a.Since, 0)) >= need
}

// full reads everything. Of a host that is changing at the moment, it only takes what is new.
func (r *round) full(ctx context.Context, fresh bool) error {
	r.list = r.agents(ctx)
	got, began := r.reader(r.list, r.before), r.Now()
	got.none = r.look.empty
	if err := got.everything(ctx, r.before != nil); err != nil {
		return err
	}
	settled := func(id string) bool {
		if a := r.watch.Agents[id]; a != nil {
			return r.quiet(a) && a.Look == got.mark(id)
		}
		return got.mark(id).N == 0 // it had nothing at both looks
	}
	if r.before == nil {
		settled = func(string) bool { return true }
	} else if r.before.Watch == nil {
		// There was no look before, so there has to be one after.
		after, err := r.Wazuh.look(ctx)
		if err != nil {
			return err
		}
		settled = func(id string) bool { return r.look.marks[id] == got.mark(id) && after.marks[id] == got.mark(id) }
	}
	for id := range got.marks {
		r.agent(id)
	}
	if r.before != nil {
		for n := range r.before.Hosts {
			if h := &r.before.Hosts[n]; !settled(triage.AgentID(h.ID)) {
				r.agent(triage.AgentID(h.ID))
				if err := got.keep(h); err != nil {
					return err
				}
			}
		}
	}
	part, err := got.finish()
	if err != nil {
		return err
	}
	if !fresh {
		r.watch.Drift = triage.Measure(r.before, part, func(h *triage.Host) bool {
			id := triage.AgentID(h.ID)
			a := r.before.Watch.Agents[id]
			if a == nil {
				a = &triage.Reading{}
			}
			// The look of this round has to show the same records too. An index that was made again after the look begins its
			// numbers again, and then other records can have the numbers of those that the findings come from.
			return h.HeldSince == "" && !a.Added && a.Data == got.mark(id) && r.look.marks[id] == got.mark(id)
		})
		r.watch.Next = r.before.Watch.Max
	}
	r.watch.Full, r.watch.Notes = began.Unix(), notes
	if r.list != nil {
		r.watch.Listed = began.Unix()
	}
	r.take(ctx, part, settled, began, true)
	for id, a := range r.watch.Agents {
		if !settled(id) {
			if fresh && a.Look.N > 0 && a.Data == a.Look {
				a.Added = true // the numbers are those of another index: that they are the same says nothing about its records
			}
			continue
		}
		a.Data, a.At, a.Added = got.mark(id), began.Unix(), false
		if a.Data.N+a.Look.N == 0 {
			delete(r.watch.Agents, id) // an agent without findings is as current as the full read
		}
	}
	return nil
}

// keep adds a host although nothing was read of it.
func (r *reader) keep(h *triage.Host) error {
	if r.b.Has(h.ID) {
		return nil
	}
	return r.b.AddHost(r.describe(triage.AgentID(h.ID), h.Name, h.OS))
}

// take merges what was read. The agents for which complete says so are replaced, the others can only gain.
func (r *round) take(ctx context.Context, part *triage.Inventory, complete func(id string) bool, at time.Time, full bool) {
	if r.next == nil {
		r.next = part
		return
	}
	how := make([]triage.How, len(part.Hosts))
	for m := range part.Hosts {
		if !complete(triage.AgentID(part.Hosts[m].ID)) {
			how[m] = triage.Grow
		}
	}
	triage.HoldShrunk(r.next, part, how, Asker(ctx, r.Wazuh), at)
	if !full {
		part.Agents = r.next.Agents
	}
	next, added := triage.Merge(r.next, part, how, full)
	for n, yes := range added {
		if yes {
			r.agent(triage.AgentID(next.Hosts[n].ID)).Added = true
		}
	}
	r.next = next
}

// changed reads the new records, then the agents that changed. It leaves what it does not finish to the next round.
func (r *round) changed(ctx context.Context, waiting []triage.Pending, last int64) error {
	copied := *r.before
	copied.Hosts = slices.Clone(copied.Hosts)
	r.next = &copied
	err := r.newRecords(ctx, last)
	if err == nil {
		r.refreshList(ctx)
		err = r.changedAgents(ctx, waiting)
	}
	if r.list != nil {
		err = errors.Join(err, r.describeAll())
	}
	return err
}

// refreshList reads the list of agents now and then, and when there are hosts that it does not explain yet.
func (r *round) refreshList(ctx context.Context) {
	due := r.began.Sub(time.Unix(r.watch.Listed, 0)) >= listEvery
	known := make(map[string]bool, len(r.next.Hosts)) // and whether one of its names looks removed
	for n := range r.next.Hosts {
		h := &r.next.Hosts[n]
		id := triage.AgentID(h.ID)
		known[id] = known[id] || h.Agent != nil && h.Agent.Status == "removed"
		due = due || h.Agent == nil
	}
	for id, removed := range known {
		// An agent that joined after the last list looks removed too, and so does one that has another name since then, or the
		// number of an earlier one. What it loses would be believed at once.
		a := r.watch.Agents[id]
		due = due || removed && a != nil && a.Behind()
	}
	for id := range r.look.marks {
		_, seen := known[id]
		due = due || !seen
	}
	if due {
		if r.list = r.agents(ctx); r.list != nil {
			r.watch.Listed = r.began.Unix()
		}
	}
}

// rest leaves the indexer to others for four times as long as a question took.
func (w *Wazuh) rest(ctx context.Context, took time.Duration) error {
	return w.Sleep(ctx, min(20*time.Second, 4*took))
}

func (r *round) worked() time.Duration { return r.Now().Sub(r.began) }

// newRecords adds what was written since the look before the last one. Not since the last one, whose highest number is
// last: a write can become visible after another with a higher number. With several parts, each has numbers of its own
// and no question can tell them apart, so there the new records wait until their host is read.
func (r *round) newRecords(ctx context.Context, last int64) error {
	if r.look.shards != 1 {
		return nil
	}
	got := r.reader(r.list, r.next)
	done := r.watch.Next
	var err error
	for done < r.look.max && r.worked() < r.Pace.Work/2 {
		var p page[wazuhRow]
		asked, end := r.Now(), min(done+window, r.look.max)
		err = r.send(ctx, http.MethodPost, "/"+r.form.findings+"/_search?"+onPrimary, r.form.columnQuery(object{"range": object{"_seq_no": object{"gt": done, "lte": end}}}, window), &p, time.Minute)
		if err == nil && (!p.complete() || p.Hits.Total.Value != len(p.Hits.Hits)) {
			err = errors.New("partial index result")
		}
		for i := range p.Hits.Hits {
			if err == nil {
				err = got.add(&p.Hits.Hits[i].Fields)
			}
		}
		if err != nil {
			err = r.ofNobody(ctx, r.form, r.form.findings, err)
			break
		}
		done = end
		if err = r.rest(ctx, r.Now().Sub(asked)); err != nil {
			break
		}
	}
	r.watch.Next, r.watch.NewRecords = min(done, last), got.rows
	if got.rows > 0 {
		r.take(ctx, got.b.Finish(r.Now()), func(string) bool { return false }, r.began, false)
	}
	return err
}

// changedAgents reads the agents that are due, those that waited longest first.
func (r *round) changedAgents(ctx context.Context, waiting []triage.Pending) error {
	again := r.again(waiting)
	// A complete read is overdue, so the last one failed. As long as nobody knows why, what is missing proves nothing:
	// hosts only gain findings, however long it takes.
	fails := r.began.Sub(time.Unix(r.watch.Full, 0)) >= r.Pace.Full
	type due struct {
		id       string
		since    int64
		complete bool
	}
	var list []due
	for id, a := range r.watch.Agents {
		a.Moved = r.moved(a)
		since := again[id]
		if a.Moved > 0 {
			since = a.Moved
		}
		// An agent that never comes to rest is read too, but what is missing then proves nothing.
		quiet, recent := r.quiet(a), func(at int64) bool { return r.began.Sub(time.Unix(at, 0)) < r.Pace.Rest }
		if since == 0 || !(quiet && a.Asked) && (recent(a.Tried) || !quiet && recent(since)) {
			continue
		}
		list = append(list, due{id, since, quiet})
	}
	slices.SortFunc(list, func(a, b due) int { return cmp.Or(cmp.Compare(a.since, b.since), cmp.Compare(a.id, b.id)) })
	most := 0
	for _, m := range r.look.marks {
		most += m.N
	}
	most = max(mostRecords, most/partOfAll)
	for len(list) > 0 && r.worked() < r.Pace.Work {
		var ids []string
		complete, records := map[string]bool{}, 0
		for len(list) > 0 && len(ids) < mostAgents && (len(ids) == 0 || records+r.look.marks[list[0].id].N <= most) {
			ids = append(ids, list[0].id)
			complete[list[0].id] = list[0].complete && !fails
			records += r.look.marks[list[0].id].N
			list = list[1:]
		}
		got, began := r.reader(r.list, r.next), r.Now()
		if err := got.all(ctx, "&"+onPrimary, object{"terms": object{r.form.id: bare(ids...)}}, true, r.rest); err != nil {
			return err
		}
		for id := range complete {
			// It changed after the look, so it is not at rest.
			complete[id] = complete[id] && got.mark(id) == r.look.marks[id]
		}
		for n := range r.next.Hosts {
			if _, read := complete[triage.AgentID(r.next.Hosts[n].ID)]; read {
				if err := got.keep(&r.next.Hosts[n]); err != nil {
					return err
				}
			}
		}
		r.take(ctx, got.b.Finish(r.Now()), func(id string) bool { return complete[id] }, began, false)
		for id, all := range complete {
			a := r.agent(id)
			a.Tried = began.Unix()
			a.Asked = a.Asked && !fails // nothing that is missing counts then, so reading it again soon is no use
			if all {
				a.Data, a.At, a.Added = got.mark(id), began.Unix(), false
			}
		}
		r.watch.AgentsRead += len(ids)
		if err := r.rest(ctx, r.Now().Sub(got.asked)); err != nil {
			return err
		}
	}
	return nil
}

// again returns the agents of which a second complete read is due although they did not change, and since when: to
// confirm that findings are gone, or that a list stays short.
func (r *round) again(waiting []triage.Pending) map[string]int64 {
	out := map[string]int64{}
	want := func(h *triage.Host, at time.Time) {
		if id := triage.AgentID(h.ID); !at.After(r.began) {
			out[id] = max(out[id], at.Unix())
			r.agent(id)
		}
	}
	reports := r.before.Reporting()
	for _, p := range waiting {
		if n := r.before.Host(p.Host); n >= 0 {
			if at := p.Due(r.Pace.Confirm, !reports[n]); at.After(r.before.ReadAt(&r.before.Hosts[n])) {
				want(&r.before.Hosts[n], at)
			}
		}
	}
	for n := range r.next.Hosts {
		h := &r.next.Hosts[n]
		since, err := time.Parse(time.RFC3339, h.HeldSince)
		switch {
		case err != nil:
		case h.Agent == nil || h.Agent.Status == "active":
			want(h, since.Add(triage.HoldFor))
		case h.Agent.Status == "removed":
			want(h, since)
		} // HoldShrunk goes on holding a host that is only disconnected.
	}
	return out
}

// describeAll gives every host the status of its agent now, and adds the agents that have no findings yet.
func (r *round) describeAll() error {
	now := r.reader(r.list, r.next)
	for n := range r.next.Hosts {
		h := &r.next.Hosts[n]
		seen := now.describe(triage.AgentID(h.ID), h.Name, h.OS)
		h.Agent, h.Group = seen.Agent, seen.Group
	}
	// Those that are there already must not be merged, because nothing was read of them.
	all := r.list
	now.list = slices.DeleteFunc(slices.Clone(all), func(a *wazuhAgent) bool { return r.next.Host(HostID(a.ID, a.Name)) >= 0 })
	now.known = nil // only what the list has: all others are there
	part, err := now.finish()
	if err != nil {
		return err
	}
	if len(part.Hosts) > 0 {
		r.next, _ = triage.Merge(r.next, part, make([]triage.How, len(part.Hosts)), false)
	}
	count := 0
	for _, a := range all {
		if !triage.IsManager(a.ID) {
			count++
		}
	}
	r.next.Agents = &count
	return nil
}
