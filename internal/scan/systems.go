package scan

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// systemPackages are the kinds of packages that a Linux system itself consists of.
var systemPackages = []string{"deb", "rpm", "apk", "pacman"}

type agentBuckets struct {
	Agents struct {
		Buckets []struct {
			Key  string
			Name struct{ Buckets []struct{ Key string } }
		}
	}
}

// systemsDue tells whether to ask about the systems again. The versions of the programs come with it, so without any it is due.
func (w *Wazuh) systemsDue(old *triage.Checks, now time.Time) bool {
	return now.Sub(w.asked) >= listEvery && (old == nil || old.Affected == nil || old.Dated == nil || now.Sub(time.Unix(old.At, 0)) >= listEvery || now.Unix() < old.At)
}

// systems asks which agents have a flaw of the system itself, and which have a list of programs. Wazuh marks the first with
// the category "OS", but only for Windows and macOS; on Linux, all of the system is packages.
func (w *Wazuh) systems(ctx context.Context, now time.Time) (*triage.Checks, error) {
	w.asked = now
	term := func(field string, values ...string) object { return object{"terms": object{field: values}} }
	finding := object{"exists": object{"field": "vulnerability.id"}}
	agents := func(more object) object {
		return object{"agents": object{"terms": object{"field": w.form.id, "size": 60000}, "aggs": more}}
	}
	var got struct {
		page[struct{}]
		Aggregations struct{ System, Programs agentBuckets }
	}
	ask := func() error {
		index, aggs := w.form.findings, object{"system": object{"filter": object{"bool": object{"filter": finding, "minimum_should_match": 1,
			"should": []object{term("vulnerability.category", "OS"), term("package.type", systemPackages...)}}}, "aggs": agents(object{})}}
		if !w.alone {
			index += "," + w.form.programs
			aggs["programs"] = object{"filter": object{"bool": object{"must_not": finding}}, "aggs": agents(object{"name": object{"terms": object{"field": w.form.name, "size": 1}}})}
		}
		return w.send(ctx, http.MethodPost, "/"+index+"/_search", object{"size": 0, "aggs": aggs}, &got, time.Minute)
	}
	err := ask()
	if errors.Is(err, errNoIndex) && !w.alone {
		w.alone = true
		err = ask()
	}
	if err == nil && !got.complete() {
		err = errors.New("partial index result")
	}
	if err != nil {
		return nil, err
	}
	c := &triage.Checks{At: now.Unix(), Own: map[string]bool{}, Release: w.form.release}
	for _, b := range got.Aggregations.System.Agents.Buckets {
		c.Own[w.own(b.Key)] = true
	}
	// No list at all means that this Wazuh has none, and nothing about its hosts.
	if list := got.Aggregations.Programs.Agents.Buckets; len(list) > 0 {
		c.Listed = make(map[string]string, len(list))
		for _, b := range list {
			if len(b.Name.Buckets) > 0 {
				c.Listed[w.own(b.Key)] = b.Name.Buckets[0].Key
			}
		}
	}
	return c, nil
}

// systems asks once an hour, for a round.
func (r *round) systems(ctx context.Context) error {
	old := r.watch.Checks
	if old == nil && r.before != nil {
		old = r.before.Asked() // from before the rounds were turned on
		r.watch.Checks = old
	}
	if lost, absent := r.lost(), r.withoutReported(); old != nil && !(maps.Equal(old.Lost, lost) && maps.Equal(old.Absent, absent) && old.Release == r.form.release) {
		same := *old // it is known every hour
		same.Lost, same.Absent, same.Release = lost, absent, r.form.release
		old, r.watch.Checks = &same, &same
	}
	if !r.systemsDue(old, r.began) {
		return r.addListed()
	}
	c, err := r.Wazuh.systems(ctx, r.began)
	if err != nil {
		return cmp.Or(err, r.addListed())
	}
	c.Lost, c.Absent = r.lost(), r.withoutReported()
	c.Fit, c.Affected = r.installedWithFindings(ctx, old, r.next)
	c.Dated = r.installedWithDates(ctx, old)
	r.watch.Checks = c
	if err := r.addListed(); err != nil {
		return err
	}
	c.Note(old, r.next)
	return nil
}

// systemsOf does the same for a full read, when there are no rounds. It returns nil when there never was an answer.
func (r *reader) systemsOf(ctx context.Context, before *triage.Inventory) (c, old *triage.Checks, err error) {
	if before != nil {
		old = before.Asked()
	}
	if now := r.Now(); r.systemsDue(old, now) {
		if c, err = r.Wazuh.systems(ctx, now); ctx.Err() != nil {
			return nil, nil, err
		}
		warnSystems(err)
	}
	if c == nil && old != nil {
		same := *old
		c = &same
	} else if c != nil {
		c.Fit, c.Affected = r.installedWithFindings(ctx, old, before)
		c.Dated = r.installedWithDates(ctx, old)
	}
	if c == nil {
		return nil, nil, nil
	}
	c.Lost, c.Absent, c.Release = r.lost(), r.withoutReported(), r.form.release
	c.Found = make(map[string]bool, len(r.marks))
	for id, m := range r.marks {
		c.Found[id] = m.N > 0
	}
	if r.list == nil && (before == nil || before.Agents == nil) {
		for _, id := range slices.Sorted(maps.Keys(c.Listed)) {
			if name := c.Listed[id]; !triage.IsManager(id) && !r.b.Has(HostID(id, name)) {
				if err := r.b.AddHost(r.describe(id, name, "Unknown")); err != nil {
					return nil, nil, err
				}
			}
		}
	}
	return c, old, nil
}

func warnSystems(err error) {
	if err != nil {
		slog.Warn("Which systems Wazuh checks could not be read. This is tried again in an hour.", "detail", err.Error())
	}
}

// addListed adds the hosts that only the lists of programs name, when there is no list of agents.
func (r *round) addListed() error {
	if r.watch.Checks == nil || r.next.Agents != nil {
		return nil
	}
	known := map[string]bool{}
	for n := range r.next.Hosts {
		known[triage.AgentID(r.next.Hosts[n].ID)] = true
	}
	var ids []string
	for id, name := range r.watch.Checks.Listed {
		if !triage.IsManager(id) && name != "" && !known[id] {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	slices.Sort(ids)
	part := r.reader(nil, r.before)
	for _, id := range ids {
		if err := part.b.AddHost(part.describe(id, r.watch.Checks.Listed[id], "Unknown")); err != nil {
			return err
		}
	}
	watch := r.next.Watch
	r.next, _ = triage.Merge(r.next, part.b.Finish(r.Now()), make([]triage.How, len(ids)), false)
	r.next.Watch, r.next.Agents = watch, nil
	return nil
}
