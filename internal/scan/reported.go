package scan

import (
	"context"
	"errors"
	"hash/fnv"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Wazuh takes the program of a finding from the list of its host. So what it reports now has to be in that list. When it
// is not, one of the two is out of date, and what is missing in the list proves nothing: neither for this finding nor for
// any other of the host. After a removal, the list can be ahead of the findings, by minutes or, on a busy server, by hours.
// So one look is only a doubt. What FlawForge knows can be older still: it reads a host again only when that has been quiet.
//
// When a second look finds it too, a part of the list can be lost. That Wazuh loses the finding as well later proves
// nothing. But somebody can also have removed the program. Then a few are missing, everything else fits, and the list is
// believed again after shortFor. A cut takes without looking, so of the reported programs it takes about the same share as
// of all. When that is a tenth or more, or anything else says that the list was cut, it is a part until it has them again.

// fewRemoved is how many reported programs somebody is thought to have removed, however few are reported.
const fewRemoved = 2

// mostReported is how many names one question has, in the filters of all its hosts together.
const mostReported = 20000

// reported are the programs with findings of each agent, sorted, and a mark that changes with them. Those with an odd name
// are left out: the indexer would refuse the question about all hosts because of one of them.
func reported(inv *triage.Inventory) (names map[string][]string, marks map[string]uint64) {
	names, marks = inv.ReportedPrograms(), map[string]uint64{}
	for id, list := range names {
		list = slices.DeleteFunc(list, triage.OddName)
		names[id] = list
		h := fnv.New64a()
		for _, name := range list {
			h.Write([]byte(name))
			h.Write([]byte{0})
		}
		marks[id] = h.Sum64()
	}
	return names, marks
}

// lookForReported finds the lists that are without a program that is reported now. A host is asked for again only when
// what is reported or the length of its list has changed, or while something is missing. One question says for many hosts how
// many of the names each list has, and only when that is not all, they are asked for by name.
func (w *Wazuh) lookForReported(ctx context.Context) error {
	if w.known == nil {
		return nil
	}
	names, marks := reported(w.known)
	held, changing := map[string]bool{}, map[string]bool{}
	for n := range w.known.Hosts {
		h := &w.known.Hosts[n]
		held[triage.AgentID(h.ID)], changing[triage.AgentID(h.ID)] = h.HeldSince != "", w.known.Behind(h)
	}
	next, changed, ask := make(map[string]ListSize, len(w.lists)), false, []string{}
	now := map[string][]string{} // what is reported, without what was missing before
	for id, s := range w.lists {
		next[id] = s
		if held[id] {
			continue // its findings are those of before
		}
		now[id] = names[id]
		if s.AbsentSure {
			names[id] = slices.Compact(slices.Sorted(slices.Values(append(slices.DeleteFunc(strings.Split(s.Absent, "\n"), triage.OddName), names[id]...))))
		}
		if len(names[id]) == 0 {
			if s.Absent != "" || s.Told != 0 {
				s.absentAs(ListSize{})
				next[id], changed = s, true
			}
		} else if s.Absent != "" || s.Told != marks[id] || s.ToldOf != s.Last {
			ask = append(ask, id)
		}
	}
	slices.Sort(ask)
	at := w.Now().Unix()
	for len(ask) > 0 {
		n, size := 0, 0
		for n < len(ask) && n < mostAgents && (n == 0 || size+len(names[ask[n]]) <= mostReported) {
			size += len(names[ask[n]])
			n++
		}
		some := ask[:n]
		ask = ask[n:]
		has, err := w.howManyReported(ctx, some, names)
		if err != nil {
			return err
		}
		there := &versions{of: map[string]map[string][]string{}, n: map[string]int{}, size: map[string]int{}, asked: map[string]bool{}}
		var all []string
		for _, id := range some {
			if has[id] < len(names[id]) {
				there.of[id], all = map[string][]string{}, append(all, names[id]...)
			}
		}
		slices.Sort(all)
		for _, name := range all {
			there.asked[triage.Alike(name)] = true
		}
		if len(all) > 0 {
			of := object{"terms": object{w.form.id: bare(slices.Sorted(maps.Keys(there.of))...)}}
			for _, question := range questions(slices.Compact(all), false) {
				if err := w.versions(ctx, []object{of, question}, there); err != nil {
					return err
				}
			}
		}
		for _, id := range some {
			s, missing := next[id], []string(nil)
			if has[id] < len(names[id]) {
				if list, known := there.of[id]; known {
					missing = slices.DeleteFunc(slices.Clone(names[id]), func(name string) bool { return len(list[name]) > 0 })
				} else {
					missing = names[id] // more than anybody reads
				}
			}
			// The findings are those of now when Wazuh was looked at since the first doubt and nothing has changed on the host.
			current := !changing[id] && w.known.Updated.Unix() > s.AbsentSince
			s.absent(missing, slices.ContainsFunc(missing, func(name string) bool { return slices.Contains(now[id], name) }), current, len(names[id]), at, w.Pace.Confirm)
			s.Told, s.ToldOf = marks[id], s.Last
			next[id], changed = s, true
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

// absent notes which programs are missing in a list although they are reported, or were. Reported tells whether one of them
// still is, as far as FlawForge knows, current that it knows what Wazuh has now, and all is how many were looked for.
func (s *ListSize) absent(missing []string, reported, current bool, all int, at int64, confirm time.Duration) {
	fit := s.AbsentFit
	if fit > 0 { // of a long gap, only a part counts
		fit = min(at, fit+max(0, at-s.AbsentSeen-int64(mostOfGap/time.Second)))
	}
	switch {
	case len(missing) == 0:
		s.absentAs(ListSize{Told: s.Told, ToldOf: s.ToldOf})
		return
	case s.Absent == "" || s.AbsentSince > at:
		s.AbsentSince = at
	case reported && current && at-s.AbsentSince >= twoLooks:
		s.AbsentSure = true
	}
	// Later fewer are reported, and a share of those says nothing.
	s.AbsentMany = s.AbsentMany || reported && len(missing) > fewRemoved && len(missing)*10 >= all || much(s.N, s.Last) || s.Lacks > 0
	s.Absent, s.AbsentSeen = strings.Join(missing[:min(len(missing), fewRemoved+1)], "\n"), at
	switch {
	case reported || s.AbsentMany:
		s.AbsentFit = 0
	case fit == 0 || fit > at:
		s.AbsentFit = at
	case at-fit >= int64(max(shortFor, confirm)/time.Second):
		s.absentAs(ListSize{Told: s.Told, ToldOf: s.ToldOf})
	default:
		s.AbsentFit = fit
	}
}

// absentAs takes over what is known about missing programs.
func (s *ListSize) absentAs(o ListSize) {
	s.Absent, s.AbsentSince, s.AbsentSure, s.AbsentMany, s.AbsentFit, s.AbsentSeen, s.Told, s.ToldOf = o.Absent, o.AbsentSince, o.AbsentSure, o.AbsentMany, o.AbsentFit, o.AbsentSeen, o.Told, o.ToldOf
}

// howManyReported counts how many of its reported names the list of each host has.
func (w *Wazuh) howManyReported(ctx context.Context, agents []string, names map[string][]string) (map[string]int, error) {
	var got struct {
		page[struct{}]
		Aggregations struct {
			Reported struct {
				Buckets map[string]struct {
					Names struct{ Value int }
				}
			}
		}
	}
	filters := object{}
	for _, id := range agents {
		filters[id] = object{"bool": object{"filter": []object{{"term": object{w.form.id: triage.OwnID(id)}}, {"terms": object{"package.name": names[id]}}}}}
	}
	err := w.send(ctx, http.MethodPost, "/"+w.form.programs+"/_search", object{"size": 0, "query": object{"terms": object{w.form.id: bare(agents...)}}, "aggs": object{"reported": object{
		"filters": object{"filters": filters}, "aggs": object{"names": object{"cardinality": object{"field": "package.name", "precision_threshold": 40000}}}}}}, &got, time.Minute)
	if err == nil && !got.complete() {
		err = errors.New("partial index result")
	}
	if err != nil {
		return nil, err
	}
	out := make(map[string]int, len(agents))
	for id, b := range got.Aggregations.Reported.Buckets {
		out[id] = b.Names.Value
	}
	return out, nil
}

// withoutReported says for the pages which lists are surely without a program that was reported, and when that ends.
func (w *Wazuh) withoutReported() (out map[string]triage.Without) {
	for id, s := range w.lists {
		if !s.AbsentSure {
			continue
		}
		if out == nil {
			out = map[string]triage.Without{}
		}
		name, _, _ := strings.Cut(s.Absent, "\n")
		x := triage.Without{Name: name}
		if s.AbsentFit > 0 {
			x.Until = time.Unix(s.AbsentFit, 0).Add(max(shortFor, w.Pace.Confirm)).UTC().Format(time.DateOnly)
		}
		out[id] = x
	}
	return out
}
