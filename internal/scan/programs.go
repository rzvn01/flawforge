package scan

import (
	"cmp"
	"context"
	"errors"
	"iter"
	"log/slog"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Lister is a scanner that also knows which programs are installed. A finding that it lost is then not taken for fixed.
type Lister interface {
	// Installed returns the versions of the named programs by agent ID and program. An agent is missing when the scanner
	// has no programs of it at all. The answer is nil when there are no lists of programs, or none that the user may read.
	Installed(ctx context.Context, agents, names []string) (map[string]map[string][]string, error)
}

// Asker returns the question for triage. Without an answer, nothing is known about the agents.
func Asker(ctx context.Context, s Scanner) triage.Installed {
	l, ok := s.(Lister)
	if !ok {
		return nil
	}
	return func(agents, names []string) map[string]map[string][]string {
		lists, err := l.Installed(ctx, agents, names)
		if err != nil {
			if ctx.Err() == nil {
				slog.Warn("The installed programs could not be read. What Wazuh does not report any more waits until they can.", "detail", err.Error())
			}
			return map[string]map[string][]string{}
		}
		return lists
	}
}

// Wazuh 4.14 keeps the programs of all agents here.
const programIndex = "wazuh-states-inventory-packages-*"

// What is kept of the programs of one host, and of all hosts in one question.
const (
	mostVersions = 5000
	mostOfHost   = 1 << 20
	mostOfHosts  = 64 << 20
)

// versions collects the programs of hosts. A host that has more than anybody installs is left out, as if it had not been
// asked, so nothing that went from it counts as fixed.
type versions struct {
	of   map[string]map[string][]string
	n    map[string]int // versions
	size map[string]int // bytes
	all  int
	// What the names have in common with others, see triage.Alike. A pattern finds more.
	asked map[string]bool
}

func (v *versions) wants(name string) bool { return v.asked[triage.Alike(name)] }

// What one question has at most. The indexer takes 1,024 clauses by default, and each pattern can be one.
const (
	mostNames    = 1000
	mostPatterns = 200
)

// questions are about programs by their names, and those whose names differ only in numbers, which are other versions. A name
// that Wazuh has with a control character is found by a pattern too. On Windows, capitals and the kind of processor make no
// difference: the same program is spelled in several ways.
func questions(names []string, windows bool) (out []object) {
	of := func(name string) []string {
		if windows {
			return widePatterns(name)
		}
		if pattern := patternOf(name); pattern != "" {
			return []string{pattern}
		}
		return nil
	}
	var some []string
	patterns := map[string]bool{}
	ask := func() {
		if len(some) == 0 {
			return
		}
		any := []object{{"terms": object{"package.name": some}}}
		for _, pattern := range slices.Sorted(maps.Keys(patterns)) {
			wildcard := object{"value": pattern}
			if windows {
				wildcard["case_insensitive"] = true
			}
			any = append(any, object{"wildcard": object{"package.name": wildcard}})
		}
		if len(any) == 1 {
			out = append(out, any[0])
		} else {
			out = append(out, object{"bool": object{"should": any, "minimum_should_match": 1}})
		}
		some, patterns = nil, map[string]bool{}
	}
	for _, name := range names {
		mine := of(name)
		if len(some) == mostNames || len(patterns)+len(mine) > mostPatterns {
			ask()
		}
		some = append(some, name)
		for _, pattern := range mine {
			patterns[pattern] = true
		}
	}
	ask()
	return out
}

// widePatterns find a program of Windows under its other names: with other capitals and numbers, and with and without the
// kind of processor at its end. Other programs whose names only begin like that are not meant.
func widePatterns(name string) []string {
	pattern := strings.ReplaceAll(strings.ReplaceAll(literally.Replace(triage.WithoutNumbers(name)), string(unreadable), "?"), "#", "*")
	pattern = strings.ToLower(pattern)
	short := processor.ReplaceAllString(pattern, "")
	if strings.HasSuffix(short, "*") {
		return []string{short} // its end is any text already
	}
	if short != pattern && !strings.HasPrefix(pattern, short) {
		return []string{pattern, short} // it is in the middle
	}
	return []string{short, short + " (*"}
}

var processor = regexp.MustCompile(`\s*\((?:x\*|x\*_\*|amd\*|arm\*|\*-bit|\*bit)\)`)

var literally = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`)

// patternOf is empty for a name that has neither numbers nor control characters.
func patternOf(name string) string {
	pattern := strings.ReplaceAll(literally.Replace(triage.WithoutNumbers(name)), string(unreadable), "?")
	if name == triage.WithoutNumbers(name) {
		if !strings.ContainsRune(name, unreadable) {
			return ""
		}
		return pattern
	}
	return strings.ReplaceAll(pattern, "#", "*")
}

func (v *versions) add(host, name, version string) {
	list := v.of[host]
	if list == nil || slices.Contains(list[name], version) {
		return
	}
	size := len(name) + len(version) + 32
	v.n[host]++
	v.size[host] += size
	if v.all += size; v.n[host] > mostVersions || v.size[host] > mostOfHost || v.all > mostOfHosts {
		slog.Warn("The installed programs of a host are left out, because they are more than FlawForge reads. What Wazuh lost there stays open.", "agent", host)
		v.all -= v.size[host]
		delete(v.of, host)
		return
	}
	list[name] = append(list[name], version)
}

// Installed implements Lister.
func (w *Wazuh) Installed(ctx context.Context, agents, names []string) (map[string]map[string][]string, error) {
	got, err := w.installed(ctx, agents, names)
	if err != nil || len(got) > 0 {
		w.unread(ctx, err)
	}
	return got, err
}

// unread remembers whether the lists can be read.
func (w *Wazuh) unread(ctx context.Context, why error) {
	if w.Memory == nil || ctx.Err() != nil {
		return
	}
	if err := w.Memory.SetUnread(ctx, why); err != nil {
		slog.Warn("Saving whether the installed programs can be read failed", "detail", err.Error())
	}
}

var errListsGone = errors.New("the installed programs are not there any more")

func (w *Wazuh) installed(ctx context.Context, agents, names []string) (map[string]map[string][]string, error) {
	all := &versions{of: map[string]map[string][]string{}, n: map[string]int{}, size: map[string]int{}, asked: map[string]bool{}}
	for _, name := range names {
		all.asked[triage.Alike(name)] = true
	}
	out := all.of
	slices.Sort(agents)
	slices.Sort(names)
	if _, err := w.sizes(ctx); err != nil && !errors.Is(err, errNoIndex) {
		return nil, err
	}
	// What is not known to be another system is asked for as if it were Windows.
	others := slices.Clone(agents)
	others = slices.DeleteFunc(others, func(id string) bool { return w.maybeWindows(id) })
	agents = slices.DeleteFunc(agents, func(id string) bool { return !w.maybeWindows(id) })
	for some := range chunks(agents, others) {
		windows := w.maybeWindows(some[0])
		of := object{"terms": object{w.form.id: bare(some...)}}
		var got struct {
			page[struct{}]
			Aggregations struct {
				All struct {
					Count  int `json:"doc_count"`
					Nobody struct {
						Count int `json:"doc_count"`
					}
				}
				Agents struct {
					Buckets []sized
				}
			}
		}
		asked := w.Now()
		err := w.send(ctx, http.MethodPost, "/"+w.form.programs+"/_search", object{"size": 0, "query": of, "aggs": object{
			"all": object{"global": object{}, "aggs": object{"nobody": object{"missing": object{"field": w.form.id}}}}, "agents": object{"terms": object{"field": w.form.id, "size": mostAgents}}}}, &got, time.Minute)
		if err == nil && !got.complete() {
			err = errors.New("partial index result")
		}
		if errors.Is(err, errNoIndex) || err == nil && got.Aggregations.All.Count == 0 {
			if gone, err := w.missesPrograms(ctx); gone || err != nil {
				return nil, cmp.Or(err, errListsGone)
			}
			w.unable.Do(func() {
				slog.Warn("The indexer shows no installed programs, so nothing can prove that something was fixed. The user needs to read " + w.form.programs)
			})
			return nil, nil
		}
		if err == nil && got.Aggregations.All.Nobody.Count > 0 {
			err = w.ofNobody(ctx, w.form, w.form.programs, errNobody)
		}
		if err != nil {
			return nil, err
		}
		if err := w.sawLists(ctx); err != nil {
			return nil, err
		}
		w.name(got.Aggregations.Agents.Buckets)
		// A list that may be incomplete is as if nobody had asked: what is not in it would look removed.
		believed := map[string]bool{} // the others are a part, see triage.PartOfList
		if err := w.remember(ctx, got.Aggregations.Agents.Buckets, believed); err != nil {
			return nil, err
		}
		for _, b := range got.Aggregations.Agents.Buckets {
			if out[b.Key] = map[string][]string{}; !believed[b.Key] {
				out[b.Key][triage.PartOfList] = nil
			}
			if w.form.release == 5 {
				out[b.Key][triage.ListOf5] = nil
			}
		}
		if err := w.rest(ctx, w.Now().Sub(asked)); err != nil {
			return nil, err
		}
		for _, question := range questions(names, windows) {
			if err := w.versions(ctx, []object{of, question}, all); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// maybeWindows tells whether a host has Windows, or a system that nobody knows.
func (w *Wazuh) maybeWindows(agent string) bool {
	family := w.families[agent]
	return family == "" || strings.Contains(family, "Windows")
}

// chunks are the agents for one question each.
func chunks(lists ...[]string) iter.Seq[[]string] {
	return func(yield func([]string) bool) {
		for _, list := range lists {
			for some := range slices.Chunk(list, mostAgents) {
				if !yield(some) {
					return
				}
			}
		}
	}
}

// sawLists notes that there are lists of programs, once a day.
func (w *Wazuh) sawLists(ctx context.Context) error {
	if !w.listed.IsZero() && w.Now().Sub(w.listed) <= 24*time.Hour {
		return nil
	}
	if w.Memory != nil {
		if err := w.Memory.SetListed(ctx, w.Now()); err != nil {
			return err
		}
	}
	w.listed = w.Now()
	return nil
}

// missesPrograms tells whether there were lists of programs at any time, so that something is wrong without them. However
// long that lasts: nobody can tell a list that was turned off from one that nobody may read any more.
func (w *Wazuh) missesPrograms(ctx context.Context) (bool, error) {
	if !w.listed.IsZero() || w.Memory == nil {
		return !w.listed.IsZero(), nil
	}
	saved, err := w.Memory.Listed(ctx)
	return !saved.IsZero(), err
}

// onlyOnce are the types of packages that a host has in one version. Those of Python, Node.js and others can be there several
// times, in different folders.
var onlyOnce = map[string]bool{"deb": true, "rpm": true, "apk": true, "pacman": true, "pkg": true, "win": true}

func (w *Wazuh) versions(ctx context.Context, filter []object, out *versions) error {
	type row struct {
		Agent   []string `json:"agent.id"`
		NewID   []string `json:"wazuh.agent.id"` // in Wazuh 5
		Name    []string `json:"package.name"`
		Version []string `json:"package.version"`
		Type    []string `json:"package.type"`
	}
	total, received, asked := -1, 0, w.Now()
	return scroll(ctx, w, w.form.programs, "2m", "", object{"size": 5000, "sort": []string{"_doc"}, "track_total_hits": true, "_source": false, "stored_fields": "_none_",
		"docvalue_fields": []string{w.form.id, "package.name", "package.version", "package.type"}, "query": object{"bool": object{"filter": filter}}}, func(p *page[row]) (bool, error) {
		if !p.complete() {
			return false, errors.New("partial index result")
		}
		if total < 0 {
			total = p.Hits.Total.Value
		}
		for i := range p.Hits.Hits {
			r := &p.Hits.Hits[i].Fields
			if name := visibleName(first(r.Name)); out.wants(name) {
				agent := w.own(cmp.Or(first(r.Agent), first(r.NewID)))
				if list := out.of[agent]; list != nil {
					if several := list[triage.Several]; !onlyOnce[strings.ToLower(first(r.Type))] && !slices.Contains(several, name) {
						list[triage.Several] = append(several, name)
					}
				}
				out.add(agent, name, first(r.Version))
			}
		}
		if received += len(p.Hits.Hits); received >= total {
			return false, nil
		}
		if len(p.Hits.Hits) == 0 {
			return false, errors.New("incomplete scroll")
		}
		err := w.rest(ctx, w.Now().Sub(asked))
		asked = w.Now()
		return true, err
	})
}
