package triage

import (
	"slices"
	"strconv"
	"strings"
)

// heard keeps what is known about a program and its versions for the length of one call of StillThere. After a day of
// updates, hundreds of hosts wait with the same CVE in the same program, and to read all its versions again for each of
// them takes longer than everything else in a round. Nothing of it depends on the host, apart from its system, and nobody
// writes into it. Findings with equal programs share the list of them, see lost and PendingReader, so its place in memory
// says which one it is. While it is a key here, nothing else can get that place.
type heard struct {
	of map[subject]*said
	// What was found out about versions that are there.
	held map[presence]holding
	// Most CVEs of a program have the same versions and the same few limits.
	compared map[comparison]answer
	alike    map[twoVersions]bool
	// What the names of programs say.
	systems map[nameOn]bool
	odd     map[string]bool
	near    map[systemOf][]Program // see besides
}

type subject struct {
	program  *Program
	cve      string
	family   string // of the system of the host now
	upgraded bool
	order    Order
}

type presence struct {
	about *said
	now   Present
}

type holding struct {
	answer
	why string
}

// comparison is a version with the texts about the versions that have a flaw.
type comparison struct {
	version, texts string
	order          Order
}

type nameOn struct{ name, os string }

type twoVersions struct {
	one, version string
	order        Order
}

// mostHeard is far more than one CVE after the other needs, and little memory.
const mostHeard = 20000

// said is Pending.said. H may be nil.
func (h *heard) said(p *Pending, program *Program, open []Condition, family string, order Order) *said {
	if h == nil {
		out := p.said(program, open, family, nil)
		return &out
	}
	key := subject{program, p.CVE, family, p.upgraded(family), order}
	if known := h.of[key]; known != nil {
		return known
	}
	if h.of == nil || len(h.of) >= mostHeard {
		h.of, h.held = map[subject]*said{}, map[presence]holding{}
	}
	out := p.said(program, open, family, h)
	h.of[key] = &out
	return &out
}

// holds is Pending.holds with the result of said for the same finding and program. H may be nil.
func (h *heard) holds(p *Pending, program *Program, now Present, about *said, order Order) (answer, string) {
	if h == nil {
		return p.holds(program, now, *about, order, nil)
	}
	key := presence{about, now}
	if known, ok := h.held[key]; ok {
		return known.answer, known.why
	}
	a, why := p.holds(program, now, *about, order, h)
	if len(h.held) < 4*mostHeard {
		h.held[key] = holding{a, why}
	}
	return a, why
}

// compare is the function of that name. H may be nil.
func (h *heard) compare(version string, texts []string, o Order) answer {
	if h == nil {
		return compare(version, texts, o)
	}
	key := comparison{version, together(texts), o}
	known, ok := h.compared[key]
	if !ok {
		if h.compared == nil || len(h.compared) >= mostHeard {
			h.compared = map[comparison]answer{}
		}
		known = compare(version, texts, o)
		h.compared[key] = known
	}
	return known
}

// together makes one text of several that no others give.
func together(texts []string) string {
	var out strings.Builder
	for _, t := range texts {
		out.WriteString(strconv.Itoa(len(t)))
		out.WriteByte(0)
		out.WriteString(t)
	}
	return out.String()
}

// among is Order.among. H may be nil.
func (h *heard) among(o Order, list []string, version string) bool {
	if h == nil {
		return o.among(list, version)
	}
	return slices.ContainsFunc(list, func(one string) bool {
		key := twoVersions{one, version, o}
		known, ok := h.alike[key]
		if !ok {
			if h.alike == nil || len(h.alike) >= mostHeard {
				h.alike = map[twoVersions]bool{}
			}
			known = o.same(one, version)
			h.alike[key] = known
		}
		return known
	})
}

// aboutSystem is the function of that name. H may be nil.
func (h *heard) aboutSystem(name, os string) bool {
	if h == nil {
		return aboutSystem(name, os)
	}
	key := nameOn{name, os}
	known, ok := h.systems[key]
	if !ok {
		if h.systems == nil || len(h.systems) >= mostHeard {
			h.systems = map[nameOn]bool{}
		}
		known = aboutSystem(name, os)
		h.systems[key] = known
	}
	return known
}

func (h *heard) oddName(name string) bool {
	known, ok := h.odd[name]
	if !ok {
		if h.odd == nil || len(h.odd) >= mostHeard {
			h.odd = map[string]bool{}
		}
		known = OddName(name)
		h.odd[name] = known
	}
	return known
}
