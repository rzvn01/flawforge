package triage

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"maps"
	"slices"
	"time"
)

// Verdicts remembers what the programs of a host said about a finding. Tens of thousands of findings can stay open for
// weeks because nothing proves that they are repaired, and to compare all their programs again takes a minute. The verdict
// is the same as long as everything is the same that it comes from, so that is what it is remembered under: nobody has to
// say when it does not count any more. How long a program has been missing is not a part of it: whoever asks watches that.
// It is also what saves the work inside of a transaction, where nobody else can
// save anything: the same question was asked right before.
//
// It is for one user at a time.
type Verdicts struct {
	known map[sum]remembered
	// Most verdicts are the same as many others, such as "this version is there and has the flaw".
	shared map[unproven]*verdict
}

// sum is short enough for a hundred thousand of them, and long enough that no two things have the same.
type sum [16]byte

type remembered struct {
	*verdict
	used int32 // in minutes since 1970
}

type verdict struct {
	Verdict
	left Left // without Why, which is long and only for those who look for a mistake
}

// unproven is a verdict without a proof.
type unproven struct {
	Verdict
	name, version, reason, limit string
	runs                         bool
}

func minute() int32 { return int32(time.Now().Unix() / 60) }

// forgetAfter is longer than the time until a host is asked for its programs again.
const forgetAfter = 24 * time.Hour

// basis knows the parts that many findings of one call share.
type basis struct {
	verdicts *Verdicts
	inv      *Inventory
	lists    map[string]map[string][]string
	common   []byte
	programs map[programs][]byte
	cves     map[string][]byte
	hosts    map[string][]byte
	heard    *heard
}

type programs struct {
	first *Program
	size  int
}

func (v *Verdicts) with(inv *Inventory, lists map[string]map[string][]string, h *heard) *basis {
	b := &basis{verdicts: v, inv: inv, lists: lists, heard: h}
	if v == nil {
		return b
	}
	if v.known == nil {
		v.known, v.shared = map[sum]remembered{}, map[unproven]*verdict{}
	}
	b.common = sumOf(lists == nil)
	b.programs, b.cves, b.hosts = map[programs][]byte{}, map[string][]byte{}, map[string][]byte{}
	return b
}

// verdict is that of Pending.verdictOrOpen, and that is the only thing that works one out.
func (b *basis) verdict(p *Pending) (Verdict, Left) {
	if b.verdicts == nil || b.lists != nil && b.lists[AgentID(p.Host)] == nil {
		return p.verdictOrOpen(b.inv, b.lists, b.heard) // nobody was asked, so there is nothing to compare
	}
	key := b.key(p)
	if known, ok := b.verdicts.known[key]; ok {
		if now := minute(); known.used != now {
			known.used = now
			b.verdicts.known[key] = known
		}
		left := known.left
		if left.Proof != nil {
			proof := *left.Proof
			proof.At = b.at(p)
			left.Proof = &proof
		}
		left.Missing = slices.Clone(left.Missing) // whoever gets it sorts it
		return known.verdict.Verdict, left
	}
	v, left := p.verdictOrOpen(b.inv, b.lists, b.heard)
	if left.Why != notCompared {
		short := left
		short.Why, short.Missing = "", slices.Clone(left.Missing)
		b.verdicts.known[key] = remembered{b.verdicts.share(&verdict{v, short}), minute()}
	}
	return v, left
}

// share returns the one that says the same, if there is one.
func (v *Verdicts) share(x *verdict) *verdict {
	if x.left.Proof != nil || len(x.left.Missing) > 0 || x.left.SideBySide != "" {
		return x
	}
	key := unproven{x.Verdict, x.left.Name, x.left.Version, x.left.Reason, x.left.Limit, x.left.Runs}
	if same := v.shared[key]; same != nil {
		return same
	}
	v.shared[key] = x
	return x
}

func (b *basis) at(p *Pending) time.Time {
	if b.inv == nil {
		return time.Time{}
	}
	if n := b.inv.Host(p.Host); n >= 0 {
		return b.inv.ReadAt(&b.inv.Hosts[n])
	}
	return b.inv.Updated
}

func (b *basis) sumOfPrograms(all []Program) []byte {
	which := programs{size: len(all)}
	if which.size > 0 {
		which.first = &all[0]
	}
	list, ok := b.programs[which]
	if !ok {
		list = sumOf(all)
		b.programs[which] = list
	}
	return list
}

// key stands for everything that Pending.verdictOrOpen looks at, apart from the time of the read.
func (b *basis) key(p *Pending) sum {
	list, besides := b.sumOfPrograms(p.Programs), b.sumOfPrograms(p.Besides)
	cve, ok := b.cves[p.CVE]
	if !ok {
		var open []any
		if b.inv != nil {
			for _, c := range b.inv.words(p.CVE) {
				if c.SaidBy()&ByWazuh != 0 {
					open = append(open, c.Words)
				}
			}
		}
		cve = sumOf(p.CVE, open)
		b.cves[p.CVE] = cve
	}
	host, ok := b.hosts[p.Host]
	if !ok {
		os, kernel := "", (*Uname)(nil)
		if b.inv != nil {
			if n := b.inv.Host(p.Host); n >= 0 {
				if h := &b.inv.Hosts[n]; h.Agent != nil {
					os, kernel = h.OS, h.Agent.Kernel
				} else {
					os = h.OS
				}
			}
		}
		installed, listed := b.lists[AgentID(p.Host)]
		host = sumOf(os, kernel, listed, installed, b.inv.sideBySideOn(p.Host))
		b.hosts[p.Host] = host
	}
	h := sha256.New()
	for _, part := range [][]byte{b.common, list, besides, cve, host} {
		h.Write(part)
	}
	for _, text := range []string{p.Family, p.Program, p.Version, p.SideBySide, p.AwayOf} {
		var size [8]byte
		binary.LittleEndian.PutUint64(size[:], uint64(len(text)))
		h.Write(size[:])
		h.Write([]byte(text))
	}
	if p.Grave {
		h.Write([]byte{1})
	}
	if p.Shown {
		h.Write([]byte{2})
	}
	if b.inv.has(p) {
		h.Write([]byte{3})
	}
	return sum(h.Sum(nil)[:len(sum{})])
}

func sumOf(parts ...any) []byte {
	text, err := json.Marshal(parts)
	if err != nil {
		panic(err) // texts, numbers and lists of them
	}
	all := sha256.Sum256(text)
	return all[:]
}

// forget drops what nobody has needed for a long time.
func (v *Verdicts) forget() {
	if v == nil {
		return
	}
	before, now := len(v.known), minute()
	maps.DeleteFunc(v.known, func(_ sum, x remembered) bool { return now-x.used > int32(forgetAfter/time.Minute) })
	if len(v.known) < before { // a map does not become smaller by itself
		rest := v.known
		v.known, v.shared = make(map[sum]remembered, len(rest)), map[unproven]*verdict{}
		for key, x := range rest {
			v.known[key] = remembered{v.share(x.verdict), x.used}
		}
	}
}
