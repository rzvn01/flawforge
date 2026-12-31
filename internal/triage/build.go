package triage

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Record is what a scanner says about one package on one host. A CVE that a host has through several packages comes in
// several records and counts as one finding.
type Record struct {
	CVE       string
	Severity  Level    // one of Levels; anything else is Unknown
	Score     *float64 // CVSS, nil when there is none
	Package   string
	Version   string    // of the package on this host
	Condition string    // which versions have the flaw, such as "Package less than 130.0"
	Seen      time.Time // first detection, zero when unknown
	// The severity is not final yet.
	Evaluating bool
	System     bool // the scanner says that it is about the system itself, whatever its name
}

// Builder makes an inventory from records in any order. Hosts, CVEs and the hosts of a CVE keep the order in which they
// first appeared.
type Builder struct {
	inv      Inventory
	blocks   [][]entry // the findings so far; in blocks, because growing one slice would copy them all
	count    int
	slots    []uint32 // hash table of the findings: position + 1, or 0
	texts    *shelf
	families map[string]string
	names    []string          // of packages, the first one is empty
	number   map[string]uint32 // in names
	others   [][]other         // packages of findings that have more than one, in blocks for the same reason
	told     tellings
}

// other is one more package of a finding. While the inventory is finished, more is the next one of the same finding instead.
type other struct{ more, pkg uint32 }

type entry struct {
	cve, host uint32
	code, day uint16
	pkg       uint32 // the first one, in names
	told      uint32
	eval      uint8
}

const (
	blockSize = 1 << 16
	noDay     = math.MaxUint16

	unknownPackage = "Unknown package"
)

func NewBuilder() *Builder {
	return &Builder{
		inv:   Inventory{Unnamed: new(int), byID: map[string]int{}, byCVE: map[string]int{}},
		slots: make([]uint32, 1024), texts: newShelf(nil), families: map[string]string{}, names: []string{""}, number: map[string]uint32{"": 0},
	}
}

// After names the inventory in use. What the new one says too is in memory once.
func (b *Builder) After(old *Inventory) { b.texts = newShelf(old) }

// AddHost adds a host without findings, unless it is known already.
func (b *Builder) AddHost(h *Host) error {
	_, err := b.host(h)
	return err
}

// Has tells whether a host was added.
func (b *Builder) Has(id string) bool { return b.inv.Host(id) >= 0 }

func (b *Builder) host(h *Host) (int, error) {
	if h.ID == "" || h.Name == "" {
		return 0, errors.New("incomplete record: a host without ID or name")
	}
	n, ok := b.inv.byID[h.ID]
	if !ok {
		n = len(b.inv.Hosts)
		b.inv.Hosts = append(b.inv.Hosts, *h)
		b.inv.Hosts[n].N = n
		b.inv.byID[h.ID] = n
	}
	if b.inv.Hosts[n].Name != h.Name {
		return 0, errors.New("conflicting host identity: " + h.ID)
	}
	return n, nil
}

// Add adds one record of a host. The host is added with its first record and stays as it was then.
func (b *Builder) Add(h *Host, r *Record) error {
	if r.CVE == "" {
		return errors.New("incomplete record: no CVE")
	}
	n, err := b.host(h)
	if err != nil {
		return err
	}
	i, ok := b.inv.byCVE[r.CVE]
	if !ok {
		i = len(b.inv.CVEs)
		pkg := r.Package
		if pkg == "" {
			pkg = unknownPackage
		}
		b.inv.CVEs = append(b.inv.CVEs, CVE{ID: r.CVE, Pkg: b.texts.keep(pkg)})
		b.inv.byCVE[r.CVE] = i
	}
	c := &b.inv.CVEs[i]
	if r.Package != "" && r.Package != c.Pkg {
		c.Multiple = true
	}
	if r.Package != "" {
		family, ok := b.families[h.OS]
		if !ok {
			family = OSFamily(h.OS)
			b.families[h.OS] = family
		}
		at := slices.IndexFunc(c.Conditions, func(k Condition) bool { return k.Pkg == r.Package && k.Family == family })
		if at < 0 {
			at = len(c.Conditions)
			c.Conditions = append(c.Conditions, Condition{Words: b.texts.share(r.CVE, Words{Pkg: r.Package, Family: family, Noted: notedAll})})
		}
		k := &c.Conditions[at]
		w := *k.Words
		said, seen, system := w.say(r.Condition), w.sawVersion(r.Version), r.System && !w.System
		w.System = w.System || r.System
		if said || seen || system {
			k.Words = b.texts.share(r.CVE, w)
			b.texts.tidy(b.inv.CVEs)
		}
	}
	b.inv.Records++
	if r.Package == "" {
		*b.inv.Unnamed++
	}

	code := uint16(max(0, slices.Index(Levels, r.Severity)) * 128)
	if r.Score != nil && !math.IsNaN(*r.Score) && !math.IsInf(*r.Score, 0) {
		code += uint16(min(100, max(0, math.Round(*r.Score*10)))) + 1
	}
	day := uint16(noDay)
	if !r.Seen.IsZero() {
		day = uint16(min(noDay-1, max(0, r.Seen.Unix()/86400)))
	}
	before := b.count
	e := b.finding(uint32(i), uint32(n))
	e.code, e.day = max(e.code, code), min(e.day, day)
	pkg, ok := b.number[r.Package]
	if !ok {
		pkg = uint32(len(b.names))
		b.names = append(b.names, r.Package)
		b.number[r.Package] = pkg
	}
	switch {
	case b.count > before:
		e.pkg = pkg
	case e.pkg != pkg:
		if last := len(b.others) - 1; last < 0 || len(b.others[last]) == blockSize {
			b.others = append(b.others, make([]other, 0, blockSize))
		}
		last := &b.others[len(b.others)-1]
		*last = append(*last, other{b.slots[b.slot(uint32(i), uint32(n))] - 1, pkg})
	}
	if version := r.Version; !b.told.full {
		if !b.inv.Hosts[n].Windows() {
			version = ""
		}
		if b.count > before || e.told > 0 {
			e.told = b.told.add(e.told, b.texts.keep(r.Package), b.texts.keep(version), b.texts.keep(r.Condition))
		}
	}
	if r.Evaluating && e.eval < math.MaxUint8 {
		e.eval++
	}
	return nil
}

func (b *Builder) at(p uint32) *entry { return &b.blocks[p/blockSize][p%blockSize] }

// finding returns the entry of a CVE on a host and makes it when it is new.
func (b *Builder) finding(cve, host uint32) *entry {
	s := b.slot(cve, host)
	if b.slots[s] != 0 {
		return b.at(b.slots[s] - 1)
	}
	if b.count == len(b.slots)/4*3 {
		size := 2 * len(b.slots)
		b.slots = nil // free it before the larger one is made
		b.slots = make([]uint32, size)
		for p := range uint32(b.count) {
			e := b.at(p)
			b.slots[b.slot(e.cve, e.host)] = p + 1
		}
		s = b.slot(cve, host)
	}
	if b.count%blockSize == 0 {
		b.blocks = append(b.blocks, make([]entry, 0, blockSize))
	}
	last := &b.blocks[len(b.blocks)-1]
	*last = append(*last, entry{cve: cve, host: host, day: noDay})
	b.count++
	b.slots[s] = uint32(b.count)
	return &(*last)[len(*last)-1]
}

// slot returns the place of a finding in the hash table, or the free place where it belongs.
func (b *Builder) slot(cve, host uint32) int {
	h := (uint64(cve)<<32 | uint64(host)) * 0x9E3779B97F4A7C15
	mask := len(b.slots) - 1
	i := int(h>>32) & mask
	for b.slots[i] != 0 {
		if e := b.at(b.slots[i] - 1); e.cve == cve && e.host == host {
			break
		}
		i = (i + 1) & mask
	}
	return i
}

// Finish returns the inventory. Findings without a date, or with one in the future, count from today. The builder cannot be used afterwards.
func (b *Builder) Finish(now time.Time) *Inventory {
	inv := &b.inv
	b.slots = nil
	inv.Updated = now.UTC().Truncate(time.Millisecond)
	today := uint16(now.Unix() / 86400)
	inv.First = make([]uint32, len(inv.CVEs)+1)
	one := make([]bool, len(inv.CVEs)) // those with one package
	for _, block := range b.blocks {
		for _, e := range block {
			inv.First[e.cve+1]++
		}
	}
	for i := range inv.CVEs {
		inv.First[i+1] += inv.First[i]
		b.texts.complete(&inv.CVEs[i])
		one[i] = inv.CVEs[i].Single()
	}
	b.texts = nil
	next := slices.Clone(inv.First)
	inv.On, inv.Code, inv.Seen, inv.Eval = make([]uint32, b.count), make([]uint16, b.count), make([]uint16, b.count), make([]uint8, b.count)
	inv.Own = make([]uint16, b.count)
	told := make([]uint32, b.count)
	sets, alone, names := sets{}, make([]uint16, len(b.names)), []string{}
	// The first of the other packages of each finding, from 1; from the last to the first, so that they keep their order.
	var first []uint32
	if len(b.others) > 0 {
		first = make([]uint32, b.count)
	}
	for k, block := range slices.Backward(b.others) {
		for i := range slices.Backward(block) {
			finding := block[i].more
			block[i].more, first[finding] = first[finding], uint32(k*blockSize+i+1)
		}
	}
	at := uint32(0) // the entry
	for k, block := range b.blocks {
		b.blocks[k] = nil // it is not needed twice
		for _, e := range block {
			more := uint32(0)
			if first != nil {
				more = first[at]
			}
			at++
			p := next[e.cve]
			next[e.cve]++
			if e.day > today {
				e.day = today
			}
			inv.On[p], inv.Code[p], inv.Seen[p], inv.Eval[p], told[p] = e.host, e.code, e.day, e.eval, e.told
			switch {
			case more == 0 && e.pkg == 0:
				inv.Own[p] = nameless
			case one[e.cve] && more == 0:
				inv.Own[p] = only
			case more == 0:
				if alone[e.pkg] == 0 {
					alone[e.pkg] = sets.number([]string{b.names[e.pkg]})
				}
				inv.Own[p] = alone[e.pkg]
			default:
				names = append(names[:0], b.names[e.pkg])
				for more > 0 {
					o := b.others[(more-1)/blockSize][(more-1)%blockSize]
					names, more = append(names, b.names[o.pkg]), o.more
				}
				inv.Own[p] = sets.of(slices.Clone(names))
			}
			inv.CVEs[e.cve].Evaluating += int(e.eval)
		}
	}
	b.blocks = nil
	// The inventory is a part of the builder, so what this keeps stays in memory as long as the inventory.
	b.others, b.names, b.number, b.families = nil, nil, nil, nil
	b.told.finish(inv, told)
	b.told = tellings{}
	inv.Sets = sets.list
	inv.usedSets()
	return inv
}

var (
	release = regexp.MustCompile(`^(\d+)(\.\d+| SP\d+)?`)
	// Distributions that repair each minor release on its own, so that a fixed version of 15.5 says nothing about 15.6.
	minorCounts = regexp.MustCompile(`(?i)ubuntu|alpine|suse|\bsles\b`)
	version     = regexp.MustCompile(`\s+[\d(]`)
)

// OSFamily shortens the name of an operating system to its release: "Red Hat Enterprise Linux 9.4 (Plow)" is
// "Red Hat Enterprise Linux 9". Where each minor release has repairs of its own, it stays: "Ubuntu 22.04", "Alpine Linux
// 3.19", and "SUSE Linux Enterprise Server 15.5", which can also call itself 15 SP5.
func OSFamily(os string) string {
	name, rest := os, ""
	if at := version.FindStringIndex(os); at != nil {
		name, rest = os[:at[0]], os[at[1]-1:]
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return "Unknown"
	}
	m := release.FindStringSubmatch(rest)
	if m == nil {
		return name
	}
	if minorCounts.MatchString(name) {
		return name + " " + strings.Replace(m[0], " SP", ".", 1)
	}
	return name + " " + m[1]
}

// Reporting tells for each host whether it has findings. A host without any may be clean, or not report at all.
func (inv *Inventory) Reporting() []bool {
	out := make([]bool, len(inv.Hosts))
	for _, n := range inv.On {
		out[n] = true
	}
	return out
}

const timeText = "2006-01-02T15:04:05.000Z"

// Encode writes the format that Decode reads. Small frames keep the memory low.
func Encode(inv *Inventory) ([]byte, error) {
	var out bytes.Buffer
	zip, _ := gzip.NewWriterLevel(&out, gzip.BestSpeed)
	// Writing to memory does not fail.
	frame := func(text []byte) {
		start := out.Len()
		out.Write(make([]byte, 4))
		zip.Reset(&out)
		zip.Write(text)
		zip.Close()
		binary.BigEndian.PutUint32(out.Bytes()[start:], uint32(out.Len()-start-4))
	}
	hosts := inv.Hosts
	if hosts == nil {
		hosts = []Host{}
	}
	known := inv.snapshotKnown()
	head, err := json.Marshal(struct {
		Version   int     `json:"version"`
		Hosts     []Host  `json:"hosts"`
		Count     int     `json:"count"`
		Records   int     `json:"records,omitempty"`
		Agents    *int    `json:"agents"`
		Updated   string  `json:"updated"`
		LoadedDay int64   `json:"loadedDay"`
		Watch     *Watch  `json:"watch,omitempty"`
		Checks    *Checks `json:"checks,omitempty"`
		Past      []Past  `json:"past,omitempty"`
		Nameless  bool    `json:"nameless"` // it is noted where a record had no package
		Unnamed   *int    `json:"unnamed,omitempty"`
		Own       int     `json:"own,omitempty"` // see snapshotKnown

		Tellings []Telling `json:"tellings,omitempty"`
	}{2, hosts, inv.Count(), inv.Records, inv.Agents, inv.Updated.UTC().Format(timeText), inv.Updated.Unix() / 86400, inv.Watch, inv.Checks, inv.Past, true, inv.Unnamed, known, inv.Tellings})
	if err != nil {
		return nil, err
	}
	frame(head)
	var text []byte
	for i := range inv.CVEs {
		if i%256 == 0 {
			text = append(text[:0], '[')
		} else {
			text = append(text, ',')
		}
		if text, err = inv.appendCVE(text, i, known); err != nil {
			return nil, err
		}
		if i%256 == 255 || i == len(inv.CVEs)-1 {
			frame(append(text, ']'))
		}
	}
	return out.Bytes(), nil
}

func (inv *Inventory) appendCVE(text []byte, i, known int) ([]byte, error) {
	c := &inv.CVEs[i]
	var fix map[string]map[string]string
	var about []moreText
	for _, k := range c.Conditions {
		if k.Others+k.Versions != "" || k.System || k.Noted+k.Kept != notedBefore {
			about = append(about, moreText{k.Pkg, k.Family, k.Others, k.Versions, k.System, k.Noted, k.Kept})
		}
		if fix == nil {
			fix = map[string]map[string]string{}
		}
		if fix[k.Pkg] == nil {
			fix[k.Pkg] = map[string]string{}
		}
		fix[k.Pkg][k.Family] = k.Text
	}
	first, end := inv.First[i], inv.First[i+1]
	sets, own := inv.snapshotSets(i, known)
	head, err := json.Marshal(struct {
		ID         string                       `json:"id"`
		Pkg        string                       `json:"pkg"`
		Multiple   bool                         `json:"multiple,omitempty"`
		Evaluating int                          `json:"evaluating,omitempty"`
		Fix        map[string]map[string]string `json:"fix,omitempty"`
		About      []moreText                   `json:"about,omitempty"`
		Sets       [][]string                   `json:"sets,omitempty"` // of packages
		Own        []uint16                     `json:"own,omitempty"`  // for each row, the number of its set from 1, or 0
		Told       [][2]uint32                  `json:"told,omitempty"` // for some rows after each other, what their records said
	}{c.ID, c.Pkg, c.Multiple, c.Evaluating, fix, about, sets, own, packed(inv.toldOf(first, end))})
	if err != nil {
		return nil, err
	}
	text = append(text, head[:len(head)-1]...)
	text = appendPairs(append(text, `,"rows":`...), inv.On[first:end], inv.Code[first:end])
	text = appendPairs(append(text, `,"seen":`...), inv.On[first:end], inv.Seen[first:end])
	if c.Evaluating > 0 {
		var at []uint32
		var evals []uint16
		for k, n := range inv.Eval[first:end] {
			if n > 0 {
				at, evals = append(at, uint32(k)), append(evals, uint16(n))
			}
		}
		text = appendPairs(append(text, `,"evals":`...), at, evals)
	}
	if known == 2 { // then a 0 in "own" can be both, and the one that had no package is never proven
		comma, some := `,"nameless":[`, false
		for k := range int(end - first) {
			if inv.Nameless(int(first) + k) {
				text, comma, some = strconv.AppendUint(append(text, comma...), uint64(k), 10), ",", true
			}
		}
		if some {
			text = append(text, ']')
		}
	}
	return append(text, '}'), nil
}

// appendPairs writes [[host,value],...] by hand: there are millions of them.
func appendPairs(text []byte, on []uint32, values []uint16) []byte {
	text = append(text, '[')
	for k, n := range on {
		if k > 0 {
			text = append(text, ',')
		}
		text = append(text, '[')
		text = strconv.AppendUint(text, uint64(n), 10)
		text = append(text, ',')
		text = strconv.AppendUint(text, uint64(values[k]), 10)
		text = append(text, ']')
	}
	return append(text, ']')
}
