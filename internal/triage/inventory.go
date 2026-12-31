// Package triage holds the findings in memory and works out which decision applies to each of them.
package triage

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
)

var Levels = []Level{"Unknown", "Low", "Medium", "High", "Critical"}

type Host struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Group string `json:"group"`
	OS    string `json:"os"`
	// Position in Inventory.Hosts.
	N     int    `json:"n"`
	Agent *Agent `json:"wazuh,omitempty"`
	// A host that had findings once and has none now is clean; one that never had any may just not report.
	HadFindings bool `json:"hadFindings,omitempty"`
	// Since when the findings of an earlier read are kept because the scanner is rewriting them.
	HeldSince string `json:"heldSince,omitempty"`
	// The last complete read did not replace its findings. The lists of versions can lack those of this host, see Words.Kept.
	Kept bool   `json:"kept,omitempty"`
	Kind string `json:"kind,omitempty"` // image or app; empty for a host

	// What the reports of scanners add, see Join.
	By   uint8  `json:"-"` // the scanners that see it, as in Inventory.By; 0 for Wazuh alone
	Also *Known `json:"-"`
	// What an image is among its versions; nil for hosts and apps.
	Image *Image `json:"image,omitempty" about:"Only for images: which version it is."`
}

// Image tells which version of an image a "host" is.
type Image struct {
	Name   string    `json:"name" about:"Without the tag. It is the value of a decision with the scope image."`
	At     time.Time `json:"at" about:"When it was built or pushed; without dated, when a scanner saw it first."`
	Dated  bool      `json:"dated"`
	Runs   bool      `json:"runs" about:"A cluster is known to run it."`
	Newest bool      `json:"newest" about:"No newer version of the same line is known."`
	Older  bool      `json:"older" about:"There is a newer version, and nothing is known to run this one."`
	As     string    `json:"as,omitempty" about:"ID of the image that is the same build and stands for both in lists with versions=newest."`
	Before string    `json:"before,omitempty" about:"ID of the version before."`
	// Findings of a version that was replaced, although nobody has shown that the newer one repaired them.
	Unproven int    `json:"unproven,omitempty" about:"A newer version does not have so many of its findings, but nothing shows that they were repaired. So they stay open here, and older is false."`
	Build    string `json:"-"`
}

// Again tells whether the findings of an image are counted with another version of it already, or with another tag.
func (h *Host) Again() bool { return h.Image != nil && (h.Image.Older || h.Image.As != "") }

// Agent is what the scanner knows about the program that reports for a host.
type Agent struct {
	Status   AgentStatus `json:"status"`
	LastSeen string      `json:"lastSeen,omitempty"`
	Groups   []string    `json:"groups"`
	IP       string      `json:"ip,omitempty"`
	Version  string      `json:"version,omitempty"`
	Kernel   *Uname      `json:"kernel,omitempty" about:"Of a Linux host: the kernel that runs."`
	// Since when it is missing in the list of agents, while that proves nothing yet.
	Unlisted string `json:"unlisted,omitempty"`
}

type CVE struct {
	ID       string
	Pkg      string
	Multiple bool
	// Per operating system family, the version that fixes the CVE in its main package.
	Fixes map[string]*Fix
	// What the scanner says about the fix, for every package. Sorted by package, then family.
	Conditions []Condition
	// How many records the scanner still marks as under evaluation: the sum of Eval.
	Evaluating int
}

// Condition is the text of the scanner about the versions of a package that have the flaw. The same package has another
// fixing version on each operating system family.
type Condition struct {
	*Words
	By uint8 // the scanners that say so, as in Inventory.By; 0 for Wazuh alone
}

// mostVersions is how much is kept of them for a package, in bytes. A few programs have a version of their own on
// nearly every host.
const mostVersions = 4000

func hasLine(list, line string) bool {
	for line != "" && len(list) >= len(line) {
		at := strings.Index(list, line)
		if at < 0 {
			return false
		}
		end := at + len(line)
		if (at == 0 || list[at-1] == '\n') && (end == len(list) || list[end] == '\n') {
			return true
		}
		list = list[end:]
	}
	return false
}

func withLine(list, line string) string {
	if list == "" || line == "" {
		return list + line
	}
	return list + "\n" + line
}

func linesOf(list string) []string {
	if list == "" {
		return nil
	}
	return strings.Split(list, "\n")
}

// say adds a text about the versions with the flaw.
func (c *Words) say(text string) (changed bool) {
	if text == "" || text == c.Text || hasLine(c.Others, text) {
		return false
	}
	if c.Text == "" {
		c.Text = text
		return true
	}
	higher := func(a, b string) bool {
		x, y := FixedIn(a), FixedIn(b)
		if x == nil || y == nil {
			return x != nil && y == nil || (x == nil) == (y == nil) && a > b
		}
		return cmp.Or(OrderOf(c.Family).Rank(x.Version, y.Version), strings.Compare(a, b)) > 0
	}
	if higher(text, c.Text) {
		c.Text, text = text, c.Text
	}
	others := append(linesOf(c.Others), text)
	slices.Sort(others)
	c.Others = strings.Join(others, "\n")
	return true
}

// texts are all that is said about the versions with the flaw.
func (c *Words) texts() []string {
	if c.Text == "" {
		return nil
	}
	return append([]string{c.Text}, linesOf(c.Others)...)
}

// SaidBy returns the scanners that name the package.
func (c *Condition) SaidBy() uint8 { return cmp.Or(c.By, ByWazuh) }

type Fix struct {
	Version string `json:"version"`
	Exact   bool   `json:"exact"`
}

// Inventory is everything that is known about the findings. A finding is a CVE on a host; it takes eleven bytes.
// The findings of CVE i are those from First[i] up to First[i+1] in the five slices, which share their positions.
type Inventory struct {
	Hosts []Host
	CVEs  []CVE
	First []uint32
	On    []uint32 // host number
	Code  []uint16 // severity * 128 + score * 10 + 1
	Seen  []uint16 // day of the first detection, counted from 1970
	Eval  []uint8  // records that the scanner still marks as under evaluation, at most 255
	Own   []uint16 // which of the Sets of packages the finding comes from, see NamesAt
	Sets  [][]string

	Told     []uint32 // what its own records said, see Telling; nil when nobody noted it
	Tellings []Telling

	// Lines tells which version of an image each one is when only some hosts exist. Nil when nobody can say it.
	Lines func(own func(host string) bool) map[string]*Image

	Updated time.Time // when the last read that changed something was complete
	Records int       // records of the scanner behind the findings
	Agents  *int      // number of agents, when the scanner tells
	// The most records without a package that a read has seen. Nil when there was no complete read that counted them. See
	// Settled.
	Unnamed *int
	Watch   *Watch  // what it takes to read only what changed; nil when every read is a full one
	Checks  *Checks // which systems the scanner checks, when every read is a full one; otherwise it is in Watch
	Past    []Past  // hosts that left lately

	// What each of several Wazuh servers knows, the first one first. Nil with one server. See Combine.
	Parts      []Part
	twins      map[string][]string // of the hosts that several of them know, their IDs there
	twinAgents map[string][]string // the same for the agent IDs

	joined // what the reports of other scanners add
	kept   kept
	all    *Inventory // of every Wazuh server, while the findings of one are judged. See Hearing

	lost     map[int]*Loss // by position, see SetLost
	lostCVEs map[int]bool

	byID, byCVE map[string]int
}

// Host returns the position of a host, or -1. An ID that the host had before leads to it too.
func (inv *Inventory) Host(id string) int {
	if n := find(inv.byID, id); n >= 0 || inv.Former == nil {
		return n
	}
	return find(inv.byID, inv.Former[id])
}

// CVE returns the position of a CVE, or -1.
func (inv *Inventory) CVE(id string) int { return find(inv.byCVE, id) }

func find(m map[string]int, key string) int {
	if i, ok := m[key]; ok {
		return i
	}
	return -1
}

// Finding returns the position of the finding of a CVE on a host, or -1.
func (inv *Inventory) Finding(cve, host int) int {
	for p := inv.First[cve]; p < inv.First[cve+1]; p++ {
		if int(inv.On[p]) == host {
			return int(p)
		}
	}
	return -1
}

// Without returns the inventory without some findings.
func (inv *Inventory) Without(list []Change) *Inventory {
	gone := map[[2]int]bool{}
	for _, c := range list {
		if i, n := inv.CVE(c.CVE), inv.Host(c.Host); i >= 0 && n >= 0 {
			gone[[2]int{i, n}] = true
		}
	}
	if len(gone) == 0 {
		return inv
	}
	next := *inv
	next.CVEs, next.First = make([]CVE, 0, len(inv.CVEs)), make([]uint32, 1, len(inv.First))
	next.On, next.Code, next.Seen, next.Eval, next.Own, next.Told = nil, nil, nil, nil, nil, nil
	for i, c := range inv.CVEs {
		c.Evaluating = 0
		start := len(next.On)
		for p := inv.First[i]; p < inv.First[i+1]; p++ {
			if gone[[2]int{i, int(inv.On[p])}] {
				continue
			}
			next.On, next.Code, next.Seen, next.Eval = append(next.On, inv.On[p]), append(next.Code, inv.Code[p]), append(next.Seen, inv.Seen[p]), append(next.Eval, inv.Eval[p])
			next.Own, next.Told = append(next.Own, inv.ownOf(p, p+1)...), append(next.Told, inv.toldAt(int(p)))
			c.Evaluating += int(inv.Eval[p])
		}
		if len(next.On) > start {
			next.CVEs, next.First = append(next.CVEs, c), append(next.First, uint32(len(next.On)))
		}
	}
	next.index()
	return &next
}

func (inv *Inventory) index() {
	inv.byID, inv.byCVE = make(map[string]int, len(inv.Hosts)), make(map[string]int, len(inv.CVEs))
	for n := range inv.Hosts {
		inv.Hosts[n].N = n
		inv.byID[inv.Hosts[n].ID] = n
	}
	for i := range inv.CVEs {
		inv.byCVE[inv.CVEs[i].ID] = i
	}
}

func (inv *Inventory) Count() int { return len(inv.On) }

var (
	strictBound = regexp.MustCompile(`(?i)less than ([0-9][\w.+:~-]*)`)
	looseBound  = regexp.MustCompile(`(?i)less than or equal to ([0-9][\w.+:~-]*)`)
)

// FixedIn reads the fixing version from the condition text of Wazuh. "Less than X" means X fixes it; after "less than or
// equal to X" only a later, unnamed version does.
func FixedIn(condition string) *Fix {
	if m := strictBound.FindStringSubmatch(condition); m != nil {
		return &Fix{m[1], true}
	}
	if m := looseBound.FindStringSubmatch(condition); m != nil {
		return &Fix{m[1], false}
	}
	return nil
}

// Decode reads a stored snapshot: gzip frames of JSON, each with its length in front.
func Decode(data []byte) (*Inventory, error) { return DecodeAfter(data, nil) }

// DecodeAfter does the same next to the inventory in use, or nil. What both say is in memory once.
func DecodeAfter(data []byte, old *Inventory) (*Inventory, error) {
	var zip *gzip.Reader
	var text bytes.Buffer
	next := func(into any) error {
		if len(data) < 4 {
			return errors.New("truncated snapshot")
		}
		size := int(binary.BigEndian.Uint32(data))
		if size > len(data)-4 {
			return errors.New("truncated snapshot")
		}
		src := bytes.NewReader(data[4 : 4+size])
		data = data[4+size:]
		var err error
		if zip == nil {
			zip, err = gzip.NewReader(src)
		} else {
			err = zip.Reset(src)
		}
		if err != nil {
			return err
		}
		text.Reset()
		if _, err = io.Copy(&text, zip); err != nil {
			return err
		}
		return json.Unmarshal(text.Bytes(), into)
	}
	var meta struct {
		Version, Count int
		LoadedDay      int
		Hosts          []Host
		Records        int
		Agents         *int
		Updated        time.Time
		Watch          *Watch
		Checks         *Checks
		Past           []Past
		Nameless       bool
		Unnamed        *int
		Own            int
		Tellings       []Telling
	}
	if err := next(&meta); err != nil {
		return nil, err
	}
	if meta.Version != 2 {
		return nil, fmt.Errorf("unknown snapshot format %d", meta.Version)
	}
	inv := &Inventory{Updated: meta.Updated, Records: meta.Records, Agents: meta.Agents, Unnamed: meta.Unnamed, Watch: meta.Watch, Checks: meta.Checks, Past: meta.Past, Hosts: meta.Hosts, First: []uint32{0}, On: make([]uint32, 0, meta.Count), Code: make([]uint16, 0, meta.Count), Seen: make([]uint16, 0, meta.Count), Eval: make([]uint8, 0, meta.Count), Own: make([]uint16, 0, meta.Count)}
	seen := make([]int32, len(meta.Hosts))
	texts, own := newShelf(old), sets{}
	if len(meta.Tellings) > 1 && goodTellings(meta.Tellings) {
		for i := range meta.Tellings {
			x := &meta.Tellings[i]
			x.Pkg, x.Version, x.Text = texts.keep(x.Pkg), texts.keep(x.Version), texts.keep(x.Text)
		}
		inv.Tellings, inv.Told = meta.Tellings, make([]uint32, 0, meta.Count)
	}
	for len(data) > 0 {
		var chunk []struct {
			ID, Pkg    string
			Multiple   bool
			Evaluating int
			Fix        map[string]json.RawMessage
			About      []moreText
			Rows       [][2]uint32
			Seen       [][2]uint32
			Evals      [][2]uint32
			Nameless   []uint32
			Sets       [][]string
			Own        []uint16
			Told       [][2]uint32
		}
		if err := next(&chunk); err != nil {
			return nil, err
		}
		for _, c := range chunk {
			for _, s := range c.Seen {
				seen[s[0]] = int32(s[1]) + 1
			}
			for _, r := range c.Rows {
				day := meta.LoadedDay
				if s := seen[r[0]]; s > 0 {
					day = int(s - 1)
				}
				inv.On = append(inv.On, r[0])
				inv.Code = append(inv.Code, uint16(r[1]))
				inv.Seen = append(inv.Seen, uint16(day))
			}
			for _, s := range c.Seen {
				seen[s[0]] = 0
			}
			// By position within the CVE. Older snapshots have only the sum.
			start := len(inv.Eval)
			inv.Eval = append(inv.Eval, make([]uint8, len(c.Rows))...)
			for _, e := range c.Evals {
				inv.Eval[start+int(e[0])] = uint8(min(e[1], 255))
			}
			// Snapshots of earlier versions do not say which packages a finding comes from. See sets.
			for k := range c.About {
				c.About[k].Noted = markOf(&c.About[k], meta.Watch)
			}
			about := CVE{ID: c.ID, Pkg: texts.keep(c.Pkg), Multiple: c.Multiple, Evaluating: c.Evaluating, Conditions: conditions(c.ID, c.Fix, c.About, texts)}
			single := about.Single()
			numbers := make([]uint16, len(c.Sets)+1)
			for k, names := range c.Sets {
				for i := range names {
					names[i] = texts.keep(names[i])
				}
				if numbers[k+1] = only; !single || len(names) != 1 || names[0] != c.Pkg {
					numbers[k+1] = own.number(names)
				}
			}
			if meta.Own == 1 {
				numbers[0] = nameless
			}
			inv.Own = append(inv.Own, make([]uint16, len(c.Rows))...)
			if meta.Own > 0 && c.Own == nil && single {
				for k := range c.Rows {
					inv.Own[start+k] = only
				}
			}
			for k, n := range c.Own {
				if meta.Own > 0 && k < len(c.Rows) && int(n) < len(numbers) {
					inv.Own[start+k] = numbers[n]
				}
			}
			for _, at := range c.Nameless {
				inv.Own[start+int(at)] = nameless
			}
			if inv.Tellings != nil {
				for _, x := range c.Told {
					for range min(int(x[1]), len(inv.On)-len(inv.Told)) {
						inv.Told = append(inv.Told, x[0])
					}
				}
				inv.Told = append(inv.Told, make([]uint32, len(inv.On)-len(inv.Told))...)
			}
			inv.First = append(inv.First, uint32(len(inv.On)))
			inv.CVEs = append(inv.CVEs, about)
			texts.complete(&inv.CVEs[len(inv.CVEs)-1])
		}
	}
	if len(inv.On) != meta.Count {
		return nil, errors.New("incomplete snapshot")
	}
	inv.Sets = own.list
	inv.index()
	return inv, nil
}

// moreText is the part of a condition that earlier versions do not know.
type moreText struct {
	Pkg      string `json:"pkg"`
	Family   string `json:"family"`
	Others   string `json:"others,omitempty"`
	Versions string `json:"versions,omitempty"`
	System   bool   `json:"system,omitempty"`
	Noted    Noted  `json:"noted,omitempty"`
	Kept     Noted  `json:"kept,omitempty"`
}

// interner keeps one copy of each text. Package names and conditions repeat for thousands of CVEs.
type interner map[string]string

func (t interner) keep(text string) string {
	if kept, ok := t[text]; ok {
		return kept
	}
	t[text] = text
	return text
}

func conditions(cve string, by map[string]json.RawMessage, about []moreText, texts *shelf) (out []Condition) {
	more := make(map[place]*moreText, len(about))
	for i := range about {
		more[place{about[i].Pkg, about[i].Family}] = &about[i]
	}
	for pkg, raw := range by {
		families := map[string]string{}
		if json.Unmarshal(raw, &families) != nil {
			// Older snapshots kept one condition per package.
			var one string
			if json.Unmarshal(raw, &one) != nil {
				continue
			}
			families = map[string]string{"": one}
		}
		for family, text := range families {
			w := Words{Pkg: pkg, Family: family, Text: text}
			if m := more[place{pkg, family}]; m != nil {
				w.Others, w.Versions, w.System, w.Noted, w.Kept = m.Others, m.Versions, m.System, m.Noted, m.Kept
			}
			out = append(out, Condition{Words: texts.share(cve, w)})
		}
	}
	return out
}

func sortConditions(list []Condition) {
	slices.SortFunc(list, func(a, b Condition) int {
		return cmp.Or(strings.Compare(a.Pkg, b.Pkg), strings.Compare(a.Family, b.Family))
	})
}

// fixes reads the fixing versions of one package from its conditions.
func fixes(pkg string, list []Condition) (out map[string]*Fix) {
	for _, c := range list {
		if c.Pkg != pkg {
			continue
		}
		if out == nil {
			out = map[string]*Fix{}
		}
		out[c.Family] = FixedIn(c.Text)
	}
	return out
}
