package assets

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"uuid"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Limits keep the memory and the database small.
const (
	MostAssets   = 5000
	MostHits     = 2_000_000 // in all reports: 40 MB of memory
	mostFindings = 100_000   // in one report
	mostText     = 4000      // characters of a description
	mostLinks    = 8
	mostPackages = 1000 // of one CVE in one report, with their versions

	// In bytes, for one report. It is stored with a copy of its texts for each CVE.
	mostTexts = 32 << 20
	mostNames = 32 << 20
	mostSaved = 64 << 20 // the compressed texts of all reports in one change
)

// Change is a new state of the reports with everything that follows from it. Nothing is in force before it is saved.
type Change struct {
	set     *Set
	now     []*Asset        // all assets as they will be
	edited  map[string]bool // the assets that change, and whether their findings do
	texts   map[string][]byte
	lists   map[string]*store.PackageList // of the packages, by asset
	found   map[string]map[string]string  // by scanner and CVE: the newest checks that found it
	given   map[string]*given             // what the last report of an asset in this change brought
	saved   int                           // bytes of texts
	removed []string
	former  map[string]string
	renamed map[string]string
	hits    int
	near    *near
	then    map[*View]*report.Packages // the packages of the reports that beside has looked at

	Fixed, Reopened  []triage.Change // the latter only count when they were fixed once, under the ID of before. Those of images come with Back
	Pending, Settled []triage.Pending
	handed           *Handed                              // the last one
	left             map[string]bool                      // of removed: the source does not list them any more
	fates            map[string]map[string]triage.Outcome // of the CVEs that are gone from an image, by asset
	read             map[string]*report.Packages          // that were stored, by asset
	shown            map[*Asset]report.Sorts              // of findings that a report has
	pairs            *pairs                               // see compare
	out              map[*View]*given                     // see givenOf
	grave            map[string]map[string]bool           // by image: the CVEs that were critical in one of its versions, see once
	settled          bool
	verdicts         int               // how many were worked out about versions of images, for tests
	arrivals         []arrivals        // of images, see Back
	taken            int               // the number of the latest report
	looks            int               // at the ports of findings that are gone: once at each port of each
	Left             []triage.Change   // no longer reported, but not repaired as far as anybody can tell; Days is their age
	Deleted          []store.Record    // what somebody removed by hand
	Taken            []store.Taken     // the reports that opened or closed something, for the audit trail
	Dropped          []*Asset          // that went because one with the right name is there
	packages         map[string]string // of the CVEs that went, see store.ReportsChange
	gone             []string          // IDs of the removed assets, see vanished
}

func (s *Set) Change() *Change {
	c := &Change{set: s, now: slices.Clone(s.all), edited: map[string]bool{}, texts: map[string][]byte{}, lists: map[string]*store.PackageList{}, given: map[string]*given{}, former: maps.Clone(s.Former), renamed: map[string]string{}, packages: map[string]string{}, hits: s.Hits(), left: map[string]bool{}, fates: map[string]map[string]triage.Outcome{}, read: map[string]*report.Packages{}}
	if c.former == nil {
		c.former = map[string]string{}
	}
	for _, a := range c.now {
		c.taken = max(c.taken, a.Taken)
	}
	return c
}

// Settle works out what the change means for the images that it is about: Fixed and Reopened have nothing of them before.
// Nothing can be changed after it.
func (c *Change) Settle() error {
	if c.settled {
		return nil
	}
	c.settled = true
	return c.follow()
}

// arrivals are the findings that are new for an image. One file can have hundreds of thousands of them, and nearly none
// was there before, so only what differs is kept of each.
type arrivals struct {
	image triage.Change // with what they have in common
	list  []arrival
}

type arrival struct {
	cve, pkg string
	severity uint8
}

// Arrived returns the images with new findings. Call it after Settle.
func (c *Change) Arrived() (hosts []string) {
	for i := range c.arrivals {
		hosts = append(hosts, c.arrivals[i].image.Host)
	}
	return hosts
}

// Back adds the new findings of images to Reopened, of those in which something was fixed once. In the others nothing
// can come back. Call it once: a change is saved once and never tried again.
func (c *Change) Back(fixed map[string]bool) {
	for _, a := range c.arrivals {
		if !fixed[a.image.Host] {
			continue
		}
		for _, x := range a.list {
			one := a.image
			one.CVE, one.Pkg, one.Severity = x.cve, x.pkg, int(x.severity)
			c.Reopened = append(c.Reopened, one)
		}
	}
	c.arrivals = nil
}

// Any tells whether there is something to save.
func (c *Change) Any() bool {
	return len(c.edited)+len(c.removed)+len(c.renamed)+len(c.Reopened)+len(c.arrivals) > 0
}

// Get returns nil for an unknown ID.
func (c *Change) Get(id string) *Asset {
	if i := slices.IndexFunc(c.now, func(a *Asset) bool { return a.ID == id }); i >= 0 {
		return c.now[i]
	}
	return nil
}

// edit returns a copy of an asset that may be changed.
func (c *Change) edit(a *Asset) *Asset {
	if _, ok := c.edited[a.ID]; ok {
		return a
	}
	b := *a
	c.now[slices.Index(c.now, a)] = &b
	c.edited[a.ID] = false
	return &b
}

// at returns the assets of a host.
func (c *Change) at(host string) (out []*Asset) {
	for _, a := range c.now {
		if a.Host == host {
			out = append(out, a)
		}
	}
	return out
}

// Index returns a function that tells whether a report has a CVE on a host. A report that cannot be read can be about any
// host, so its CVEs are on all of them.
func (c *Change) Index() func(cve, host string) bool {
	flaws, known := c.set.book.all(), map[string]map[string]mark{}
	return func(cve, host string) bool {
		if c.set.mayHave(cve) {
			return true
		}
		on, ok := known[host]
		if !ok {
			on = marks(flaws, c.at(host)...)
			known[host] = on
		}
		_, has := on[cve]
		return has
	}
}

// rename notes that a host has another ID from now on.
func (c *Change) rename(from, to string) {
	for _, m := range []map[string]string{c.former, c.renamed} {
		for id, now := range m {
			if now == from {
				m[id] = to
			}
		}
		m[from] = to
		delete(m, to)
	}
}

// Rows is what has to be saved.
func (c *Change) Rows(now time.Time) (*store.ReportsChange, error) {
	c.Settle() // whoever wants to know of an error has called it before
	if h := c.handed; h != nil && now.Sub(h.Now) >= 0 && now.Sub(h.Now) < 24*time.Hour {
		now = h.Now // the ages were counted until then, and it can have been before midnight
	}
	out := &store.ReportsChange{Before: c.set.Mark, Delete: c.removed, Gone: c.vanished(), Removed: c.Deleted, Taken: c.Taken, Former: c.former, Renamed: c.renamed, Day: now.UTC().Format(time.DateOnly), Fixed: c.Fixed, Reopened: c.Reopened, Pending: c.Pending, Settled: c.Settled, Left: c.Left, Packages: c.packages}
	for _, a := range c.now {
		if findings, ok := c.edited[a.ID]; ok {
			r, err := c.set.row(a, findings)
			if err != nil {
				return nil, fmt.Errorf("the report of %s about %s cannot be stored: %w", a.Scanner, a.Name, err)
			}
			r.Texts, r.Packages = c.texts[a.ID], c.lists[a.ID]
			out.Save = append(out.Save, r)
		}
	}
	return out, nil
}

// Saved returns the reports after the change was saved.
func (c *Change) Saved(rows *store.ReportsChange) *Set {
	var changed []*Asset
	for i, r := range rows.Save {
		a := c.now[slices.IndexFunc(c.now, func(a *Asset) bool { return a.ID == r.ID })]
		a.mark = rows.Save[i].Mark
		changed = append(changed, a)
	}
	next := c.set.with(changed, c.removed, c.former)
	next.Mark = rows.Mark
	return next.tidy()
}

// Handed says who hands reports in and what that person knows better than the scanner.
type Handed struct {
	Now         time.Time
	By          string
	Name, Group string
	Script      bool      // a token for reports did it, and no person
	Bound       bool      // whoever did it may not say what a host is: see voice.go
	Approval    bool      // closing findings needs somebody else who agrees
	Complete    bool      // that nothing was filtered out of the report
	From        []string  // the connections, when FlawForge fetched it
	Builds      []string  // of the image that a fetched report was made from, which can be several
	Begun       time.Time // when FlawForge began to read a fetched report, and what the same clock says now
	Clock       time.Time
	Quiet       bool              // what is gone is not fixed: a connection that had it was removed
	Forget      bool              // with Quiet: an administrator removed that connection and let its findings go
	Less        bool              // with Quiet: because its settings were changed
	Looks       []string          // of a fetched report: from where it is, and which findings can be seen with the settings
	Older       bool              // the report is not complete only because a later one of the same build is gone
	Sure        report.Sorts      // of a fetched report: what no filter has taken away
	Apart       bool              // of a fetched report: other scans of its address saw another machine and are left out
	After       []string          // the images whose place this one has taken in a workload
	Calm        *triage.Quiet     // when something may leave that nobody finds any more; nil: never
	Wazuh       *triage.Inventory // may be joined with reports already, nil without Wazuh
	GroupOf     func(name, os, own string) string
	// Judge completes a finding that is gone: how long it was open, and whether that was within its deadline.
	Judge func(c *triage.Change, h *triage.Host, seen int)
	// Waiting returns the findings of a host that Wazuh does not report any more, but that may come back.
	Waiting func(host string) ([]triage.Pending, error)
	// Texts returns the stored texts of an asset.
	Texts func(id string) ([]byte, error)
	// Ended returns why the work has to stop, or nil: nobody waits for the answer any more. Optional.
	Ended func() error
	// PackagesOf returns the packages that View.List of an asset names, or nil when they are not there any more. Optional.
	PackagesOf func(id, list string) (*report.Packages, error)
	// LeftOf returns the first day of the findings that a host lost without a repair. Optional.
	LeftOf func(host string) (map[string]int, error)
}

func (h *Handed) ended() error {
	if h.Ended == nil {
		return nil
	}
	return h.Ended()
}

// Overtaken tells whether what is stored about an asset was read later than what is handed in now. A time that has not
// come yet is a mistake of the clock.
func (h *Handed) Overtaken(old *Asset) bool {
	return old != nil && !h.Begun.IsZero() && old.Begun.After(h.Begun) && !old.Begun.After(h.Clock)
}

// Result says what a report changed.
type Result struct {
	ID       string   `json:"id,omitempty"`
	Scanner  string   `json:"scanner"`
	Kind     string   `json:"kind"`
	Name     string   `json:"name"`
	Host     string   `json:"host,omitempty"` // the ID in the inventory
	Scanners []string `json:"scanners"`       // all that see it
	First    bool     `json:"first"`          // the first report of this scanner about it
	Findings int      `json:"findings"`
	New      int      `json:"new"`
	Gone     int      `json:"gone"`
	Left     int      `json:"left,omitempty"`    // of them, those that nothing shows a repair of
	Ignored  int      `json:"ignored,omitempty"` // CVEs that the scanner was told to leave out
	Skipped  int      `json:"skipped" about:"Entries that were left out because they have no CVE."`
	NoCVE    []string `json:"noCve,omitempty" about:"What the skipped entries are called instead, at most 20 different names. A report can skip more than it names."`
	Partial  string   `json:"partial,omitempty"`  // why the report is not complete
	NoSignIn string   `json:"noSignIn,omitempty"` // why the scan saw the host only from the network
	Kept     int      `json:"kept,omitempty"`     // findings that it does not have, but that may still exist
	Critical int      `json:"critical,omitempty" about:"Of what is kept: how many critical and known exploited ones can leave when the same person hands the report in as complete, also of earlier versions of an image."`
	Refused  string   `json:"refused,omitempty"`
	Group    string   `json:"group,omitempty" about:"The group that it is in, when that is another one than the report was uploaded with."`
	Stays    string   `json:"stays,omitempty" about:"What the report could not change, and why, in a sentence."`
}

// scannerNames are written as their makers do.
var scannerNames = map[string]string{"trivy": "Trivy", "grype": "Grype", "greenbone": "Greenbone", "nessus": "Nessus", "cyclonedx": "CycloneDX", "sarif": "SARIF", "dependency-track": "Dependency-Track", "vuls": "Vuls", "osv-scanner": "OSV-Scanner", "defender": "Microsoft Defender", "insightvm": "InsightVM", "qualys": "Qualys", "dependabot": "Dependabot", "inspector": "AWS Inspector", "fleet": "Fleet", "crowdstrike": "CrowdStrike"}

var cveID = regexp.MustCompile(`^[\w.:-]{1,64}$`)

func clean(text string, most int) string {
	text = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(text, "?")))
	if r := []rune(text); len(r) > most {
		return string(r[:most])
	}
	return text
}

// code packs severity and score like triage.Inventory.
func code(f *report.Finding) uint16 {
	level := slices.IndexFunc(triage.Levels, func(level triage.Level) bool { return strings.EqualFold(string(level), f.Severity) })
	score := -1.0
	if f.Score != nil && *f.Score >= 0 && *f.Score <= 10 {
		score = math.Round(*f.Score * 10)
	}
	if level < 1 {
		switch level = 0; {
		case score >= 90:
			level = 4
		case score >= 70:
			level = 3
		case score >= 40:
			level = 2
		case score > 0:
			level = 1
		}
	}
	return uint16(level*128) + uint16(score+1)
}

// Text is what a scanner writes about a CVE. It is stored for each report.
type Text struct {
	Title       string              `json:"title,omitempty"`
	Description string              `json:"description,omitempty"`
	Published   string              `json:"published,omitempty"`
	Score       *float64            `json:"score,omitempty"`
	Links       []string            `json:"links,omitempty"`
	Where       map[string][]string `json:"where,omitempty"` // by package
	Cut         bool                `json:"cut,omitempty"`   // some of it was left out, see mostTexts
}

func (t *Text) size() int {
	n := 100 + len(t.Title) + len(t.Description)
	for _, link := range t.Links {
		n += len(link) + 3
	}
	for pkg, list := range t.Where {
		n += len(pkg) + 6
		for _, where := range list {
			n += len(where) + 3
		}
	}
	return n
}

// add takes what fits into the room that is left.
func (t *Text) add(f *report.Finding, pkg string, room *int) {
	if t.Cut = t.Cut || f.Cut; *room <= 0 {
		t.Cut = true
		f = &report.Finding{Published: f.Published, Score: f.Score}
	}
	before := t.size()
	defer func() { *room -= t.size() - before }()
	t.Title, t.Description = cmp.Or(t.Title, clean(f.Title, 300)), cmp.Or(t.Description, clean(f.Description, mostText))
	if t.Published == "" && !f.Published.IsZero() {
		t.Published = f.Published.UTC().Format(time.RFC3339)
	}
	if t.Score == nil {
		t.Score = f.Score
	}
	for _, link := range f.Links {
		if strings.HasPrefix(link, "https://") && len(link) < 500 && len(t.Links) < mostLinks && !slices.Contains(t.Links, link) {
			t.Links = append(t.Links, link)
		}
	}
	if where := clean(f.Where, 300); where != "" && len(t.Where[pkg]) < 5 && !slices.Contains(t.Where[pkg], where) {
		if t.Where == nil {
			t.Where = map[string][]string{}
		}
		t.Where[pkg] = append(t.Where[pkg], where)
	}
}

// prepare reads the head of a report.
func (c *Change) prepare(r *report.Report, h *Handed) (*Asset, error) {
	r.Scanned, r.Asset.Built, r.Asset.Pushed = report.SaneTime(r.Scanned), report.SaneTime(r.Asset.Built), report.SaneTime(r.Asset.Pushed)
	a := &Asset{Scanner: clean(r.Scanner, 60), Version: clean(r.Version, 60), Kind: cmp.Or(r.Asset.Kind, Host), Name: clean(cmp.Or(h.Name, r.Asset.Name), 300), OS: upper(clean(r.Asset.OS, 200)), Own: clean(r.Asset.ID, 200),
		Group: h.Group, Scanned: r.Scanned.UTC().Truncate(time.Millisecond), Received: h.Now.UTC().Truncate(time.Millisecond), By: h.By, From: h.From, Skipped: r.Skipped, Partial: clean(r.Partial, 300), NoSignIn: clean(r.NoSignIn, 300)}
	for _, name := range r.NoCVE {
		a.NoCVE = noCVE(a.NoCVE, name)
	}
	for _, o := range r.Other[:min(report.MostOther, len(r.Other))] {
		if o = (report.Other{Check: clean(o.Check, 64), Title: clean(o.Title, 300), Severity: cmp.Or(o.Severity, "Unknown"), Where: clean(o.Where, 300)}); o.Title != "" {
			a.Other = append(a.Other, o)
		}
	}
	if known, ok := scannerNames[strings.ToLower(a.Scanner)]; ok {
		a.Scanner = known
	}
	for _, used := range r.Asset.Used[:min(100, len(r.Asset.Used))] {
		a.Used = append(a.Used, clean(used, 300))
	}
	if a.Kind != Host && a.Kind != Image && a.Kind != App {
		return nil, fmt.Errorf("Unknown kind of asset %q", a.Kind)
	}
	if a.Address = address(r.Asset.Address); a.Address == "" {
		a.Address = address(a.Name)
	}
	if a.Kind != Host {
		a.Build = a.Own
		for _, b := range r.Asset.KnownBuilds() {
			if len(a.Builds) < 200 {
				a.Builds = append(a.Builds, clean(b, 200))
			}
		}
		a.Platform = clean(r.Asset.Platform, 40)
	}
	if a.Kind == Image {
		a.Built, a.Pushed = r.Asset.Built.UTC().Truncate(time.Second), r.Asset.Pushed.UTC().Truncate(time.Second)
	}
	a.Method = clean(r.Method, 300)
	if h.Name != "" || a.Kind != Host {
		a.Own = "" // the ID of an image is another one after each build
	}
	a.Name = cmp.Or(a.Name, a.Address)
	switch {
	case a.Scanner == "":
		return nil, errors.New("The report does not say which scanner wrote it")
	case strings.EqualFold(a.Scanner, triage.Wazuh):
		return nil, errors.New("Wazuh is read directly, not from reports")
	case a.Name == "":
		return nil, errors.New("The report does not say what was scanned. Add ?name= to the address to give it a name")
	case h.Name == "" && folder.MatchString(a.Name):
		return nil, fmt.Errorf("The report only says that the folder %s was scanned. Add ?name= to the address to give it a name", a.Name)
	case len(r.Findings) > mostFindings:
		return nil, fmt.Errorf("A report can have at most %d findings", mostFindings)
	}
	for _, known := range c.now {
		if strings.EqualFold(known.Scanner, a.Scanner) {
			a.Scanner = known.Scanner
		}
	}
	if a.Scanned.IsZero() || a.Scanned.After(a.Received) {
		a.Scanned = a.Received
	}
	return a, nil
}

// known finds the earlier report of the same scanner about the same asset.
func (c *Change) known(a *Asset, named bool, apart *report.Look) *Asset {
	// Two connections can look into networks with the same names and addresses. Images and apps are the same everywhere.
	elsewhere := func(b *Asset) bool {
		return a.Kind == Host && len(a.From) > 0 && len(b.From) > 0 && !slices.ContainsFunc(a.From, func(id string) bool { return slices.Contains(b.From, id) })
	}
	find := func(same func(b *Asset) bool) *Asset {
		var found []*Asset
		for _, b := range c.now {
			if b.Scanner == a.Scanner && b.Kind == a.Kind && same(b) && !elsewhere(b) {
				found = append(found, b)
			}
		}
		if len(found) == 1 {
			return found[0]
		}
		return nil
	}
	if a.Kind != Host {
		return find(func(b *Asset) bool { return b.Name == a.Name })
	}
	if a.Own != "" {
		// The ID comes from the host itself, and another one can show it too: see Earlier.
		if b := find(func(b *Asset) bool { return b.Own == a.Own }); b != nil {
			return b
		}
	}
	// Two hosts can have the same name. A name that somebody gave counts more.
	other := func(b *Asset) bool {
		return a.Own != "" && b.Own != "" || !named && a.Address != "" && b.Address != "" && a.Address != b.Address
	}
	if b := find(func(b *Asset) bool { return !other(b) && strings.EqualFold(b.Name, a.Name) }); b != nil {
		return b
	}
	// A host that had no name at one of the two scans. When the connection has left out scans of another machine at the
	// address, a host with an ID, a name or other marks can be that one.
	return find(func(b *Asset) bool {
		return !other(b) && a.Address != "" && b.Address == a.Address && (address(a.Name) != "" || address(b.Name) != "") && !(apart != nil && former(apart.Machine, b))
	})
}

// former tells whether a stored host can be the machine that was at the address before the one with these marks: it is known
// by more than the address, or it has a mark that one machine has alone, and none of these.
func former(marks []string, b *Asset) bool {
	return b.Own != "" || address(b.Name) == "" || b.View != nil && slices.ContainsFunc(report.MachineKinds, func(kind string) bool { return report.OtherMarks(marks, b.View.Look.Machine, kind) })
}

// live tells whether something in the inventory has this ID.
func (c *Change) live(id string, wazuh *triage.Inventory) bool {
	return slices.ContainsFunc(c.now, func(b *Asset) bool { return b.Host == id }) || wazuh != nil && wazuh.Host(id) >= 0
}

// place finds the host, image or app in the inventory that a new asset belongs to.
func (c *Change) place(a *Asset, wazuh *triage.Inventory) string {
	if a.Kind != Host {
		for _, b := range c.now {
			if b.Kind == a.Kind && b.Name == a.Name && !b.Alone {
				return b.Host
			}
		}
	} else {
		p := &spot{scanners: []string{a.Scanner}}
		p.learn(a.Name, a.Address)
		if o, but := p.match(c.nearby(p, wazuh)); o != nil && but == "" {
			a.Agreed = true
			return o.id
		}
	}
	return c.newID(a, wazuh)
}

// newID makes an ID for something that Wazuh does not know. IDs of Wazuh have the form "ID@name". An asset that was
// removed gets the last one back that it had.
func (c *Change) newID(a *Asset, wazuh *triage.Inventory) string {
	name := a.Name
	if a.Kind == Host {
		name = strings.ToLower(name)
	}
	id := a.Kind + ":" + name
	if last := cmp.Or(c.former[id], id); !c.live(last, wazuh) {
		return last // nearly always
	}
	used := make(map[string]bool, len(c.now))
	for _, b := range c.now {
		used[b.Host] = true
	}
	for n := 2; ; n++ {
		last := cmp.Or(c.former[id], id)
		if !used[last] && (wazuh == nil || wazuh.Host(last) < 0) {
			return last
		}
		id = a.Kind + ":" + name + "~" + strconv.Itoa(n)
	}
}

// level gives all reports about a host the earliest day of each finding, so that no deadline moves when one goes.
func (c *Change) level(host string, wazuh *triage.Inventory) {
	list := c.at(host)
	flaws := c.set.book.all()
	first := marks(flaws, list...)
	for _, a := range list {
		var hits []triage.Hit
		for k, h := range a.hits {
			day := first[flaws[h.Flaw].CVE].seen
			if d, ok := wazuh.WazuhHas(flaws[h.Flaw].CVE, host); ok {
				day = min(day, uint16(d))
			}
			if day < h.Seen {
				if hits == nil {
					hits = slices.Clone(a.hits)
				}
				hits[k].Seen = day
			}
		}
		if hits != nil {
			a = c.edit(a)
			a.hits, c.edited[a.ID] = hits, true
		}
	}
}

// put replaces an asset, or adds one.
func (c *Change) put(a, old *Asset) {
	if c.edited[a.ID] = true; old == nil {
		c.now = append(c.now, a)
		return
	}
	c.now[slices.IndexFunc(c.now, func(b *Asset) bool { return b.ID == a.ID })] = a
}

// scanners are the names in the order of their bits: Wazuh, then the others by name.
func scanners(list []*Asset) []string {
	out := []string{triage.Wazuh}
	for _, a := range list {
		if !slices.Contains(out, a.Scanner) {
			out = append(out, a.Scanner)
		}
	}
	slices.Sort(out[1:])
	return out
}

type mark struct {
	code, seen uint16
	signedIn   bool   // see triage.SignedIn
	pkg        string // the first by name of those that have it
}

// marks sums the hits up by CVE.
func marks(flaws []triage.Flaw, assets ...*Asset) map[string]mark {
	out := map[string]mark{}
	for _, a := range assets {
		for _, h := range a.hits {
			id := flaws[h.Flaw].CVE
			m, ok := out[id]
			if !ok {
				m.seen = h.Seen
			}
			out[id] = mark{max(m.code, h.Rating()), min(m.seen, h.Seen), m.signedIn || h.Code&triage.SignedIn != 0, firstName(m.pkg, flaws[h.Flaw].Pkg)}
		}
	}
	return out
}

func firstName(a, b string) string {
	if a == "" || b == "" {
		return a + b
	}
	return min(a, b)
}

// loses tells whether a report does not have something that was there before.
func (c *Change) loses(before map[string]mark, now *Asset) bool {
	after := marks(c.set.book.all(), now)
	for cve := range before {
		if _, ok := after[cve]; !ok {
			return true
		}
	}
	return false
}

// OlderError says that there is a newer report already.
type OlderError struct{ text string }

func (e *OlderError) Error() string { return e.text }

// fits refuses a report that is too large before anything of it is kept, because what is kept stays also after it was
// refused.
func (c *Change) fits(r *report.Report, old *Asset) error {
	list, per, size := map[triage.Flaw]bool{}, map[string]int{}, 0
	for i := range r.Findings {
		f := flawOf(&r.Findings[i])
		if !cveID.MatchString(f.CVE) || list[f] || per[f.CVE] == mostPackages {
			continue
		}
		per[f.CVE]++
		list[f] = true
		if size += len(f.CVE) + len(f.Pkg) + len(f.Installed) + len(f.Fixed); size > mostNames {
			return errNames
		}
	}
	hits := c.hits + len(list)
	if old != nil {
		hits -= len(old.hits)
	}
	if hits > MostHits {
		return errHits
	}
	if !c.set.book.room(list) {
		return fmt.Errorf("The names and versions of all findings together can take %d MB, a quarter of the memory of FlawForge. Remove old assets first, or give it more", mostBook()>>20)
	}
	return nil
}

var (
	errNames = fmt.Errorf("The names and versions of its findings would take more than %d MB", mostNames>>20)
	errHits  = fmt.Errorf("All reports together can have at most %d findings. Remove old assets first", MostHits)
)

// numbered carries what was found under another name over to the CVE that it has now. It is the same flaw: it keeps its
// first day, and nothing was fixed and nothing is new.
func numbered(before map[string]mark, now []report.Finding) {
	if len(before) == 0 {
		return
	}
	var has map[string]bool
	for i := range now {
		for _, name := range now[i].Also {
			m, was := before[name]
			if !was {
				continue
			}
			if has == nil {
				has = map[string]bool{}
				for k := range now {
					has[flawOf(&now[k]).CVE] = true
				}
			}
			cve := flawOf(&now[i]).CVE
			if _, known := before[cve]; known || has[name] {
				continue // both are there
			}
			before[cve] = m
			delete(before, name)
		}
	}
}

// flawOf is a finding in the form in which it is stored.
func flawOf(f *report.Finding) triage.Flaw {
	cve := clean(f.CVE, 100)
	if up := strings.ToUpper(cve); strings.HasPrefix(up, "CVE-") {
		cve = up
	}
	fit := func(s string, most int) string { return report.Fit(clean(s, 64<<10), most) }
	flaw := triage.Flaw{CVE: cve, Pkg: fit(f.Package, 200), Installed: fit(f.Installed, 120), Fixed: fit(f.Fixed, 200)}
	if flaw.Fixed == "" {
		flaw.NoFix = triage.NoFixOf(f.NoFix)
	}
	return flaw
}

// Take takes a report over and lets go of its findings, because the next one needs the memory. An error is about this
// report; the change can go on without it.
func (c *Change) Take(r *report.Report, h *Handed) (Result, error) {
	a, err := c.prepare(r, h)
	if err != nil {
		return Result{Scanner: r.Scanner, Kind: r.Asset.Kind, Name: r.Asset.Name, Scanners: []string{}}, err
	}
	c.taken++
	a.Taken = c.taken
	c.handed = h
	var apart *report.Look // when scans of another machine were left out
	if h.Apart {
		apart = &r.Look
	}
	old, wazuh := c.known(a, h.Name != "", apart), h.Wazuh.Bare()
	out := Result{Scanner: a.Scanner, Kind: a.Kind, Name: a.Name, First: old == nil, Scanners: []string{}}
	before := map[string]mark{}
	expired := false            // the earlier one was not seen for so long that nobody waits for it
	back, fresh := false, false // it is about the earlier one again, or for the first time about another one
	if h.Overtaken(old) {
		return out, store.ErrLost
	}
	if a.Begun = h.Begun; old != nil {
		const layout = "2006-01-02 15:04 UTC"
		last := old.Scanned
		if back = old.Earlier != nil && old.Earlier.from(a, h.Builds); back {
			last = old.Earlier.Scanned // the reports in between were about something else
		}
		if a.Scanned.Before(last) {
			if a.From == nil || old.From == nil {
				return out, &OlderError{fmt.Sprintf("This report is from %s. The stored one of %s about %s is newer (%s)", a.Scanned.Format(layout), old.Scanner, old.Name, last.Format(layout))}
			}
			// What FlawForge reads by itself is made from the reports that are there now. The newest of them can be gone.
			a.Scanned = old.Scanned
		}
		if h.Script && old.From != nil {
			return c.add(r, a, old, h, out)
		}
		if a.Earlier = old.Earlier; back || h.Complete && !h.Bound {
			a.Earlier = nil
		} else if a.Earlier == nil && doubtful(old, a, h.Builds) {
			fresh = true
			a.Earlier = &Earlier{old.Name, old.Address, old.Build, old.Scanned, a.Received}
		}
		a.OlderIDs = old.OlderIDs
		a.FirstTaken = old.FirstTaken
		a.ID, a.Host, a.Created, a.Alone, a.Was, a.HostName, a.HostOS, a.HostGroup = old.ID, old.Host, old.Created, old.Alone, old.Was, old.HostName, old.HostOS, old.HostGroup
		a.Agreed = old.agrees(c.at(old.Host), wazuh)
		a.Group = cmp.Or(a.Group, old.Group)
		if a.From == nil {
			if a.Also = old.From; a.Also == nil {
				a.Also = old.Also
			}
		}
		before = marks(c.set.book.all(), old)
		if e := a.Earlier; e != nil && e.Noted.IsZero() { // of an earlier version
			one := *e
			one.Noted = a.Received
			a.Earlier = &one
		}
		if e := a.Earlier; e != nil && (a.Received.Sub(e.since(h.Bound)) > earlierCounts || a.Kind == Host && c.moved(a)) {
			a.Earlier, expired, fresh = nil, fresh, false
		}
	} else {
		if len(scanners(append(slices.Clone(c.now), a))) > triage.MostScanners {
			return out, fmt.Errorf("Reports of at most %d different scanners fit. Remove the assets of one first", triage.MostScanners-1)
		}
		if len(c.now) >= MostAssets {
			return out, fmt.Errorf("There are reports about %d assets already, which is the limit. Remove old ones first", len(c.now))
		}
		a.ID, a.Created, a.FirstTaken = uuid.New().String(), a.Received, a.Taken
		a.Host = c.place(a, wazuh)
	}
	if a.Kind == Image {
		if a.First = a.Scanned; old != nil && a.Build != "" && a.Build == old.Build {
			a.First, a.Built, a.Pushed = old.first(), cmp.Or(a.Built, old.Built), cmp.Or(a.Pushed, old.Pushed)
		}
		if old != nil {
			a.After = old.After
		}
		c.takesPlace(a, h.After)
	}
	onWazuh := wazuh != nil && wazuh.Host(a.Host) >= 0
	var others []*Asset
	for _, b := range c.at(a.Host) {
		if old == nil || b.ID != old.ID {
			others = append(others, b)
		}
	}
	c.hush(a, old, h, onWazuh || len(others) > 0)
	if old == nil && len(others) > 0 {
		a.HostName, a.HostOS, a.HostGroup = others[0].HostName, others[0].HostOS, others[0].HostGroup
	}
	elsewhere := marks(c.set.book.all(), others...)
	waiting := map[string][]triage.Pending{} // several Wazuh servers can wait for the same one
	if a.Kind == Host {
		list, err := h.Waiting(a.Host)
		if err != nil {
			return out, err
		}
		for _, p := range list {
			waiting[p.CVE] = append(waiting[p.CVE], p)
		}
	}

	left := map[string]int{}
	if h.LeftOf != nil {
		if left, err = h.LeftOf(a.Host); err != nil {
			return out, err
		}
		if name, _ := report.Repository(a.shownName()); a.Kind == Image && ImageID(name) != a.Host {
			more, err := h.LeftOf(ImageID(name))
			if err != nil {
				return out, err
			}
			if left == nil {
				left = map[string]int{}
			}
			for cve, day := range more {
				if first, ok := left[cve]; !ok || day < first {
					left[cve] = day
				}
			}
		}
	}

	// The first day of a finding is the earliest that anybody knows.
	seen := func(cve string) uint16 {
		if m, ok := before[cve]; ok {
			return m.seen
		}
		day := int(a.Scanned.Unix() / 86400)
		if m, ok := elsewhere[cve]; ok {
			day = min(day, int(m.seen))
		}
		if d, ok := h.Wazuh.WazuhHas(cve, a.Host); ok {
			day = min(day, d)
		}
		if d, ok := left[cve]; ok {
			if e := a.Earlier; e != nil { // the day tells which of its two builds has it
				d = max(d, int(e.Scanned.Unix()/86400)+1)
			}
			day = min(day, d)
		}
		for _, p := range waiting[cve] {
			if on, err := time.Parse(time.DateOnly, p.Day); err == nil {
				day = min(day, int(on.Unix()/86400)-p.Days)
			}
		}
		return uint16(max(0, day))
	}
	if err := c.fits(r, old); err != nil {
		return out, err
	}
	numbered(before, r.Findings)
	texts, at := map[string]*Text{}, map[uint32]int{}
	room := mostTexts
	if c.saved > mostSaved {
		room = 0
	}
	type about struct{ first, packages int }
	per := map[string]about{}
	network, found, ports := FromNetwork(a.Scanner), checks(nil), checks(nil)
	for i := range r.Findings {
		f := &r.Findings[i]
		flawed := flawOf(f)
		cve := flawed.CVE
		if !cveID.MatchString(cve) {
			a.Skipped, a.NoCVE = a.Skipped+1, noCVE(a.NoCVE, cve)
			continue
		}
		of, known := per[cve]
		if of.packages == mostPackages {
			if network {
				found.note(f.Check, cve)
				ports.at(f.Where, cve)
			}
			a.hits[of.first].Code = max(a.hits[of.first].Code, code(f))
			a.Partial = cmp.Or(a.Partial, fmt.Sprintf("It names more than %d packages for %s. The others are left out", mostPackages, cve))
			continue
		}
		flaw := c.set.book.note(flawed)
		k, ok := at[flaw]
		if !ok {
			k = len(a.hits)
			at[flaw] = k
			a.hits = append(a.hits, triage.Hit{Flaw: flaw, Seen: seen(cve)})
			if !known {
				of.first = k
			}
			of.packages++
			per[cve] = of

		}
		a.hits[k].Code = max(a.hits[k].Code, code(f))
		if texts[cve] == nil {
			texts[cve] = &Text{}
		}
		if network {
			found.note(f.Check, cve)
			ports.at(f.Where, cve)
		}
		texts[cve].add(f, flawed.Pkg, &room)
	}
	r.Findings = nil
	leftOut := map[string]bool{}
	for _, x := range r.Ignored {
		cve, _, _ := strings.Cut(x, " ")
		leftOut[cve] = true
	}
	a.Ignored = len(leftOut)
	out.Ignored = a.Ignored
	a.Broken = a.Partial != ""
	if old != nil && a.From != nil {
		if a.Asks = old.Asks; !a.Broken {
			a.Asks, a.Partial = c.asks(old, a, h.Sure)
		}
		a.Quiet = a.Partial != "" && (h.Quiet || old.Quiet)
	} else if old != nil && a.Partial == "" {
		if !h.Complete {
			a.Doubt, a.Partial = c.filtered(old, a)
		}
		if r.Inside != "" && h.Name == "" && c.loses(before, a) {
			// Whoever made the file can have written any name into it. That goes first: that nothing was left out is no answer
			// to the question which one it is.
			a.Partial = clean(fmt.Sprintf("Only the file %s itself says what was scanned, so what it does not have is kept. Add ?name= to say what it is", r.Inside), 300)
		}
	}
	if a.NoSignIn == "" {
		for i := range a.hits {
			a.hits[i].Code |= triage.SignedIn
		}
	}
	a.View = view(a, r)
	a.View.Checks, a.View.Ports = found, ports
	g := &given{view: a.View, packages: r.Packages, ignored: map[string]bool{}, retested: map[string]*report.Retest{}}
	for i := range r.Retested {
		x := &r.Retested[i]
		g.retested[x.CVE+" "+x.Check] = x
	}
	for _, cve := range r.Ignored {
		g.ignored[cve] = true
	}
	a.View.Out = slices.Compact(slices.Sorted(slices.Values(r.Ignored)))
	// What has a finding is named with its version, and that says whether another one was repaired.
	g.packages = c.withShown(a, r.Packages)
	list := func() (*report.Packages, error) { return nil, nil }
	if old != nil {
		if last := c.given[a.ID]; last != nil {
			list = func() (*report.Packages, error) { return last.packages, nil }
		} else {
			list = sync.OnceValues(func() (*report.Packages, error) { return c.stored(old, h) })
		}
	}
	c.given[a.ID] = g
	delete(c.found, a.Scanner) // what this one finds counts for the next ones
	delete(c.read, a.ID)
	a.View.Whole, a.View.Bound, a.View.Sure = h.Complete, h.Bound, h.Sure
	if a.From != nil {
		a.View.Looks = h.Looks
	}
	// A finding that is missing stays open until something proves that it was repaired, see triage.Judge.
	j := verdicts{}
	if old != nil {
		has := marks(c.set.book.all(), a)
		// That another machine has the name now is for somebody to say who may also close what was found on it.
		settled := old.Earlier != nil && a.Earlier == nil && !back || expired || h.Complete && !h.Bound
		looked := c.lookedFor(old, before, has, h)
		j, err = c.judge(old, a, before, has, h, terms{list: list, fresh: fresh, back: back, settled: settled, unnamed: r.Inside != "" && h.Name == "", complete: h.Complete,
			doubt: a.Asks != 0 || a.Doubt != "" || shrunk(before, has) && !looked, much: stillMuch(old, has) && !looked})
		if err != nil {
			return out, err
		}
	}
	if len(j.lost) == 0 && !a.Broken && (a.Asks != 0 || a.Doubt != "") {
		a.Asks, a.Doubt, a.Partial = 0, "", "" // each of them is proven, so nothing waits
	}
	if a.Lost = j.lost; len(a.Lost) > 0 {
		stored, err := h.Texts(old.ID)
		if err != nil {
			return out, err
		}
		earlier := map[string]*Text{}
		if stored != nil {
			if err := unpack(stored, &earlier); err != nil {
				return out, err
			}
		}
		flaws, has := c.set.book.all(), marks(c.set.book.all(), a)
		for _, hit := range old.hits {
			cve := flaws[hit.Flaw].CVE
			if j.lost[cve] != nil {
				hit.Code |= triage.Kept
				a.hits = append(a.hits, hit)
				if t := earlier[cve]; t != nil && texts[cve] == nil {
					if room -= t.size(); room <= 0 {
						t = &Text{Published: t.Published, Score: t.Score, Cut: true}
					}
					texts[cve] = t
				}
			}
		}
		if len(a.hits) > mostFindings {
			return out, fmt.Errorf("With what is kept of the report before, it would have more than %d findings", mostFindings)
		}
		a.Kept = len(marks(flaws, a)) - len(has)
	}
	if h.Older && a.Kept == 0 && a.Asks == 0 {
		a.Partial, a.Broken, a.Quiet = "", false, false // the later one had nothing that is not in this one
	}
	if a.Earlier != nil && a.Kept > 0 && a.Partial == "" {
		until := a.Earlier.since(h.Bound).Add(earlierCounts).Format(time.DateOnly)
		if a.Kind == Host {
			a.Partial = clean(fmt.Sprintf("The host with this ID was %s at %s before. What was found there is kept until %s, or until it is scanned there again", a.Earlier.Name, a.Earlier.Address, until), 300)
		} else {
			a.Partial = clean("Someone uploaded a report about another build of it, or one that does not say which. What was found there is kept until "+until+", or until the next report of that build", 300)
		}
	}
	c.once(a, old, before, h)
	// The list is stored with the names for each finding, also those of the report before.
	size, flaws := 0, c.set.book.all()
	for _, hit := range a.hits {
		f := &flaws[hit.Flaw]
		size += len(f.CVE) + len(f.Pkg) + len(f.Installed) + len(f.Fixed)
	}
	if size > mostNames {
		return out, errNames
	}
	out.Partial, out.NoSignIn, out.Kept = a.Partial, a.NoSignIn, a.Kept
	after := marks(c.set.book.all(), a)
	a.Findings = len(after)
	hits := c.hits + len(a.hits)
	if old != nil {
		hits -= len(old.hits)
	}
	if hits > MostHits {
		return out, errHits
	}
	c.hits = hits
	if old != nil && !onWazuh && (a.OS != old.OS || a.Group != old.Group) && (!h.Bound || len(others) == 0) {
		// The host has changed, so what another scanner said once does not count any more.
		for _, b := range others {
			b = c.edit(b)
			b.HostOS, b.HostGroup = "", ""
		}
		a.HostOS, a.HostGroup = "", ""
	}
	if onWazuh {
		at := &wazuh.Hosts[wazuh.Host(a.Host)]
		a.HostName, a.HostOS, a.HostGroup = at.Name, at.OS, at.Group
	}
	if r.Packages != nil {
		kept := r.Packages
		if old != nil {
			// A copy of a library that is not seen while its finding is still there stays noted for a later report.
			was, err := list()
			if err != nil {
				return out, err
			}
			flaws := c.set.book.all()
			kept = kept.Remember(was, func(yield func(string) bool) {
				seen := map[string]bool{}
				for _, hit := range a.hits {
					if name := flaws[hit.Flaw].Pkg; !seen[name] {
						if seen[name] = true; !yield(name) {
							return
						}
					}
				}
			})
			if kept != r.Packages {
				g.packages = c.withShown(a, kept) // another report about it in the same change is compared with this
			}
		}
		list, err := pack(kept)
		if err != nil {
			return out, err
		}
		a.View.List = uuid.New().String()
		c.lists[a.ID] = &store.PackageList{Name: a.View.List, Data: list}
	}
	packed, err := pack(texts)
	if err != nil {
		return out, err
	}
	c.put(a, old)
	c.saved -= len(c.texts[a.ID])
	c.texts[a.ID] = packed
	c.saved += len(c.texts[a.ID])
	if old == nil {
		c.level(a.Host, h.Wazuh)
	}

	names := scanners(c.now)
	host := describe(wazuh, c.at(a.Host), names, h.GroupOf)
	change := func(cve string, m mark) triage.Change {
		return triage.Change{Day: h.Now.UTC().Format(time.DateOnly), CVE: cve, Host: host.ID, Name: host.Name, Group: host.Group, Severity: int(m.code >> 7), Pkg: m.pkg}
	}
	still := func(cve string) bool {
		if _, ok := elsewhere[cve]; ok {
			return true
		}
		_, ok := h.Wazuh.WazuhHas(cve, a.Host)
		return ok
	}
	if old != nil {
		c.forget(old, after, h.Wazuh)
	}
	for _, cve := range slices.Sorted(maps.Keys(before)) {
		if _, ok := after[cve]; ok {
			continue
		}
		out.Gone++

		if a.Kind == Image { // it counts once for the image, see follow
			if c.judged(a, cve, j.out[cve]); j.out[cve].Word != triage.FateFixed {
				out.Left++
			}
			continue
		}
		if still(cve) {
			continue
		}
		x := change(cve, before[cve])
		h.Judge(&x, &host, int(before[cve].seen))
		if !c.leaves(a, &x, j.out[cve]) {
			out.Left++
			continue
		}
		for _, p := range waiting[cve] {
			if onWazuh {
				// Wazuh may only be scanning the host anew. The fix counts from today, once that is certain.
				own := p.Host
				p.Change = x
				p.Host = own
				c.Pending = append(c.Pending, p)
			} else {
				c.Settled = append(c.Settled, p)
			}
		}
		if onWazuh && len(waiting[cve]) > 0 {
			continue
		}
		c.Fixed = append(c.Fixed, x)
	}
	for _, cve := range slices.Sorted(maps.Keys(after)) {
		if _, ok := before[cve]; !ok {
			out.New++
			if !still(cve) && a.Kind != Image {
				x := change(cve, after[cve])
				x.By = a.Scanner
				c.Reopened = append(c.Reopened, x)
			}
		}
	}
	c.right(a, h)
	out.stays(a, h, host.Group, onWazuh)
	out.unproven(a)
	out.ID, out.Host, out.Findings, out.Skipped = a.ID, a.Host, a.Findings, a.Skipped
	out.NoCVE = a.NoCVE
	for i, name := range names {
		if host.By&(1<<i) != 0 {
			out.Scanners = append(out.Scanners, name)
		}
	}
	return out, nil
}

// leaves notes a finding that is not open any more, and tells whether it is fixed. Nothing is that without the judge.
func (c *Change) leaves(a *Asset, x *triage.Change, o triage.Outcome) (fixed bool) {
	x.Why, x.Proof = o.Why, &o.Proof
	if o.Word == triage.FateFixed {
		x.Why = ""
		return true
	}
	x.Why = cmp.Or(x.Why, triage.WhyUnproven)
	c.Left = append(c.Left, *x)
	return false
}

// Unproven counts what is gone from an image or app in this change although nothing shows a repair.
func (c *Change) Unproven(id string) (n int) {
	for _, o := range c.fates[id] {
		if o.Word != triage.FateFixed {
			n++
		}
	}
	if a := c.Get(id); a != nil && a.Kind != Image {
		for _, x := range c.Left {
			if x.Host == a.Host {
				n++
			}
		}
	}
	return n
}

// Release judges again what an image had to keep because of a filter that nobody was sure about, and that there is none.
func (c *Change) Release(a *Asset, h *Handed) error {
	if a.Kind == Host || a.Asks == 0 || a.Asks&^h.Sure != 0 || a.Broken || a.Earlier != nil {
		return nil
	}
	old := a
	packages, err := c.packagesOf(a, h)
	if err != nil {
		return err
	}
	a = c.edit(a)
	if c.given[a.ID] == nil {
		c.given[a.ID] = &given{packages: packages}
	}
	if a.View == nil {
		a.View = &View{At: a.Scanned, Scanner: a.Scanner, Fetched: a.From != nil, Builds: a.Builds, Platform: a.Platform}
	}
	flaws, elsewhere := c.set.book.all(), map[string]mark{}
	before := marks(flaws, old)
	found := *old
	found.hits = slices.DeleteFunc(slices.Clone(a.hits), func(hit triage.Hit) bool { return hit.Code&triage.Kept != 0 })
	j, err := c.judge(old, a, before, marks(flaws, &found), h, terms{list: func() (*report.Packages, error) { return c.stored(old, h) }})
	if err != nil {
		return err
	}
	a.hits = slices.DeleteFunc(slices.Clone(a.hits), func(hit triage.Hit) bool {
		return hit.Code&triage.Kept != 0 && j.lost[flaws[hit.Flaw].CVE] == nil
	})
	after := marks(flaws, a)
	c.hits += len(a.hits) - len(old.hits)
	c.edited[a.ID] = true
	a.Findings, a.Kept, a.Partial, a.Asks, a.Quiet, a.Lost = len(after), len(j.lost), "", 0, false, j.lost
	c.forget(old, after, h.Wazuh)
	c.handed = h
	for _, b := range c.at(a.Host) {
		if b.ID != a.ID {
			maps.Copy(elsewhere, marks(flaws, b))
		}
	}
	host := describe(h.Wazuh.Bare(), c.at(a.Host), scanners(c.now), h.GroupOf)
	for _, cve := range slices.Sorted(maps.Keys(before)) {
		if _, has := after[cve]; has {
			continue
		}
		if a.Kind == Image {
			c.judged(a, cve, j.out[cve])
			continue
		}
		if _, other := elsewhere[cve]; other {
			continue
		}
		x := triage.Change{Day: h.Now.UTC().Format(time.DateOnly), CVE: cve, Host: host.ID, Name: host.Name, Group: host.Group, Severity: int(before[cve].code >> 7), Pkg: before[cve].pkg}
		h.Judge(&x, &host, int(before[cve].seen))
		if c.leaves(a, &x, j.out[cve]) {
			c.Fixed = append(c.Fixed, x)
		}
	}
	return nil
}

// Pool puts reports of one scanner about the same asset together, because the later one would replace the other.
func Pool(list []report.Report) []*report.Report {
	type key struct{ scanner, kind, own, name, address string }
	at, out := map[key]*report.Report{}, []*report.Report{}
	for i := range list {
		r := &list[i]
		k := key{strings.ToLower(clean(r.Scanner, 60)), r.Asset.Kind, clean(r.Asset.ID, 200), clean(r.Asset.Name, 300), r.Asset.Address} // the names under which they are stored
		if k.kind == Image || k.kind == App {
			k.own, k.address = "", ""
		} else if k.name = strings.ToLower(k.name); k.own != "" {
			// The ID alone decides, see known. Without this, each of them would count again what those before it brought.
			k.name, k.address = "", ""
		}
		first := at[k]
		if first == nil {
			at[k] = r
			out = append(out, r)
			continue
		}
		if one, other := address(first.Asset.Address), address(r.Asset.Address); one != "" && other != "" && one != other {
			// The ID comes from the host itself, so one of the two may only show that of the other: together they close nothing.
			first.Partial = cmp.Or(first.Partial, "The file has two addresses for the host with this ID, so what it does not have is kept")
		}
		first.Asset.Name, first.Asset.Address, first.Asset.OS = cmp.Or(first.Asset.Name, r.Asset.Name), cmp.Or(first.Asset.Address, r.Asset.Address), cmp.Or(first.Asset.OS, r.Asset.OS)
		first.Gather(r)
		first.Partial, first.NoSignIn = cmp.Or(first.Partial, r.Partial), cmp.Or(first.NoSignIn, r.NoSignIn)
	}
	for _, r := range out {
		r.Gathered()
	}
	return out
}

// forget remembers under which package the pages listed the CVEs that an asset does not have any more.
func (c *Change) forget(a *Asset, left map[string]mark, shown *triage.Inventory) {
	flaws := c.set.book.all()
	for _, hit := range a.hits {
		f := &flaws[hit.Flaw]
		if _, still := left[f.CVE]; still || c.packages[f.CVE] != "" {
			continue
		}
		pkg := f.Pkg
		if shown != nil {
			if i := shown.CVE(f.CVE); i >= 0 {
				pkg = shown.CVEs[i].Pkg
			}
		}
		if pkg != "" {
			c.packages[f.CVE] = pkg
		}
	}
}

// vanished are the hosts of removed assets that nothing speaks for now.
func (c *Change) vanished() (out []string) {
	var wazuh *triage.Inventory
	if c.handed != nil && c.handed.Wazuh != nil {
		wazuh = c.handed.Wazuh.Bare()
	}
	for _, id := range c.gone {
		if id != "" && (wazuh == nil || wazuh.Exactly(id) < 0) && !slices.Contains(out, id) && !slices.ContainsFunc(c.now, func(b *Asset) bool { return b.Host == id }) {
			out = append(out, id)
		}
	}
	return out
}

// Remove forgets an asset. That is no fix. What was shown of a host stays when another scanner still sees it.
func (c *Change) Remove(a *Asset, h *Handed) {
	c.handed = h
	before := c.at(a.Host)
	shown := slices.Clone(before)
	others := slices.ContainsFunc(before, func(b *Asset) bool { return b.ID != a.ID && !b.Silent })
	for i, b := range shown {
		if b.ID == a.ID && b.Group != "" && others { // its group goes with it, unless nobody else speaks for the host
			b := *b
			b.Group = ""
			shown[i] = &b
		}
	}
	host := describe(h.Wazuh.Bare(), shown, scanners(c.now), h.GroupOf)
	c.forget(a, nil, h.Wazuh)
	c.now = slices.DeleteFunc(c.now, func(b *Asset) bool { return b.ID == a.ID })
	c.removed = append(c.removed, a.ID)
	delete(c.edited, a.ID)
	// The IDs under which its findings were known. Its own one counts also while it is joined with another host.
	own := a.Kind + ":" + a.Name
	if a.Kind == Host {
		own = strings.ToLower(own)
	}
	c.gone = append(append(c.gone, a.Host, own, a.Was), a.OlderIDs...)
	for _, b := range before {
		if b.ID != a.ID {
			b = c.edit(b)
			b.HostName, b.HostOS, b.HostGroup = host.Name, host.OS, host.Group
		}
	}
}

// RemoveUnreadable deletes a stored report that cannot be read. It returns false for an unknown ID.
func (c *Change) RemoveUnreadable(id string) bool {
	if c.set.unread[id] == nil {
		return false
	}
	c.removed = append(c.removed, id)
	return true
}

// Named finds the image with another name that the same scanner has, also one that is new with this change.
func (c *Change) Named(a *Asset, name string) *Asset {
	if i := slices.IndexFunc(c.now, func(b *Asset) bool {
		return b.Kind == Image && b.Scanner == a.Scanner && b.Name == name && b.ID != a.ID
	}); i >= 0 {
		return c.now[i]
	}
	return nil
}

// Renamed lets go of an image that an earlier version had under a wrong name. What was decided there applies to the one
// with the right name, and its findings are as old as they were. That is no fix. It does nothing and returns false when that one
// lacks something that has to stay, see holdsBack.
func (c *Change) Renamed(a, to *Asset, h *Handed) bool {
	if c.holdsBack(a, to, h) {
		return false
	}
	if a.Host != to.Host && len(c.at(a.Host)) == 1 {
		host := a.Host
		a = c.edit(a)
		a.Host = to.Host
		c.rename(host, to.Host)
		c.level(to.Host, h.Wazuh)
		if to = c.Get(to.ID); to.Group == "" && a.Group != "" {
			c.edit(to).Group = a.Group
		}
	}
	c.drop(a, to, h)
	return true
}

func (c *Change) drop(a, to *Asset, h *Handed) {
	c.leftBehind(a, to, h)
	c.forget(a, marks(c.set.book.all(), to), h.Wazuh)
	c.now = slices.DeleteFunc(c.now, func(b *Asset) bool { return b.ID == a.ID })
	c.removed, c.hits, c.Dropped = append(c.removed, a.ID), c.hits-len(a.hits), append(c.Dropped, a)
	delete(c.edited, a.ID)
}

// right lets go of images with a wrong name that somebody handed in from a cluster, now that one with the right name is
// there. Nothing else would ever take them away.
func (c *Change) right(a *Asset, h *Handed) {
	if a.Kind != Image || len(a.Used) == 0 {
		return
	}
	for _, b := range slices.Clone(c.now) {
		if b.Kind != Image || b.ID == a.ID || b.Scanner != a.Scanner || b.From != nil || len(b.Used) == 0 {
			continue
		}
		repo, tag, sure, wrong := report.Misnamed(b.Name)
		switch {
		case !wrong:
		case sure && a.Name == repo+":"+tag:
			c.Renamed(b, a, h)
			a = c.Get(a.ID)
		case !sure && a.Build != "" && a.Build == b.Build && a.Name == repo+"@"+a.Build && !c.holdsBack(b, a, h):
			c.drop(b, a, h) // it can have been several builds in one, so nobody knows what a decision was about
		}
	}
}

// Keep makes something that was fetched stay until somebody removes it, as if it had been handed in.
func (c *Change) Keep(a *Asset) {
	a = c.edit(a)
	a.From, a.Also, a.Stopped = nil, nil, time.Time{}
}

// ReadBy notes which connections read something, too, about which somebody handed in the last report.
func (c *Change) ReadBy(a *Asset, lines []string) { c.edit(a).Also = lines }

// Without takes a connection from the list of those that an asset comes from.
func (c *Change) Without(a *Asset, id string) {
	a = c.edit(a)
	a.From = slices.DeleteFunc(slices.Clone(a.From), func(from string) bool { return from == id })
}

// Stop notes since when the source of an asset has not listed it any more.
func (c *Change) Stop(a *Asset, since time.Time, h *Handed) {
	if a.Stopped.IsZero() {
		a = c.edit(a)
		a.Stopped, a.Begun = since.UTC().Truncate(time.Millisecond), h.Begun
	}
}

// Join says that an asset is a host, image or app that is there already.
func (c *Change) Join(a *Asset, to string, h *Handed) error {
	wazuh, there := h.Wazuh.Bare(), c.at(to)
	onWazuh := wazuh != nil && wazuh.Host(to) >= 0
	switch {
	case a.Host == to && a.Kind == Host && !a.Agreed && (onWazuh || len(there) > 1):
		c.edit(a).Agreed = true // an earlier version has joined it, although something contradicts
		return nil
	case a.Host == to:
		return errors.New("They are joined already")
	case !onWazuh && len(there) == 0:
		return errors.New("Unknown host")
	case onWazuh && a.Kind != Host, !onWazuh && there[0].Kind != a.Kind:
		return errors.New("Only assets of the same kind can be joined")
	}
	from := a.Host
	a = c.edit(a)
	c.part(a, wazuh)
	a.Host, a.Alone, a.Agreed = to, false, true
	if !onWazuh {
		c.edit(there[0]).Agreed = true
	}
	if onWazuh {
		at := &wazuh.Hosts[wazuh.Host(to)]
		a.HostName, a.HostOS, a.HostGroup = at.Name, at.OS, at.Group
	} else {
		a.HostName, a.HostOS, a.HostGroup = there[0].HostName, there[0].HostOS, there[0].HostGroup
	}
	if !c.live(from, wazuh) {
		c.rename(from, to)
		a.had(from)
	} else if own := c.leave(a, from); len(own) > 0 {
		// The decisions about the asset go with it. What people decided about the host stays there.
		for _, id := range own {
			if id != to {
				c.former[id] = to
			}
		}
	} else {
		a.Was = ""
	}
	c.level(to, h.Wazuh)
	return nil
}

// had notes an ID that the asset has no more, because its host has another one now.
func (a *Asset) had(id string) {
	if a.Was != "" && a.Was != id && !slices.Contains(a.OlderIDs, a.Was) {
		a.OlderIDs = append(slices.Clone(a.OlderIDs), a.Was)
	}
	a.Was = id
}

// leave takes the IDs that an asset had before away from the host that it leaves, and returns them. One that another
// asset on that host had too stays: the decisions are about both.
func (c *Change) leave(a *Asset, from string) (own []string) {
	for _, id := range append(slices.Clone(a.OlderIDs), a.Was) {
		if id != "" && c.former[id] == from && !slices.ContainsFunc(c.now, func(b *Asset) bool {
			return b != a && b.Host == from && (b.Was == id || slices.Contains(b.OlderIDs, id))
		}) {
			delete(c.former, id)
			own = append(own, id)
		}
	}
	return own
}

// founder is the asset that the ID of a host was made for, when only reports know the host. What was decided before others
// were joined with it is about that one. It is nil when the ID is of Wazuh, or when that asset is gone.
func (c *Change) founder(host string, wazuh *triage.Inventory) *Asset {
	list := c.at(host)
	kind, name, _ := strings.Cut(host, ":")
	if len(list) == 0 || kind != list[0].Kind || wazuh != nil && wazuh.Host(host) >= 0 {
		return nil
	}
	made := func(from string) bool {
		if kind == Host {
			from = strings.ToLower(from)
		}
		rest, ok := strings.CutPrefix(name, from)
		if from == "" || !ok || rest == "" {
			return from != "" && ok
		}
		number, ok := strings.CutPrefix(rest, "~") // see newID
		_, err := strconv.Atoi(number)
		return ok && err == nil
	}
	for _, a := range list {
		if a.Was == "" && (made(a.Name) || kind == Host && made(a.Address)) {
			return a
		}
	}
	if list[0].Was == "" {
		return list[0] // it has another name since
	}
	return nil
}

// part takes the other assets away from the host whose ID was made for this one, so that its decisions do not stay with
// them. They stay together, and get those back that they had before. It returns false when there is nobody to take away.
func (c *Change) part(a *Asset, wazuh *triage.Inventory) bool {
	from := a.Host
	if c.founder(from, wazuh) != a {
		return false
	}
	var others []*Asset
	var left []string
	speaks := false
	for _, b := range c.at(from) {
		if b == a {
			continue
		}
		b = c.edit(b)
		left = append(left, c.leave(b, from)...)
		b.Host, b.HostName, b.HostOS, b.HostGroup = "", "", "", "" // an ID that several had goes with the last of them
		others, speaks = append(others, b), speaks || !b.Silent
	}
	if len(others) == 0 {
		return false
	}
	first := others[0]
	to := first.Was
	if to == "" || c.live(to, wazuh) || c.former[to] != "" {
		to = c.newID(first, wazuh)
	}
	first.Was, first.Agreed = "", false
	if !speaks {
		first.Silent, first.Counts = false, nil
	}
	for _, b := range others {
		if b.Host = to; b.Was == to {
			b.Was = ""
		}
	}
	for _, id := range left {
		if !c.live(id, wazuh) {
			c.former[id] = to
		}
	}
	return true
}

// Separate says that an asset is not the host it was joined with. It gets the decisions back that it had before, or keeps
// them when the others were joined with it.
func (c *Change) Separate(a *Asset, h *Handed) error {
	wazuh := h.Wazuh.Bare()
	if len(c.at(a.Host)) == 1 && (wazuh == nil || wazuh.Host(a.Host) < 0) {
		if a.Kind == Host && !a.Alone { // the page asks whether it is the same as another one
			c.edit(a).Alone = true
			return nil
		}
		return errors.New("It is not joined with anything")
	}
	a = c.edit(a)
	if !c.part(a, wazuh) {
		c.takeBack(a, wazuh)
	}
	a.Agreed = false
	a.Alone, a.HostName, a.HostOS, a.HostGroup, a.Silent, a.Counts = true, "", "", "", false, nil
	return nil
}

// takeBack gives an asset that leaves its host the ID back that it had before, or a new one.
func (c *Change) takeBack(a *Asset, wazuh *triage.Inventory) {
	from := a.Host
	own := a.Kind + ":" + a.Name
	if a.Kind == Host {
		own = strings.ToLower(own)
	}
	own = cmp.Or(a.Was, own) // its name can be another one since
	// The ID of before belongs to the asset that had it, and not to one that was only confused with that one.
	left := c.leave(a, from)
	a.Host = "" // so that it does not keep its place
	if a.Host = own; a.Was == "" || slices.ContainsFunc(c.now, func(b *Asset) bool { return b != a && b.Host == own }) || c.former[own] != "" {
		a.Host = ""
		a.Host = c.newID(a, wazuh)
	}
	a.Was = ""
	for _, id := range left {
		if id != a.Host && id != own {
			c.former[id] = a.Host
		}
	}
}
