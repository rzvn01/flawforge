// Package assets holds the latest report of every scanner about every asset, and finds out which of them are about the
// same host.
package assets

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"math"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rzvn01/flawforge/internal/person"
	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

const (
	Host  = "host"
	Image = "image"
	App   = "app"
)

// Asset is what one scanner says about one host, image or app. It is stored as JSON and never changed in place.
type Asset struct {
	ID       string    `json:"id"`
	Scanner  string    `json:"scanner"`
	Version  string    `json:"version,omitempty"` // of the scanner
	Kind     string    `json:"kind"`
	Name     string    `json:"name"`
	Address  string    `json:"address,omitempty"`
	OS       string    `json:"os,omitempty"`
	Own      string    `json:"own,omitempty"`   // the ID that the scanner gives it
	Group    string    `json:"group,omitempty"` // given with a report
	Used     []string  `json:"used,omitempty"`  // where an image runs
	Scanned  time.Time `json:"scanned"`
	Received time.Time `json:"received"`
	By       string    `json:"by,omitempty"` // who handed it in
	Created  time.Time `json:"created"`
	// Which report it was of all that were taken, the first about this asset and the latest: many come at the same time.
	FirstTaken int `json:"firstTaken,omitempty"`
	Taken      int `json:"taken,omitempty"`
	Findings   int `json:"findings"`
	Skipped    int `json:"skipped,omitempty"`
	// What the first of the skipped entries are called instead of a CVE. Empty for a report from before this was kept.
	NoCVE []string `json:"noCve,omitempty"`
	// Of the skipped entries, those that say something by themselves, such as an expired certificate.
	Other []report.Other `json:"other,omitempty"`
	// Why the last report is not complete. What it does not have any more is kept then.
	Partial string `json:"partial,omitempty"`
	// Why the scan saw the host only from the network. What was seen with a sign-in is kept then.
	NoSignIn string `json:"noSignIn,omitempty"`
	Kept     int    `json:"kept,omitempty"` // findings that the last report does not have
	// Partial is only what the comparison with the report before suggests: byLevel or byFix, see filtered.
	Doubt string `json:"doubt,omitempty"`
	// The same for a report that FlawForge fetched: sorts of findings that were there before and wait, until other reports
	// of the connection or an administrator show that no filter took them away.
	Asks report.Sorts `json:"asks,omitempty"`
	// The report was not complete by itself.
	Broken bool `json:"broken,omitempty"`
	// What is gone is no fix, see Handed.Quiet. Only while something waits.
	Quiet bool `json:"quiet,omitempty"`
	// The build of an image, when the report names it.
	Build string `json:"build,omitempty"`
	// When it was built and pushed, as the source says, and when this build was seen first.
	Built  time.Time `json:"built,omitzero"`
	Pushed time.Time `json:"pushed,omitzero"`
	First  time.Time `json:"first,omitzero"`
	// The names of the images whose place it has taken in a workload.
	After []string `json:"after,omitempty"`
	// All that is known about what was scanned, see report.Asset, and how, see report.Report.
	Builds   []string `json:"builds,omitempty"`
	Platform string   `json:"platform,omitempty"`
	Method   string   `json:"method,omitempty"`
	// How the last report looked. Nil when an earlier version stored it.
	View *View `json:"view,omitempty"`
	// The findings that are kept, by CVE, and the views of the reports that had them last.
	Lost   map[string]*Lost `json:"lost,omitempty"`
	Before []*View          `json:"before,omitempty"`
	// Another build came while findings were kept. They count as fixed when they turn out to be gone.
	Moved bool `json:"moved,omitempty"`
	// How many CVEs the scanner was told to leave out.
	Ignored int `json:"ignored,omitempty"`
	// Of a version of an image that a newer one has replaced: the CVEs that the newer one does not have although nothing
	// shows a repair, and why. See triage.Judge.
	Stays map[string]string `json:"stays,omitempty"`
	// The findings that were critical or known to be exploited in a report before and are called less now, here or in another
	// version of the image. See last.go.
	Once map[string]bool `json:"once,omitempty"`
	// What the reports before were about, when it is not certain that the last one is about the same.
	Earlier *Earlier `json:"earlier,omitempty"`
	// The connections that the last report was made from, when FlawForge fetched it. See package connect.
	From []string `json:"from,omitempty"`
	// When FlawForge began to read what the last report was made from, by the clock of the database.
	Begun time.Time `json:"begun,omitzero"`
	// The connections that read it too, when somebody handed the last report in.
	Also []string `json:"also,omitempty"`
	// Since when none of them has listed the asset any more. Its findings stay until it is removed.
	Stopped time.Time `json:"stopped,omitzero"`

	// The ID in the inventory. Assets with the same one are the same host. It stays when a scanner goes.
	Host string `json:"host"`
	// The ID that it had before it was joined, when nothing else has that one.
	Was string `json:"was,omitempty"`
	// Those from before that one, which lead to its host too.
	OlderIDs []string `json:"olderIDs,omitempty"`
	// What was shown of the host by a scanner that does not see it any more, so that decisions for it stay in force.
	HostName  string `json:"hostName,omitempty"`
	HostOS    string `json:"hostOS,omitempty"`
	HostGroup string `json:"hostGroup,omitempty"`
	// An administrator separated it, so nothing is joined with it.
	Alone bool `json:"alone,omitempty"`
	// It was joined when nothing contradicted, or a person said that it is the same host. See Doubles.
	Agreed bool `json:"agreed,omitempty"`
	// What a report may not say about a host, see voice.go.
	Bound  bool    `json:"bound,omitempty"` // nobody who is not bound has ever handed it in
	Silent bool    `json:"silent,omitempty"`
	Counts *Counts `json:"counts,omitempty"`

	hits []triage.Hit
	mark string
}

// Earlier is a host at another address with the same ID, which the host itself says, or an image that somebody handed in
// before a connection had it. What was known at that time stays until a report comes from there again, until somebody
// says that the report is complete, or until there was nothing from there for so long that it cannot count any more.
type Earlier struct {
	Name    string    `json:"name,omitempty"`
	Address string    `json:"address,omitempty"`
	Build   string    `json:"build,omitempty"`
	Scanned time.Time `json:"scanned"`
	Noted   time.Time `json:"noted,omitzero"` // when the other report came in, by our own clock
}

// known is the name of a host whose last report can be about another one, or was not asked for a name.
func (a *Asset) known() string {
	switch {
	case a.Counts != nil:
		return a.Counts.Name
	case a.Earlier != nil:
		return a.Earlier.Name
	}
	return ""
}

const earlierCounts = 30 * 24 * time.Hour

func (e *Earlier) knew(m mark) bool { return int64(m.seen) <= e.Scanned.Unix()/86400 }

// doubtful tells whether a report can be about something else than the one before.
func doubtful(old, a *Asset, builds []string) bool {
	if a.Kind == Host {
		return a.Own != "" && a.Own == old.Own && a.Address != "" && old.Address != "" && a.Address != old.Address
	}
	return len(a.From) > 0 && old.From == nil && !hasBuild(old.Build, a, builds)
}

// hasBuild tells whether a report is also about a build.
func hasBuild(build string, a *Asset, builds []string) bool {
	return build != "" && (build == a.Build || slices.Contains(builds, build))
}

// since is when the time begins in which something can still come from there. The first report from another address ends nothing
// when its sender may not close findings, however old the scan before it is.
func (e *Earlier) since(bound bool) time.Time {
	if bound && e.Noted.After(e.Scanned) {
		return e.Noted
	}
	return e.Scanned
}

// from tells whether a report comes from where the earlier ones came.
func (e *Earlier) from(a *Asset, builds []string) bool {
	if a.Kind == Host {
		return a.Address == e.Address
	}
	return a.From == nil || hasBuild(e.Build, a, builds)
}

// moved tells whether a host has really gone from its earlier address, because another one is there now. Who may not close
// findings cannot say it either: two reports would do, and the findings of the first host were no longer open.
func (c *Change) moved(a *Asset) bool {
	return slices.ContainsFunc(c.now, func(b *Asset) bool {
		return b.Kind == Host && b.Scanner == a.Scanner && b.ID != a.ID && (b.View == nil || !b.View.Bound) && b.Address == a.Earlier.Address && b.Own != "" && b.Own != a.Own && b.Scanned.After(a.Earlier.Scanned)
	})
}

// upper has the name of a system begin with a capital letter: "debian 12.8" of one scanner is the "Debian 12.8" of another
// one. The name with small letters only is the sign, because "macOS" is right.
func upper(name string) string {
	first, _, _ := strings.Cut(name, " ")
	if first == "" || first != strings.ToLower(first) || first[0] < 'a' || first[0] > 'z' {
		return name
	}
	return string(first[0]-'a'+'A') + name[1:]
}

// book keeps one copy of what the reports say about a package. Sets share it; it only grows.
type book struct {
	mu    sync.Mutex
	at    map[triage.Flaw]uint32
	flaws []triage.Flaw
	texts map[string]string
	cves  map[string]bool
	pkgs  map[string]bool
	size  int // bytes, about
}

// mostBook is what all different findings of the reports may take together, with what the lists need for each CVE and
// each package. A new report makes the lists anew while the old ones are in use, and Wazuh and the reader of reports need
// room beside them, so it is a quarter of the memory that the process may use: 217 MB with the usual limit of 1 GiB.
// 600,000 usual findings are much fewer different ones and take about 60 MB.
func mostBook() int {
	limit := debug.SetMemoryLimit(-1)
	if limit == math.MaxInt64 {
		limit = 870 << 20 // nobody said how much there is
	}
	return int(max(limit/4, 16<<20))
}

// In bytes, as measured with 99,000 different findings. A combination is there twice, with the headers of its texts, and
// each text once.
const (
	flawSize = 150
	textSize = 40
	cveSize  = 750
	pkgSize  = 800
)

func sizeOf(f *triage.Flaw) int {
	return flawSize + 4*textSize + len(f.CVE) + len(f.Pkg) + len(f.Installed) + len(f.Fixed)
}

// room tells whether more combinations fit. Nothing of them is kept yet.
func (b *book) room(list map[triage.Flaw]bool) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	size, before := b.size, b.size
	cves, pkgs := map[string]bool{}, map[string]bool{}
	for f := range list {
		if _, ok := b.at[f]; ok {
			continue
		}
		size += sizeOf(&f)
		if !b.cves[f.CVE] && !cves[f.CVE] {
			cves[f.CVE] = true
			size += cveSize
		}
		if !b.pkgs[f.Pkg] && !pkgs[f.Pkg] {
			pkgs[f.Pkg] = true
			size += pkgSize
		}
	}
	return size == before || size <= mostBook()
}

func newBook() *book {
	return &book{at: map[triage.Flaw]uint32{}, texts: map[string]string{}, cves: map[string]bool{}, pkgs: map[string]bool{}}
}

func (b *book) keep(text string) string {
	if kept, ok := b.texts[text]; ok {
		return kept
	}
	text = strings.Clone(text)
	b.size += textSize + len(text)
	b.texts[text] = text
	return text
}

func (b *book) note(f triage.Flaw) uint32 {
	b.mu.Lock()
	defer b.mu.Unlock()
	at, ok := b.at[f]
	if !ok {
		f = triage.Flaw{CVE: b.keep(f.CVE), Pkg: b.keep(f.Pkg), Installed: b.keep(f.Installed), Fixed: b.keep(f.Fixed), NoFix: f.NoFix}
		b.size += flawSize
		if !b.cves[f.CVE] {
			b.cves[f.CVE] = true
			b.size += cveSize
		}
		if !b.pkgs[f.Pkg] {
			b.pkgs[f.Pkg] = true
			b.size += pkgSize
		}
		at = uint32(len(b.flaws))
		b.flaws = append(b.flaws, f)
		b.at[f] = at
	}
	return at
}

func (b *book) all() []triage.Flaw {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.flaws[:len(b.flaws):len(b.flaws)]
}

// Set is all reports. It never changes: a new report makes a new one.
type Set struct {
	Mark   string
	Former map[string]string // see triage.Reports
	all    []*Asset          // the oldest first
	book   *book
	flaws  []triage.Flaw
	unread map[string]*unread // by ID
}

func Empty() *Set { return &Set{book: newBook()} }

func (s *Set) All() []*Asset { return s.all }

// Hits is the number of findings in all reports.
func (s *Set) Hits() (n int) {
	for _, a := range s.all {
		n += len(a.hits)
	}
	return n
}

// Scanners are the names in the order of their bits.
func (s *Set) Scanners() []string { return scanners(s.all) }

// with replaces, adds and removes assets.
func (s *Set) with(changed []*Asset, removed []string, former map[string]string) *Set {
	next := &Set{Mark: s.Mark, Former: former, book: s.book, unread: maps.Clone(s.unread)}
	for _, id := range removed {
		delete(next.unread, id)
	}
	by := map[string]*Asset{}
	for _, a := range changed {
		by[a.ID] = a
	}
	for _, a := range s.all {
		if now := by[a.ID]; now != nil {
			delete(by, a.ID)
			a = now
		}
		if !slices.Contains(removed, a.ID) {
			next.all = append(next.all, a)
		}
	}
	for _, a := range by {
		next.all = append(next.all, a)
	}
	slices.SortFunc(next.all, func(a, b *Asset) int {
		return cmp.Or(a.Created.Compare(b.Created), cmp.Compare(a.FirstTaken, b.FirstTaken), strings.Compare(a.ID, b.ID))
	})
	next.flaws = next.book.all()
	return next
}

// finding is how a hit is stored.
type finding struct {
	CVE       string `json:"cve"`
	Pkg       string `json:"pkg,omitempty"`
	Installed string `json:"installed,omitempty"`
	Fixed     string `json:"fixed,omitempty"`
	NoFix     string `json:"noFix,omitempty"`
	Code      uint16 `json:"code"`
	Seen      uint16 `json:"seen"`
	SignedIn  bool   `json:"signedIn,omitempty"`
	Kept      bool   `json:"kept,omitempty"`
}

// A writer takes most of a megabyte.
var writers = sync.Pool{New: func() any { return gzip.NewWriter(nil) }}

func pack(value any) ([]byte, error) {
	var out bytes.Buffer
	zip := writers.Get().(*gzip.Writer)
	defer writers.Put(zip)
	zip.Reset(&out)
	text := json.NewEncoder(zip)
	text.SetEscapeHTML(false) // it makes six bytes of one
	if err := text.Encode(value); err != nil {
		return nil, err
	}
	err := zip.Close()
	return out.Bytes(), err
}

// packList is pack for a list, one item after the other: it takes many times more memory as a whole.
func packList[T any](n int, item func(i int) T) ([]byte, error) {
	var out bytes.Buffer
	zip := writers.Get().(*gzip.Writer)
	defer writers.Put(zip)
	zip.Reset(&out)
	text := json.NewEncoder(zip)
	text.SetEscapeHTML(false)
	for i := range n {
		io.WriteString(zip, map[bool]string{true: "[", false: ","}[i == 0])
		if err := text.Encode(item(i)); err != nil {
			return nil, err
		}
	}
	io.WriteString(zip, map[bool]string{true: "[]", false: "]"}[n == 0])
	err := zip.Close()
	return out.Bytes(), err
}

func unpackList[T any](data []byte, each func(*T)) error {
	zip, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return err
	}
	in := json.NewDecoder(zip)
	if t, err := in.Token(); err != nil || t == nil {
		return err
	}
	for in.More() {
		var item T
		if err := in.Decode(&item); err != nil {
			return err
		}
		each(&item)
	}
	_, err = in.Token()
	return err
}

func unpack(data []byte, into any) error {
	zip, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return err
	}
	in := &io.LimitedReader{R: zip, N: mostUnpacked}
	text, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	if in.N == 0 {
		return errors.New("a stored report is too large")
	}
	return json.Unmarshal(text, into)
}

// mostUnpacked is more than any report has that was taken over with the limits of this version.
const mostUnpacked = 256 << 20

// textOf finds the texts about one CVE among those of a report, without reading all of them into memory.
func textOf(data []byte, cve string) (*Text, error) {
	zip, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	in := json.NewDecoder(zip)
	if _, err := in.Token(); err != nil {
		return nil, err
	}
	for in.More() {
		name, err := in.Token()
		if err != nil {
			return nil, err
		}
		if name == cve {
			t := &Text{}
			return t, in.Decode(t)
		}
		if err := in.Decode(&struct{}{}); err != nil {
			return nil, err
		}
	}
	return nil, nil
}

// row makes the row of an asset, with its findings when they changed.
func (s *Set) row(a *Asset, findings bool) (r store.Report, err error) {
	r.ID = a.ID
	if r.Payload, err = json.Marshal(a); err != nil {
		return r, err
	}
	if findings {
		flaws := s.book.all()
		r.Findings, err = packList(len(a.hits), func(i int) finding {
			h := a.hits[i]
			f := &flaws[h.Flaw]
			noFix := ""
			if f.NoFix != triage.Unexplained {
				noFix = f.NoFix.String()
			}
			return finding{f.CVE, f.Pkg, f.Installed, f.Fixed, noFix, h.Rating(), h.Seen, h.Code&triage.SignedIn != 0, h.Code&triage.Kept != 0}
		})
	}
	return r, err
}

// Marks tells the state of each asset, for store.Reports.
func (s *Set) Marks() map[string]string {
	out := make(map[string]string, len(s.all))
	for _, a := range s.all {
		out[a.ID] = a.mark
	}
	for id, u := range s.unread {
		out[id] = u.mark
	}
	return out
}

// unread is a stored report that this version cannot read. It stays in the database, and nothing that it may have counts as
// gone.
type unread struct {
	mark  string
	cves  map[string]bool // nil when nobody can tell them either
	about struct{ Name, Scanner string }
}

// Unreadable is what can be said about a stored report that cannot be read.
type Unreadable struct {
	ID, Name, Scanner string
	CVEs              *int // nil when nobody can tell
}

// Unreadable are the stored reports that cannot be read.
func (s *Set) Unreadable() (out []Unreadable) {
	for _, id := range slices.Sorted(maps.Keys(s.unread)) {
		u := s.unread[id]
		one := Unreadable{ID: id, Name: u.about.Name, Scanner: u.about.Scanner}
		if n := len(u.cves); u.cves != nil {
			one.CVEs = &n
		}
		out = append(out, one)
	}
	return out
}

// Lost tells whether this is the ID of a stored report that cannot be read.
func (s *Set) Lost(id string) bool { return s.unread[id] != nil }

// mayHave tells whether a report that cannot be read has a CVE, or could have it.
func (s *Set) mayHave(cve string) bool {
	for _, u := range s.unread {
		if u.cves == nil || u.cves[cve] {
			return true
		}
	}
	return false
}

// Load takes what the database has now. One report that cannot be read does not keep the others away.
func (s *Set) Load(got *store.Reports) *Set {
	var changed []*Asset
	unreadable := map[string]*unread{}
	for id, u := range s.unread {
		if got.Marks[id] == u.mark {
			unreadable[id] = u
		}
	}
	var removed []string
	for i := range got.Changed {
		r := &got.Changed[i]
		a, err := s.read(r)
		if err != nil {
			slog.Error("A stored report cannot be read. The app works without it, keeps it, and counts nothing in it as fixed. The page Scanners says what to do.", "id", r.ID, "error", err.Error())
			u := &unread{mark: r.Mark, cves: cvesIn(r.Findings)}
			_ = json.Unmarshal(r.Payload, &u.about) // what there is of it
			unreadable[r.ID] = u
			removed = append(removed, r.ID)
			continue
		}
		changed = append(changed, a)
	}
	for _, a := range s.all {
		if got.Marks[a.ID] == "" {
			removed = append(removed, a.ID)
		}
	}
	next := s.with(changed, removed, got.Former)
	next.Mark, next.unread = got.Mark, unreadable
	return next.tidy()
}

func (s *Set) read(r *store.Report) (*Asset, error) {
	a := &Asset{}
	if err := json.Unmarshal(r.Payload, a); err != nil {
		return nil, err
	}
	a.ID, a.mark, a.hits = r.ID, r.Mark, []triage.Hit{}
	a.By = person.Name(a.By) // everybody who sees the reports gets it
	a.Built, a.Pushed, a.First = report.SaneTime(a.Built), report.SaneTime(a.Pushed), report.SaneTime(a.First)
	if err := unpackList(r.Findings, func(f *finding) {
		hit := triage.Hit{Flaw: s.book.note(triage.Flaw{CVE: f.CVE, Pkg: f.Pkg, Installed: f.Installed, Fixed: f.Fixed, NoFix: triage.NoFixOf(f.NoFix)}), Code: f.Code, Seen: f.Seen}
		if f.SignedIn {
			hit.Code |= triage.SignedIn
		}
		if f.Kept {
			hit.Code |= triage.Kept
		}
		a.hits = append(a.hits, hit)
	}); err != nil {
		return nil, err
	}
	a.hits = slices.Clip(a.hits)
	return a, nil
}

// cvesIn returns nil when the findings cannot be read either.
func cvesIn(findings []byte) map[string]bool {
	out := map[string]bool{}
	if unpackList(findings, func(f *finding) { out[f.CVE] = true }) != nil {
		return nil
	}
	return out
}

// tidy makes the set smaller when most of the book is about older reports.
func (s *Set) tidy() *Set {
	if len(s.flaws) > 2*s.Hits()+10000 || s.book.size > mostBook()/8 && s.book.size > 2*s.names() {
		return s.compact()
	}
	return s
}

// names is about what the combinations that are in use take.
func (s *Set) names() (size int) {
	used := make([]bool, len(s.flaws))
	cves, pkgs := map[string]bool{}, map[string]bool{}
	for _, a := range s.all {
		for _, h := range a.hits {
			if !used[h.Flaw] {
				used[h.Flaw] = true
				f := &s.flaws[h.Flaw]
				size += sizeOf(f)
				cves[f.CVE], pkgs[f.Pkg] = true, true
			}
		}
	}
	return size + cveSize*len(cves) + pkgSize*len(pkgs)
}

// compact forgets what only older reports said.
func (s *Set) compact() *Set {
	next := &Set{Mark: s.Mark, Former: s.Former, book: newBook(), unread: s.unread}
	for _, a := range s.all {
		b := *a
		b.hits = slices.Clone(a.hits)
		for i := range b.hits {
			b.hits[i].Flaw = next.book.note(s.flaws[b.hits[i].Flaw])
		}
		next.all = append(next.all, &b)
	}
	next.flaws = next.book.all()
	return next
}

// Inventory joins the reports with the inventory of Wazuh, or nil. Group gives a name its group; own is the one to use
// when no rule names one.
func (s *Set) Inventory(base *triage.Inventory, group func(name, os, own string) string) *triage.Inventory {
	r := &triage.Reports{Scanners: s.Scanners(), Flaws: s.flaws, Former: s.Former}
	versions := versionsOf(s.all)
	at, families := map[string]int{}, map[string]string{}
	var on [][]*Asset
	for _, a := range s.all {
		if a.Received.After(r.Updated) {
			r.Updated = a.Received
		}
		k, ok := at[a.Host]
		if !ok {
			k = len(on)
			at[a.Host] = k
			on = append(on, nil)
		}
		on[k] = append(on[k], a)
	}
	for _, list := range on {
		p := triage.Place{Host: describe(base, list, r.Scanners, group)}
		p.Host.Image = versions[p.Host.ID]
		for _, a := range list {
			family, ok := families[a.OS]
			if !ok {
				family = triage.OSFamily(a.OS)
				families[a.OS] = family
			}
			p.Sheets = append(p.Sheets, triage.Sheet{Bit: 1 << slices.Index(r.Scanners, a.Scanner), Family: family, Hits: a.hits})
		}
		r.Places = append(r.Places, p)
	}
	inv := triage.Join(base, r)
	if inv.Joined() { // when nobody has reports, there are no images
		inv.Lines = func(own func(host string) bool) map[string]*triage.Image {
			return versionsOf(slices.DeleteFunc(slices.Clone(s.all), func(a *Asset) bool { return !own(a.Host) }))
		}
	}
	return inv
}

func (a *Asset) group(group func(name, os, own string) string) string {
	own := map[string]string{Image: "Images", App: "Apps"}[a.Kind]
	counts := a.counts()
	return cmp.Or(a.Group, group(counts.Name, counts.OS, own))
}

// describe makes what is shown of a host from the reports about it: what Wazuh says, then what was shown before, then
// what the first scanner says. A group given with a report counts more, but not than Wazuh and the rules for its hosts.
func describe(base *triage.Inventory, list []*Asset, scanners []string, group func(name, os, own string) string) triage.Host {
	speaks := speakers(list)
	a := speaks[0]
	h := triage.Host{ID: a.Host, Name: cmp.Or(a.HostName, a.known(), a.Name), OS: cmp.Or(a.HostOS, a.OS, "Unknown"), Group: cmp.Or(a.HostGroup, a.group(group))}
	if a.Kind != Host {
		h.Kind = a.Kind
	}
	if base != nil {
		if n := base.Host(a.Host); n >= 0 {
			h = base.Hosts[n]
			h.By = triage.ByWazuh
		}
	}
	h.HadFindings, h.Also = true, &triage.Known{}
	know := func(list *[]string, text string) {
		if text != "" && !slices.Contains(*list, text) {
			*list = append(*list, text)
		}
	}
	onWazuh, at := h.By&triage.ByWazuh != 0, ""
	for _, a := range list {
		if own := address(a.Address); own != "" && a.Kind == Host {
			h.Also.Apart = h.Also.Apart || at != "" && at != own
			at = own
		}
		h.By |= 1 << slices.Index(scanners, a.Scanner)
		h.Also.Taken = later(h.Also.Taken, a.Received)
		h.Also.Reports = append(h.Also.Reports, triage.Sighting{ID: a.ID, Scanner: a.Scanner, Version: a.Version, Name: a.Name, Address: a.Address, OS: a.OS, Used: a.Used, Scanned: a.Scanned, Since: a.Created, NoSignIn: a.NoSignIn, Partial: a.Partial, Kept: a.Kept, Stopped: a.Stopped})
	}
	for _, a := range speaks {
		counts := a.counts()
		know(&h.Also.Names, counts.Name)
		know(&h.Also.Groups, a.group(group))
		know(&h.Also.OSes, counts.OS)
		if a.Group != "" && !onWazuh {
			know(&h.Also.Groups, h.Group)
			h.Group = a.Group
		}
	}
	if a.Counts != nil && a.HostOS == "" && a.Counts.OS != a.OS {
		h.Also.OS = cmp.Or(a.Counts.OS, "Unknown")
	}
	return h
}

// short is the name of a host without its domain, in small letters. It is empty for one that names no host.
func short(name string) string {
	name = full(name)
	if _, err := netip.ParseAddr(name); err == nil { // also one that every machine has, such as 127.0.0.1
		return ""
	}
	if name, _, _ = strings.Cut(name, "."); name == "localhost" {
		return ""
	}
	return name
}

// full is the name of a host in the form in which two are compared with their domains.
func full(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

func bare(name string) bool { return !strings.Contains(strings.TrimSuffix(name, "."), ".") }

// address returns an IP address in its usual form, or nothing.
func address(text string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(text))
	if a = a.Unmap().WithZone(""); err != nil || a.IsLoopback() || a.IsUnspecified() {
		return ""
	}
	return a.String()
}

// spot is a host with everything it is known by.
type spot struct {
	id               string
	names, addresses []string
	scanners         []string
	lost             bool // Wazuh lists it as removed
	alone            bool
}

func (p *spot) learn(name, at string) {
	if short(name) != "" {
		p.names = append(p.names, name)
	}
	if at = cmp.Or(address(at), address(name)); at != "" {
		p.addresses = append(p.addresses, at)
	}
}

func wazuhSpot(h *triage.Host) *spot {
	p := &spot{id: h.ID, scanners: []string{triage.Wazuh}}
	if h.Agent != nil {
		p.lost = h.Agent.Status == "removed"
		p.learn(h.Name, h.Agent.IP)
	} else {
		p.learn(h.Name, "")
	}
	return p
}

// spots lists the hosts of Wazuh, then those that only reports know.
func spots(base *triage.Inventory, assets []*Asset) []*spot { return spotsOf(base, assets, nil) }

// spotsOf lists only some of them, by ID.
func spotsOf(base *triage.Inventory, assets []*Asset, ids map[string]bool) (list []*spot) {
	at := map[string]*spot{}
	if base != nil {
		for n := range base.Hosts {
			if ids != nil && !ids[base.Hosts[n].ID] {
				continue
			}
			p := wazuhSpot(&base.Hosts[n])
			at[p.id] = p
			list = append(list, p)
		}
	}
	for _, a := range assets {
		if a.Kind != Host || ids != nil && !ids[a.Host] {
			continue
		}
		p := at[a.Host]
		if p == nil {
			p = &spot{id: a.Host}
			at[a.Host] = p
			list = append(list, p)
		}
		switch counts := a.counts(); {
		case a.Silent:
			p.learn(a.HostName, "") // once it is the only one that is left
		case a.Earlier != nil && a.Counts == nil:
			p.learn(a.Earlier.Name, a.Earlier.Address)
		default:
			p.learn(counts.Name, counts.Address)
		}
		p.scanners, p.alone = append(p.scanners, a.Scanner), p.alone || a.Alone
	}
	return list
}

// match finds the same host among others: by its name without domain, and by its address when only one has it. A scanner
// sees a host once, so one with a report of the same scanner is another host. When something contradicts, it says what:
// then only a person can say that they are the same.
func (p *spot) match(others []*spot) (*spot, string) {
	if p.alone {
		return nil, ""
	}
	var free []*spot
	for _, o := range others {
		if !o.lost && !o.alone && !slices.ContainsFunc(p.scanners, func(name string) bool { return slices.Contains(o.scanners, name) }) {
			free = append(free, o)
		}
	}
	having := func(list []*spot, same func(*spot) bool) (out []*spot) {
		for _, o := range list {
			if same(o) {
				out = append(out, o)
			}
		}
		return out
	}
	common := func(a, b []string, form func(string) string) bool {
		return slices.ContainsFunc(a, func(x string) bool {
			x = form(x)
			return x != "" && slices.ContainsFunc(b, func(y string) bool { return form(y) == x })
		})
	}
	same := func(text string) string { return text }
	var elsewhere []*spot
	free = slices.DeleteFunc(free, func(o *spot) bool {
		other := p.otherDomain(o)
		if other {
			elsewhere = append(elsewhere, o)
		}
		return other
	})
	list := having(free, func(o *spot) bool { return common(p.names, o.names, short) })
	if len(list) > 1 {
		if exact := having(list, func(o *spot) bool { return common(p.names, o.names, full) }); len(exact) == 1 {
			return exact[0], p.against(exact[0])
		}
	} else if len(list) == 0 {
		list = free
	}
	// A name without its domain that another host has too, also one that is not free, does not say which of them it is.
	named := func(o *spot) bool { return !o.lost && !o.alone && !p.otherDomain(o) && common(p.names, o.names, short) }
	whole := func(o *spot) bool {
		return slices.ContainsFunc(p.names, func(x string) bool {
			return !bare(x) && slices.ContainsFunc(o.names, func(y string) bool { return full(x) == full(y) })
		})
	}
	if len(list) == 1 && common(p.names, list[0].names, short) && (whole(list[0]) || len(having(others, named)) == 1) {
		return list[0], p.against(list[0])
	}
	// An address that two hosts have, also one that is not free, tells nothing.
	near := func(o *spot) bool { return common(p.addresses, o.addresses, same) }
	if list = having(list, near); len(list) == 0 {
		list = having(elsewhere, near)
	}
	if len(list) == 1 && len(having(others, func(o *spot) bool { return !o.lost && near(o) })) == 1 {
		return list[0], p.against(list[0])
	}
	return nil, ""
}

// arrived notes the findings that Wazuh has on a host that only reports knew. They may have been fixed before.
func (c *Change) arrived(base *triage.Inventory, n int) {
	h := &base.Hosts[n]
	had, ids := marks(c.set.flaws, c.at(h.ID)...), []string{h.ID}
	for old, now := range c.renamed {
		if now == h.ID {
			ids = append(ids, old) // the history has it until the change is saved
		}
	}
	slices.Sort(ids)
	among := base.Among()
	for i := range base.CVEs {
		if at := base.Finding(i, n); at >= 0 {
			if _, ok := had[base.CVEs[i].ID]; ok {
				continue
			}
			// Reports can be under both IDs, when an earlier read was recorded and never came into use.
			for _, id := range ids {
				c.Reopened = append(c.Reopened, triage.Change{CVE: base.CVEs[i].ID, Host: id, Name: h.Name, Group: h.Group, Severity: int(base.Code[at] >> 7), Pkg: among.Sure(i, at), By: triage.Wazuh})
			}
		}
	}
}

// moves notes the findings that come to a host with the reports about another one. They may have been fixed there before.
func (c *Change) moves(from, to string, base *triage.Inventory) {
	n := base.Host(to)
	if n < 0 || len(c.at(to)) == 0 {
		return // see arrived
	}
	had := marks(c.set.flaws, c.at(to)...)
	come := marks(c.set.flaws, c.at(from)...)
	for _, cve := range slices.Sorted(maps.Keys(come)) {
		if _, ok := had[cve]; !ok {
			c.Reopened = append(c.Reopened, triage.Change{CVE: cve, Host: to, Name: base.Hosts[n].Name, Group: base.Hosts[n].Group, Severity: int(come[cve].code >> 7), Pkg: come[cve].pkg, By: c.at(from)[0].Scanner})
		}
	}
}

// Meet looks for hosts that a report knows already among those of a new read of Wazuh, which is not in use yet. It also
// notes what Wazuh says about them, and gives both the earliest day of each finding. Before is the last read, or nil.
func (s *Set) Meet(before, base *triage.Inventory) *Change {
	c := s.Change()
	if len(s.all) == 0 {
		return c
	}
	all := spots(base, s.all)
	wazuh := all[:len(base.Hosts)]
	for _, p := range all {
		n := base.Host(p.id)
		if p.scanners[0] == triage.Wazuh && (len(p.scanners) == 1 || !p.lost) {
			continue
		}
		own := *p
		if p.scanners[0] == triage.Wazuh {
			own.scanners = p.scanners[1:] // it was removed from Wazuh, and may be there again as another agent
		}
		to, but := own.match(wazuh)
		if to == nil || but != "" {
			continue
		}
		for _, o := range spots(nil, c.at(p.id)) { // the next one is compared with these reports too
			to.scanners, to.names, to.addresses = append(to.scanners, o.scanners...), append(to.names, o.names...), append(to.addresses, o.addresses...)
		}
		if n < 0 {
			c.rename(p.id, to.id)
		}
		c.moves(p.id, to.id, base)
		for _, a := range c.at(p.id) {
			a = c.edit(a)
			if a.Host = to.id; n < 0 {
				a.had(p.id)
			}
			a.Silent = a.Silent || a.Bound // it was the first about another host
			a.Agreed = true
		}
	}
	of := map[string][]*Asset{}
	for _, a := range c.now {
		of[a.Host] = append(of[a.Host], a)
	}
	flaws, asked := s.flaws, map[string]bool{}
	for _, a := range slices.Clone(c.now) {
		n := base.Host(a.Host)
		if n < 0 || a.Kind != Host {
			continue
		}
		if !asked[a.Host] && (before == nil || before.Host(a.Host) < 0) {
			asked[a.Host] = true
			c.arrived(base, n)
		}
		if h := &base.Hosts[n]; a.HostName != h.Name || a.HostOS != h.OS || a.HostGroup != h.Group {
			a = c.edit(a)
			a.HostName, a.HostOS, a.HostGroup = h.Name, h.OS, h.Group
		}
		if !a.Agreed && a.agrees(of[a.Host], base) { // from before this was noted
			a = c.edit(a)
			a.Agreed = true
		}
		var hits []triage.Hit
		for k, hit := range a.hits {
			i := base.CVE(flaws[hit.Flaw].CVE)
			if i < 0 {
				continue
			}
			p := base.Finding(i, n)
			switch {
			case p < 0:
			case hit.Seen < base.Seen[p]:
				base.SetSeen(p, hit.Seen)
			case hit.Seen > base.Seen[p]:
				if hits == nil {
					hits = slices.Clone(a.hits)
				}
				hits[k].Seen = base.Seen[p]
			}
		}
		if hits != nil {
			a = c.edit(a)
			a.hits, c.edited[a.ID] = hits, true
		}
	}
	return c
}
