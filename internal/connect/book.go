package connect

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// Book is what was fetched from all connections whose reports count as one scanner. They belong together, because an
// image that two clusters run is one asset. It is stored as JSON. When it is lost, everything is fetched again.
type Book struct {
	Units  map[string]*Known    `json:"units"`           // by connection and key
	Assets map[string]*Done     `json:"assets"`          // what was handed over last
	Marks  map[string]string    `json:"marks"`           // of List, by connection
	Whole  map[string]time.Time `json:"whole"`           // the last complete list, by connection
	Half   map[string]bool      `json:"half"`            // connections whose last round broke off after it read a part
	Short  map[string]bool      `json:"short,omitempty"` // connections whose last list has units that nothing is known about

	Seen map[string]map[string]*Seen `json:"seen,omitempty"` // by connection and sort
	// Units whose report could not be fetched at the last try, by connection and key. They are tried after all others.
	Missed map[string]Missed `json:"missed,omitempty"`
	// The connections that were there when the book was new or lost, with that time, until each was read once.
	Again map[string]time.Time `json:"again,omitempty"`
}

// Missed says when a report could not be fetched, and why.
type Missed struct {
	At  time.Time `json:"at"`
	Why string    `json:"why"`
}

// Known is a unit with what it is about.
type Known struct {
	Unit
	Line   string    `json:"line"` // the connection
	Leaves bool      `json:"leaves,omitempty"`
	Covers []Cover   `json:"covers,omitempty"`
	Gone   time.Time `json:"gone,omitzero"`    // since when it is not listed
	Bad    string    `json:"bad,omitempty"`    // why its report cannot be read
	Behind string    `json:"behind,omitempty"` // why there is a newer version that could not be fetched
	Reads  string    `json:"reads,omitempty"`  // the settings that it was read with, see Config.reads; empty: not known
	Looks  string    `json:"looks,omitempty"`  // the same for those that hide findings, see Config.looks
	Names  int       `json:"names,omitempty"`  // the way in which images got their names, see naming
	Past   []Past    `json:"past,omitempty"`   // the hosts that its addresses had before, the latest first
}

// Cover is an asset in the reports of a unit. Units with the same build of an image say the same, so the latest counts.
type Cover struct {
	Asset   string    `json:"asset"`
	Build   string    `json:"build,omitempty"`
	Scanned time.Time `json:"scanned,omitzero"`
	// The sorts of findings in the report.
	Has report.Sorts `json:"has,omitempty"`
	// The unit is not listed any more, and its scan is too old to count.
	Out bool `json:"out,omitempty"`
	// The other name of an image whose report does not tell which one is right.
	Or string `json:"or,omitempty"`
	// Of a host: who the scan says it is, see said, and since which scan of this unit it has said so without a break. Said is
	// empty when an earlier version made this. No time: since before anybody noted it.
	Said  string    `json:"said,omitempty"`
	Since time.Time `json:"since,omitzero"`
	New   bool      `json:"new,omitempty"` // of a host: the scan was not handed over yet
	// What other units say about this host, see sight.apart.
	Both map[string]*Word `json:"both,omitempty"`
}

// naming is higher when the parser gives some images another name than before. Reports with such a name are read again.
const naming = 1

// misnamed tells whether a unit has an image under a name that this version would not give it.
func (k *Known) misnamed() bool {
	return k.Names < naming && slices.ContainsFunc(k.Covers, func(c Cover) bool {
		_, _, _, wrong := report.Misnamed(strings.TrimPrefix(c.Asset, "image:"))
		return wrong
	})
}

// Done is what was handed over about an asset.
type Done struct {
	Sum    string               `json:"sum"` // of everything that went into it
	Builds map[string]time.Time `json:"builds,omitempty"`
	Leaves bool                 `json:"leaves,omitempty"`
	Quiet  bool                 `json:"quiet,omitempty"`  // less is read than before, so what is gone next is not fixed
	Forget bool                 `json:"forget,omitempty"` // with Quiet: because somebody removed a connection and let its findings go
	Less   bool                 `json:"less,omitempty"`   // with Quiet: because its settings were changed
	Out    bool                 `json:"out,omitempty"`    // the settings leave it out now, so nobody knows whether it is still there
	Blind  bool                 `json:"blind,omitempty"`  // its connection was taken out of the configuration
}

// Line is an open connection.
type Line struct {
	*Config
	Connector
}

// Hand is one step for an asset: a report to take, or the news that nothing lists the asset any more.
type Hand struct {
	Asset  string // see AssetKey
	Report *report.Report
	From   []string  // the IDs of the connections
	Builds []string  // that the report was made from
	Since  time.Time // without a report: since when it is not listed
	Remove bool      // its time is over
	Out    bool      // the settings leave it out
	Into   string    // with Remove: the right name of the asset, which has the decisions from now on
	Quiet  bool      // what the report does not have any more is not fixed
	Forget bool      // with Quiet: see Done
	Less   bool      // with Quiet: see Done
	Looks  []string  // what the report was made from, and with which settings, see plan.looks
	Group  string    // for the asset
	// The images whose place this one has taken in the same workload, by AssetKey.
	After []string
	// Without a report: only After and when it was built and pushed are news.
	Dated         bool
	Built, Pushed time.Time

	Older   bool         // the report is Partial only because a later one is gone
	Sure    report.Sorts // what its scans have looked for: findings of these sorts that are missing are gone
	Apart   bool         // other scans of the address saw another machine and are left out, see apart
	Release bool         // without a report: this is known since the last one
	Also    []string     // without a report: the connections that read what somebody handed in

	took []*Known // the units that the report is made from
}

// Stored is what FlawForge has about an asset now.
type Stored struct {
	From    []string     // the connections of the last report, nil when somebody handed it in
	Also    []string     // that read it too then
	Stopped time.Time    // since when nothing lists it any more
	Asks    report.Sorts // the sorts of findings that wait, because a filter could have taken them away

	Build         string // of the last report
	Empty         bool   // it has no finding
	Built, Pushed time.Time
}

// Store takes what was fetched.
type Store interface {
	// Assets returns the images and apps of the scanner by AssetKey.
	Assets() map[string]Stored
	// Apply does all steps or none. Refused says for an asset why its report is not taken; Again tells whether it may be later.
	Apply(ctx context.Context, hands []Hand) (refused map[string]Refusal, err error)
	Save(ctx context.Context, b *Book) error
}

// Refusal is why a report was not taken.
type Refusal struct {
	Text  string
	Again bool // worth another try, for example after room was made
}

// AssetKey names an image or app, which is the same everywhere.
func AssetKey(kind, name string) string { return kind + ":" + name }

// Result is what a round did.
type Result struct {
	Units, New, Assets, Stopped int
	Findings                    int // in the reports that were taken
	Bad                         []string
	BadCount                    int
	Unread                      []string
	Note                        string
	Doubts                      []Doubt
}

// Round fetches what is new from one connection and hands over what changes with it. The other lines are those of the
// same scanner: an asset can need their reports too.
type Round struct {
	Book  *Book
	Lines map[string]*Line // that can be asked, by ID
	IDs   map[string]bool  // all that there are, also paused ones
	Old   time.Duration    // after which the report of a scan does not count any more next to a newer one
	Store Store
	Now   func() time.Time

	Confirmed Confirmation
	Pause     func(context.Context) // before each question for a report and each batch, optional: it can wait for a better moment
	Longest   time.Duration         // for reading the list, new reports, and those that are needed again; 0 is three hours each

	again  context.Context  // for what is fetched a second time
	line   string           // the one that is read
	down   map[string]error // connections that failed in this round
	denied map[string]error // units that could not be read in this round, which are not asked for twice
	failed int              // units in a row that the source could not give
	late   bool             // those are read now that it could not give the last time either, so they say nothing about the others
	held   map[string]*holding
	// the units whose place another one has now, with that one
	replaced map[string]string
	after    map[string][]string // see Hand.After
	order    []string
	finds    int // in held
	size     int // bytes of held
	noted    int // bytes of the book, about
	result   Result
	bad      []string
}

type holding struct {
	list        []report.Report
	about       map[string][]int // the reports by the asset that they are about, see coverKey and orKey
	finds, size int
	future      bool // a scan was dated later than now
}

const (
	mostHeld   = 200_000 // findings that wait in memory for the reports they belong to
	mostBytes  = 128 << 20
	batchFinds = 50_000
	batchBytes = 64 << 20
	// A source that is slow without an end would keep all others of its scanner waiting.
	mostListing = 3 * time.Hour
	batchSize   = 100
	mostMerged  = 160 << 20 // bytes of the reports that one asset is made from
	wholeEvery  = 24 * time.Hour
	// GoneAfter is how long something may be missing in the list before it leaves. The Trivy Operator deletes its reports
	// every day and writes them again.
	GoneAfter = 72 * time.Hour
	// What the book may take. A source of 5,000 images takes about 3 MB.
	mostNoted  = 48 << 20
	mostCovers = 10_000 // assets in one report
	mostBad    = 5
	mostFailed = 3 // units in a row before the source as a whole counts as not readable
)

func newBook(b *Book) {
	if b.Units == nil {
		b.Units = map[string]*Known{}
	}
	if b.Assets == nil {
		b.Assets = map[string]*Done{}
	}
	if b.Marks == nil {
		b.Marks = map[string]string{}
	}
	if b.Whole == nil {
		b.Whole = map[string]time.Time{}
	}
	if b.Half == nil {
		b.Half = map[string]bool{}
	}
	if b.Short == nil {
		b.Short = map[string]bool{}
	}
	if b.Missed == nil {
		b.Missed = map[string]Missed{}
	}
	if b.Seen == nil {
		b.Seen = map[string]map[string]*Seen{}
	}
}

// size is about what a unit takes in memory.
func (k *Known) size() int {
	n := 400 + len(k.Line) + 2*len(k.Key) + len(k.Version) + len(k.Name) + len(k.Place) + len(k.Spot) + len(k.Scope)
	for i := range k.Covers {
		n += 80 + len(k.Covers[i].Asset) + len(k.Covers[i].Build) + len(k.Covers[i].Said)
		n += sizeOf(k.Covers[i].Both)
	}
	for i := range k.Past {
		n += 60 + len(k.Past[i].Asset) + len(k.Past[i].Said) + sizeOf(k.Past[i].Both)
	}
	return n
}

func (r *Round) longest() time.Duration { return cmp.Or(r.Longest, mostListing) }

func unitKey(line, key string) string { return line + "/" + key }

// Fetch does the round. After an error everything that was read before it counts, and nothing leaves because of it.
func (r *Round) Fetch(ctx context.Context, line *Line) (Result, error) {
	newBook(r.Book)
	r.line, r.down, r.held, r.replaced = line.ID, map[string]error{}, map[string]*holding{}, map[string]string{}
	r.after = map[string][]string{}
	r.denied = map[string]error{}
	defer func() {
		for _, l := range r.Lines {
			if open, ok := l.Connector.(interface{ Done() }); ok {
				open.Done()
			}
		}
	}()
	b, now := r.Book, r.Now()
	if len(b.Whole)+len(b.Units) == 0 && b.Again == nil {
		b.Again = map[string]time.Time{}
		for id := range r.Lines {
			b.Again[id] = now
		}
	}
	r.noted = 0
	for _, k := range b.Units {
		r.noted += k.size()
	}
	mark := b.Marks[line.ID]
	if now.Sub(b.Whole[line.ID]) >= wholeEvery {
		mark = ""
	}
	listing, cancel := context.WithTimeout(ctx, r.longest())
	list, err := line.List(listing, mark)
	cancel()
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			err = &Problem{Text: "The list of the source took longer than three hours.", Do: "Name only a part of it in the settings.", Err: err}
		}
		return r.result, err
	}
	r.result.Note = list.Note
	if err := r.compare(line, list, now); err != nil {
		return r.result, err
	}
	delete(b.Short, line.ID)
	if len(list.Unread)+len(list.Left) > 0 {
		b.Short[line.ID] = true
	}
	// One source must not keep all others of its scanner waiting. What was read counts, and the next round goes on.
	reading, cancel := context.WithTimeout(ctx, r.longest())
	failed := r.read(reading, line, list)
	if failed != nil && reading.Err() != nil && ctx.Err() == nil {
		failed = &Problem{Text: "Not all reports could be read in three hours.", Do: "It goes on by itself. If it stays like this, name only a part of the source in the settings.", Err: failed}
	}
	cancel()
	r.replace(line)
	if delete(b.Half, line.ID); failed != nil {
		b.Half[line.ID] = true
	}
	if ctx.Err() != nil {
		return r.result, ctx.Err()
	}
	// Reports that are not in memory any more are fetched again, also from the other connections. That has an end too.
	again, cancel := context.WithTimeout(ctx, r.longest())
	r.again = again
	err = r.settle(ctx)
	tired := again.Err() != nil
	cancel()
	if err != nil {
		return r.result, err
	}
	if failed == nil {
		failed = r.down[line.ID] // while reports were fetched again
		if failed != nil && tired {
			failed = &Problem{Text: "Not all reports could be read again in three hours.", Do: "It goes on by itself. If it stays like this, look at how fast the sources of this scanner answer.", Err: failed}
		}
	}
	if failed == nil {
		b.Marks[line.ID] = list.Mark
		maps.DeleteFunc(b.Marks, func(name, _ string) bool { return !r.IDs[name] })
		maps.DeleteFunc(b.Whole, func(name string, _ time.Time) bool { return !r.IDs[name] })
		if !list.Changes {
			b.Whole[line.ID] = now
			delete(b.Again, line.ID)
		}
	}
	r.count(line)
	for _, s := range b.Seen[line.ID] {
		s.forget(now)
	}
	r.result.Doubts = r.ask(line.ID, r.plans())
	return r.result, errors.Join(failed, r.Store.Save(ctx, b))
}

// compare notes what is not listed any more. Nothing leaves at once unless something else took its place.
func (r *Round) compare(line *Line, list *Listing, now time.Time) error {
	b := r.Book
	for _, scope := range slices.Sorted(maps.Keys(list.Unread)) {
		r.result.Unread = append(r.result.Unread, scope+": "+list.Unread[scope].Error())
	}
	listed, spots, live := map[string]bool{}, map[string]string{}, 0
	for i := range list.Units {
		u := &list.Units[i]
		listed[unitKey(line.ID, u.Key)] = true
		if u.Spot != "" {
			spots[u.Scope+"\n"+u.Spot] = u.Key // only something of the same scope can take a place
		}
	}
	for _, k := range b.Units {
		if k.Line == line.ID && k.Gone.IsZero() {
			live++
		}
	}
	if len(list.Units) == 0 && !list.Changes && live > 0 && len(list.Unread) == 0 {
		return &Problem{Text: "The source is suddenly empty. What it had before stays.", Do: "Check that the scanner still runs and that the account still sees its results. If it is right, remove the assets by hand."}
	}
	for key, k := range b.Units {
		mine := k.Line == line.ID
		switch {
		case mine && listed[key]:
			k.Gone = time.Time{}
			continue
		case mine && (list.Changes || list.Unread[k.Scope] != nil || list.Left[k.Scope]):
			continue // nobody said that it is gone
		case mine && k.Spot != "" && spots[k.Scope+"\n"+k.Spot] != "":
			r.replaced[key] = unitKey(line.ID, spots[k.Scope+"\n"+k.Spot])
			continue
		case !mine && r.IDs[k.Line]:
			continue // its own round decides
		}
		if k.Gone.IsZero() {
			k.Gone = now
		}
		wait := r.wait(line, k)
		if !mine {
			wait = r.wait(nil, k) // the connection was taken out of the settings
		}
		if now.Sub(k.Gone) >= wait {
			b.quiet(k)
			for _, c := range k.Covers {
				if d := b.Assets[c.Asset]; d == nil {
					continue
				} else if !mine {
					d.Blind = true
				} else if k.Reads != line.reads() {
					d.Less, d.Out = true, true
				}
			}
			delete(b.Units, key)
		}
	}
	return nil
}

// replace drops the units in whose place another one runs, once the report about that one is there.
func (r *Round) replace(line *Line) {
	for old, now := range r.replaced {
		k := r.Book.Units[now]
		if k == nil || len(k.Covers) == 0 {
			continue
		}
		if before := r.Book.Units[old]; before != nil {
			for _, b := range before.Covers {
				for _, a := range k.Covers {
					if a.Asset != b.Asset && versions(a.Asset, b.Asset) && !slices.Contains(r.after[a.Asset], b.Asset) {
						r.after[a.Asset] = append(r.after[a.Asset], b.Asset)
					}
				}
			}
		}
		delete(r.Book.Units, old)
	}
}

// versions tells whether two assets are versions of one image.
func versions(a, b string) bool {
	x, image := strings.CutPrefix(a, AssetKey("image", ""))
	y, too := strings.CutPrefix(b, AssetKey("image", ""))
	first, _ := report.Repository(x)
	second, _ := report.Repository(y)
	return image && too && first == second
}

// dates are when the build of an asset was made. Another build with the same name says nothing about it.
func (p *plan) dates(build string) (built, pushed time.Time) {
	for _, x := range p.parts {
		if x.Build == build {
			if built.IsZero() {
				built = x.Built
			}
			if pushed.IsZero() {
				pushed = x.Pushed
			}
		}
	}
	return report.SaneTime(built).Truncate(time.Second), report.SaneTime(pushed).Truncate(time.Second)
}

// unsure tells whether there can be more about an asset than the book says, because one of its connections was read only
// in part, or not since the book was lost. Nothing leaves or counts as fixed then.
func (r *Round) unsure(lines []string) bool {
	return slices.ContainsFunc(lines, func(name string) bool {
		return r.IDs[name] && (r.Book.Half[name] || name != r.line && r.Book.Whole[name].IsZero())
	})
}

func (r *Round) wait(line *Line, k *Known) time.Duration {
	if line != nil && line.Gone > 0 {
		return line.Gone
	}
	if k.Leaves {
		return GoneAfter
	}
	return r.Old
}

// read fetches the units that are new or changed.
func (r *Round) read(ctx context.Context, line *Line, list *Listing) error {
	b, reads := r.Book, line.reads()
	r.recall(ctx, line, list)
	order := r.inOrder(line, list)
	var last error // of a report that could not be fetched
	for _, i := range order.units {
		if i == order.missed {
			r.failed, r.late = 0, true
			defer func() { r.failed, r.late = 0, false }()
		}
		u := list.Units[i]
		u.Built, u.Pushed = report.SaneTime(u.Built), report.SaneTime(u.Pushed)
		key := unitKey(line.ID, u.Key)
		old := b.Units[key]
		if u.Later {
			if old != nil {
				u.Version = old.Version
				old.Unit = u
			} else {
				b.Short[line.ID] = true
			}
			continue
		}
		// Another server can have something else under the same key and version.
		if old != nil && old.Version == u.Version && !old.misnamed() && (old.Looks == line.looks() || old.Looks == "" && (old.Reads == "" || old.Reads == reads)) {
			old.Unit, old.Behind, old.Reads, old.Looks = u, "", reads, line.looks() // its place can have another name
			delete(b.Missed, key)
			continue
		}
		k := &Known{Unit: u, Line: line.ID, Leaves: line.Kind.Leaves, Reads: reads, Looks: line.looks()}
		if old != nil {
			k.Covers, k.Names, k.Past = old.Covers, old.Names, old.Past
		}
		var err error
		if missed, again := b.Missed[key]; again && r.failed >= mostFailed {
			err = &Problem{Text: missed.Why} // it is among the first to be tried in the next round
		} else {
			if _, err = r.get(ctx, k); ctx.Err() != nil {
				return ctx.Err()
			}
			if err == nil || answered(err) {
				delete(b.Missed, key)
			} else if ofUnit(err) {
				b.Missed[key] = Missed{r.Now(), inWords(err)}
				last = err
			}
		}
		damaged := new(report.Error)
		switch {
		case err == nil:
		case errors.Is(err, ErrGone):
			if old != nil && old.Gone.IsZero() {
				old.Gone = r.Now()
			}
			continue
		case errors.Is(err, ErrLater):
			b.Short[line.ID] = b.Short[line.ID] || old == nil
			continue
		case errors.As(err, &damaged):
			k.Bad = damaged.Text
			if damaged.Quoted != "" { // words of the source, which are only for the log
				slog.Warn("A report cannot be read", "connection", line.Name, "report", cmp.Or(u.Name, u.Key), "detail", damaged.Error())
			}
			b.Short[line.ID] = b.Short[line.ID] || old == nil
		case ofUnit(err) && r.down[line.ID] == nil:
			// One report that the source cannot give must not keep all others away.
			why := inWords(err)
			if old != nil {
				old.Behind = why
			} else {
				b.Short[line.ID] = true
				r.complain(cmp.Or(u.Name, u.Key) + ": " + why)
			}
			continue
		default:
			return err
		}
		if old != nil {
			r.noted -= old.size()
		}
		if r.noted += k.size(); r.noted > mostNoted {
			return errTooMany
		}
		if old != nil && old.Reads != "" && old.Reads != reads {
			b.quiet(old) // the settings leave out what it does not have any more, or nobody can tell
			for _, c := range old.Covers {
				if d := b.Assets[c.Asset]; d != nil {
					if d.Less = true; old.Looks != k.Looks {
						d.Sum = "" // it is another report, also with the same version
					}
				}
			}
		} else {
			b.learn(k, old, r.Now())
		}
		b.Units[key] = k
		r.result.New++
	}
	if last != nil && r.result.New == 0 && !slices.ContainsFunc(list.Units, func(u Unit) bool {
		k := b.Units[unitKey(line.ID, u.Key)]
		return k != nil && k.Behind == ""
	}) {
		return last // it gives none of its reports, so it is no trouble of some of them
	}
	return nil
}

// queue are the places of units in a list, and the place of the first one that could not be fetched before, or -1.
type queue struct {
	units  []int
	missed int
}

// inOrder puts the units that could not be fetched at the last try behind all others, the one that waits longest first. So
// a few that fail each time do not keep the others away, and all of them get their turn.
func (r *Round) inOrder(line *Line, list *Listing) queue {
	b, listed := r.Book, map[string]bool{}
	var out, late []int
	for i := range list.Units {
		key := unitKey(line.ID, list.Units[i].Key)
		if _, missed := b.Missed[key]; missed {
			late = append(late, i)
		} else {
			out = append(out, i)
		}
		listed[key] = true
	}
	maps.DeleteFunc(b.Missed, func(key string, _ Missed) bool {
		id, _, _ := strings.Cut(key, "/")
		return strings.HasPrefix(key, unitKey(line.ID, "")) && !listed[key] || !r.IDs[id]
	})
	if len(late) == 0 {
		return queue{out, -1}
	}
	slices.SortStableFunc(late, func(i, j int) int {
		return b.Missed[unitKey(line.ID, list.Units[i].Key)].At.Compare(b.Missed[unitKey(line.ID, list.Units[j].Key)].At)
	})
	return queue{append(out, late...), late[0]}
}

func inWords(err error) string {
	if p, ok := errors.AsType[*Problem](err); ok {
		return p.Text
	}
	return "The source could not give its latest report."
}

func (r *Round) pause(ctx context.Context) {
	if r.Pause != nil {
		r.Pause(ctx)
	}
}

// get returns the reports of a unit, from memory if they are still there, and notes what they are about.
func (r *Round) get(ctx context.Context, k *Known) ([]report.Report, error) {
	key := unitKey(k.Line, k.Key)
	if h := r.held[key]; h != nil {
		return h.list, nil
	}
	if err := cmp.Or(r.down[k.Line], r.denied[key]); err != nil {
		return nil, err
	}
	line := r.Lines[k.Line]
	if line == nil {
		return nil, &Problem{Text: "The connection is not in use."}
	}
	r.pause(ctx)
	list, err := line.Get(ctx, &k.Unit)
	future := false
	if err == nil {
		future, err = r.expected(line, list)
	}
	if err != nil {
		if answered(err) {
			r.failed = 0
		} else if r.failed++; ctx.Err() != nil || !ofUnit(err) || r.failed >= mostFailed && !r.late {
			r.down[k.Line] = err
		}
		if ctx.Err() == nil {
			r.denied[key] = err
		}
		return nil, err
	}
	r.failed = 0
	before, hosts := k.Covers, map[string]*Cover{}
	for i := range before {
		hosts[before[i].Asset] = &before[i]
	}
	if k.Names < naming {
		before = nil
	}
	k.Bad, k.Covers, k.Names = "", nil, naming
	h, there := &holding{list: list, about: make(map[string][]int, len(list)), finds: 1, future: future}, map[[2]string]bool{}
	for i := range list {
		a := &list[i].Asset
		c := Cover{Asset: coverKey(k.Line, a), Build: key, Scanned: list[i].Scanned, Has: report.SortsOf(list[i].Findings)}
		if a.Kind == "image" && a.ID != "" {
			c.Build = a.ID
		}
		c.Or = orKey(a)
		if a.Kind == "host" {
			was := hosts[c.Asset]
			c.Said, c.Since = said(a), was.since(&list[i])
			if was != nil && sameWord(c.Said, was.Said) {
				c.Both = was.Both
				delete(hosts, c.Asset) // what is left in there goes to the past
			} else {
				c.Both = k.recognise(&c)
			}
			c.New = was == nil || was.New || c.Scanned.IsZero() || !was.Scanned.Equal(c.Scanned)
		}
		if h.about[c.Asset] = append(h.about[c.Asset], i); c.Or != "" && c.Or != c.Asset {
			h.about[c.Or] = append(h.about[c.Or], i)
		}
		if c.Or != "" && slices.ContainsFunc(before, func(b Cover) bool { return b.Asset == c.Or && b.Build == c.Build }) {
			c.Asset, c.Or = c.Or, "" // it was decided already
		}
		if of := [2]string{c.Asset, c.Build}; !there[of] {
			there[of] = true
			k.Covers = append(k.Covers, c)
		}
		h.finds += len(list[i].Findings) + 1
		h.size += list[i].Size + 100 // with its place in about
	}
	k.past(hosts)
	r.held[key], r.order = h, append(r.order, key)
	r.finds, r.size = r.finds+h.finds, r.size+h.size
	for (r.finds > mostHeld || r.size > mostBytes) && len(r.order) > 1 {
		first := r.held[r.order[0]]
		r.finds, r.size = r.finds-first.finds, r.size-first.size
		delete(r.held, r.order[0])
		r.order = r.order[1:]
	}
	return list, nil
}

// expected refuses reports that a source of this kind does not have. Otherwise one that somebody took over could speak for
// the reports of any other scanner.
func (r *Round) expected(line *Line, list []report.Report) (future bool, err error) {
	now := r.Now()
	if len(list) > mostCovers {
		return false, &report.Error{Text: "It is about more assets than FlawForge reads from one report."}
	}
	for i := range list {
		x := &list[i]
		if !strings.EqualFold(x.Scanner, line.Kind.Scanner) || len(line.Kind.Assets) > 0 && !slices.Contains(line.Kind.Assets, x.Asset.Kind) {
			return false, &report.Error{Text: "It is a report of another scanner, or about something else than this source scans."}
		}
		if x.Scanned = report.SaneTime(x.Scanned); x.Scanned.After(now) {
			x.Scanned, future = now, true // or no later report could take its place
		}
	}
	return future, nil
}

// answered tells whether the source did its part: the report cannot be read, or there is none now.
func answered(err error) bool {
	damaged := new(report.Error)
	return errors.Is(err, ErrGone) || errors.Is(err, ErrLater) || errors.As(err, &damaged)
}

// ofUnit tells whether an error can be about one unit alone. It cannot when the source does not let anybody in, asks for
// fewer requests or cannot be reached. Everything else can, such as a report that takes too long or is too large.
func ofUnit(err error) bool {
	switch status := StatusOf(err); {
	case status == http.StatusUnauthorized, status == http.StatusProxyAuthRequired, status == http.StatusTooManyRequests, status >= 300 && status < 400:
		return false
	case status != 0:
		return true
	}
	if answered(err) {
		return false
	}
	if p, ok := errors.AsType[*Problem](err); ok && (p.Wait || p.Whole) {
		return false
	}
	return !unreachable(err)
}

// coverKey names an asset. A host belongs to its connection: two networks can have the same addresses.
func coverKey(line string, a *report.Asset) string {
	if a.Kind == "image" || a.Kind == "app" {
		return AssetKey(a.Kind, a.Name)
	}
	return "host:" + line + "/" + cmp.Or(a.Address, a.ID, strings.ToLower(a.Name))
}

func orKey(a *report.Asset) string {
	if a.Or == "" {
		return ""
	}
	return AssetKey(a.Kind, a.Or)
}

// decide gives an image its doubtful name when another report of the same build from the same place surely has it.
func (b *Book) decide() {
	type at struct{ line, scope, asset, build string }
	var sure map[at]bool
	for _, k := range b.Units {
		for i := range k.Covers {
			c := &k.Covers[i]
			if c.Or == "" {
				continue
			}
			if sure == nil {
				sure = map[at]bool{}
				for _, k := range b.Units {
					for _, c := range k.Covers {
						if c.Or == "" && k.Names == naming {
							sure[at{k.Line, k.Scope, c.Asset, c.Build}] = true
						}
					}
				}
			}
			if sure[at{k.Line, k.Scope, c.Or, c.Build}] {
				c.Asset, c.Or = c.Or, ""
			}
		}
	}
}

type piece struct {
	*Known
	*Cover
}

// plan is what an asset is made from.
type plan struct {
	asset   string
	parts   []piece // the latest of each build from each connection, the newest first
	builds  map[string]time.Time
	places  []string
	partial string
	older   bool      // that is only because the latest report is gone
	since   time.Time // when nothing lists it any more
	left    bool      // out by the settings of now, so nobody knows whether it is still there
	leaves  bool
	sum     string
	apart   bool     // merge left out scans of the address that saw another machine
	took    []*Known // the units of the report that merge made
	others  []other  // what was left out and is new
}

// other is a scan of the machine that was at an address before.
type other struct {
	piece
	*report.Report
}

// looks says for each part who read it, with which settings, and where: the unit for a host, because another task looks for
// something else, and only the scope for an image, because each rollout has a unit of its own.
func (p *plan) looks() (out []string) {
	for _, x := range p.parts {
		where := x.Key
		if x.Leaves {
			where = x.Scope
		}
		sum := sha256.Sum256([]byte(where))
		out = append(out, x.Line+" "+x.Looks+" "+hex.EncodeToString(sum[:8]))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// plans works out for every asset what it should be made from now. That needs no report.
func (r *Round) plans() []*plan {
	r.Book.decide()
	by := map[string][]piece{}
	for _, key := range slices.Sorted(maps.Keys(r.Book.Units)) {
		k := r.Book.Units[key]
		for i := range k.Covers {
			c := &k.Covers[i]
			by[c.Asset] = append(by[c.Asset], piece{k, c})
		}
	}
	var out []*plan
	for _, asset := range slices.Sorted(maps.Keys(by)) {
		out = append(out, r.plan(asset, by[asset]))
	}
	return out
}

func (r *Round) plan(asset string, all []piece) *plan {
	p := &plan{asset: asset, builds: map[string]time.Time{}}
	newest := time.Time{}
	for _, x := range all {
		if x.Scanned.After(newest) {
			newest = x.Scanned
		}
	}
	// A build is what the source says it is. Two connections that name the same one can both be right, so both count, and
	// so do two namespaces of a cluster, because who can write in one can claim any build.
	type of struct{ build, line, scope string }
	latest, lost := map[of]piece{}, map[of]piece{}
	for _, x := range all {
		if !x.Leaves && !x.Gone.IsZero() && newest.Sub(x.Scanned) > r.Old {
			if d := r.Book.Assets[asset]; !x.Out && d != nil {
				x.Out, d.Quiet, d.Forget = true, true, false // what it had was kept until now, and nobody looks for it any more
			}
			continue
		}
		// One that is still listed counts however old it is: nobody has looked again for what it has found.
		x.Out = false
		p.leaves = p.leaves || x.Leaves
		if x.Behind != "" && p.partial == "" {
			p.partial = "The latest report of " + cmp.Or(x.Name, x.Key) + " could not be fetched"
		}
		if x.Place != "" && !slices.Contains(p.places, x.Place) {
			p.places = append(p.places, x.Place)
		}
		in := latest
		if !x.Gone.IsZero() {
			in = lost
			if l := r.Lines[x.Line]; l != nil && x.Reads != "" && x.Reads != l.reads() {
				p.left = true
			}
			if x.Gone.After(p.since) {
				p.since = x.Gone
			}
		}
		if old, ok := in[of{x.Build, x.Line, x.Scope}]; !ok || x.Scanned.After(old.Scanned) {
			in[of{x.Build, x.Line, x.Scope}] = x
		}
	}
	slices.Sort(p.places)
	sorted := func(m map[of]piece) []piece {
		return slices.SortedFunc(maps.Values(m), func(a, b piece) int {
			return cmp.Or(strings.Compare(a.Build, b.Build), strings.Compare(a.Line, b.Line), strings.Compare(a.Scope, b.Scope))
		})
	}
	for _, x := range sorted(latest) {
		p.parts = append(p.parts, x)
		if x.Scanned.After(p.builds[x.Build]) {
			p.builds[x.Build] = x.Scanned
		}
	}
	slices.SortStableFunc(p.parts, func(a, b piece) int { return b.Scanned.Compare(a.Scanned) })
	if len(p.parts) > 0 {
		p.since = time.Time{}
		done := r.Book.Assets[asset]
		for _, x := range sorted(lost) {
			if _, ok := latest[of{x.Build, x.Line, x.Scope}]; !ok && p.partial == "" {
				p.partial = lostText(x)
			}
		}
		for build, at := range p.builds {
			if done != nil && done.Builds[build].After(at) {
				if p.partial == "" {
					p.partial, p.older = "The latest report about it is gone, and the one that is left is older", true
				}
				p.builds[build] = done.Builds[build] // until there is a newer one
			}
		}
	}
	sum := sha256.New()
	for _, x := range p.parts {
		fmt.Fprintf(sum, "%s\n%s\n%s\n", x.Build, unitKey(x.Line, x.Key), x.Version)
	}
	fmt.Fprintf(sum, "%s\n%t\n%s", p.partial, p.since.IsZero(), strings.Join(p.places, "\n"))
	p.sum = hex.EncodeToString(sum.Sum(nil)[:12])
	return p
}

func lostText(x piece) string {
	if x.Leaves {
		return "Another build of it is not listed right now: " + cmp.Or(x.Place, x.Name, x.Key)
	}
	return "The last report of another scan of it cannot be read any more: " + cmp.Or(x.Name, x.Key)
}

// settle hands over every asset that is made from something else than last time.
func (r *Round) settle(ctx context.Context) error {
	b, have := r.Book, r.Store.Assets()
	var hands []Hand
	done := map[string]*Done{}
	finds, size := 0, 0
	flush := func() error {
		if len(hands) == 0 {
			return nil
		}
		r.pause(ctx)
		refused, err := r.Store.Apply(ctx, hands)
		if err != nil {
			return err
		}
		for _, h := range hands {
			if refused[h.Asset].Again {
				continue
			}
			for _, k := range h.took {
				for i := range k.Covers {
					if k.Covers[i].Asset == h.Asset {
						k.Covers[i].New = false
					}
				}
			}
		}
		for asset, why := range refused {
			if why.Again {
				delete(done, asset)
			}
			if why.Text != "" {
				r.complain(asset + ": " + why.Text)
			}
		}
		for asset, d := range done {
			if d == nil {
				delete(b.Assets, asset)
			} else {
				b.Assets[asset] = d
			}
		}
		hands, finds, size = nil, 0, 0
		clear(done)
		return r.Store.Save(ctx, b)
	}
	give := func(h Hand, d *Done) error {
		hands = append(hands, h)
		done[h.Asset] = d
		if h.Report != nil {
			finds += len(h.Report.Findings)
			size += h.Report.Size
			r.result.Findings += len(h.Report.Findings)
		}
		if len(hands) >= batchSize || finds >= batchFinds || size >= batchBytes {
			return flush()
		}
		return nil
	}

	plans := r.plans()
	// Those made from the same units follow each other, so that a large report is fetched once.
	slices.SortStableFunc(plans, func(a, b *plan) int { return strings.Compare(a.from(), b.from()) })
	there := map[string]bool{}
	for _, p := range plans {
		there[p.asset] = true
		old, stored := b.Assets[p.asset], have[p.asset]
		_, exists := have[p.asset]
		next := &Done{Sum: p.sum, Builds: p.builds, Leaves: p.leaves}
		if len(p.parts) == 0 {
			if p.leaves && !p.left && stored.From != nil && stored.Stopped.IsZero() && !r.unsure(stored.From) {
				if err := give(Hand{Asset: p.asset, Since: p.since}, cmp.Or(old, next)); err != nil {
					return err
				}
			}
			continue
		}
		if old != nil {
			old.Out = false
		}
		// Somebody can have removed an image that still runs. It comes back.
		if old != nil && old.Sum == p.sum && (!p.leaves || exists) && (stored.From == nil || stored.Stopped.IsZero()) {
			if built, pushed := p.dates(stored.Build); exists && (len(r.after[p.asset]) > 0 || !built.IsZero() && !built.Equal(stored.Built) || !pushed.IsZero() && !pushed.Equal(stored.Pushed)) {
				if err := give(Hand{Asset: p.asset, Dated: true, Built: built, Pushed: pushed, After: r.after[p.asset]}, old); err != nil {
					return err
				}
			}
			if sure := r.sure(p); stored.Asks != 0 && stored.Asks&^sure == 0 && !r.unsure(stored.From) {
				if err := give(Hand{Asset: p.asset, Release: true, Sure: sure, Quiet: old.Quiet, Less: old.Quiet && old.Less}, old); err != nil {
					return err
				}
			} else if exists && stored.From == nil && !slices.Equal(stored.Also, p.lines()) {
				if err := give(Hand{Asset: p.asset, Also: p.lines()}, old); err != nil {
					return err
				}
			} else if stored.Asks == 0 && p.partial == "" {
				old.Quiet = false // it was compared, and nothing is missing because of the settings
			}
			continue
		}
		from := p.lines()
		could := slices.Clone(stored.From)
		if !strings.HasPrefix(p.asset, "host:") {
			// Without the book, any of them can know something about it. One that never works is not waited for forever.
			for _, id := range slices.Sorted(maps.Keys(b.Again)) {
				if r.Now().Sub(b.Again[id]) < GoneAfter {
					could = append(could, id)
				}
			}
		}
		for _, id := range could {
			if r.unsure([]string{id}) && !slices.Contains(from, id) {
				from = append(from, id) // still, until it was read again
			}
		}
		// Without the book, nobody knows what a report that is missing now said about it.
		lostBook := (exists || strings.HasPrefix(p.asset, "host:")) && (old == nil || old.Sum == "") && slices.ContainsFunc(from, func(id string) bool { return b.Short[id] })
		if (r.unsure(from) || lostBook) && p.partial == "" {
			p.partial = "Not everything that is new could be fetched yet"
			next.Sum = ""
		}
		merged, whole, err := r.merge(ctx, p)
		if err != nil {
			return err
		}
		if merged == nil {
			continue // the next round tries again
		}
		if !whole {
			next.Sum = "" // part of it could not be read
		}
		for _, o := range p.others {
			// A finding must not stay unseen because another machine has the address now. It is not complete, so it closes
			// nothing, and it goes first, because the newest scan says what is at the address now.
			h := Hand{Asset: p.asset, Report: o.Report, From: from, Builds: []string{o.Build}, Quiet: old != nil && old.Quiet, Forget: old != nil && old.Quiet && old.Forget, Less: old != nil && old.Quiet && old.Less, Looks: (&plan{parts: []piece{o.piece}}).looks(), Group: r.group(p), Apart: true, took: []*Known{o.Known}}
			if err := give(h, old); err != nil {
				return err
			}
		}
		// What a connection had that was removed is only gone for good with a report that is complete.
		next.Quiet = old != nil && old.Quiet && merged.Partial != ""
		next.Forget, next.Less = next.Quiet && old.Forget, next.Quiet && old.Less
		if err := give(Hand{Asset: p.asset, Report: merged, From: from, Builds: slices.Sorted(maps.Keys(p.builds)), Quiet: old != nil && old.Quiet, Forget: old != nil && old.Quiet && old.Forget, Less: old != nil && old.Quiet && old.Less, Looks: p.looks(), Group: r.group(p), Older: p.older && merged.Partial == p.partial, Sure: r.sure(p), Apart: p.apart, After: r.after[p.asset], took: p.took}, next); err != nil {
			return err
		}
	}
	for _, asset := range slices.Sorted(maps.Keys(b.Assets)) {
		if there[asset] {
			continue
		}
		if !b.Assets[asset].Leaves {
			delete(b.Assets, asset) // the scans that covered it are gone; it stays as it was
			continue
		}
		there[asset] = true
		if d := b.Assets[asset]; d.Out {
			if _, exists := have[asset]; !exists {
				delete(b.Assets, asset)
			} else if d.Sum != "" || have[asset].Empty { // once, and again when nothing of it stays: then it goes. The rest stays until it is read again, or until somebody closes or removes it
				if err := give(Hand{Asset: asset, Out: true}, &Done{Leaves: true, Out: true}); err != nil {
					return err
				}
			}
			continue
		}
		if r.unsure(have[asset].From) {
			continue
		}
		if err := give(Hand{Asset: asset, Remove: true, Quiet: b.Assets[asset].Blind, Into: b.right(asset, there)}, nil); err != nil {
			return err
		}
	}
	// Those that a lost book does not know.
	for _, asset := range slices.Sorted(maps.Keys(have)) {
		if s := have[asset]; !there[asset] && s.From != nil && !r.unsure(s.From) && !slices.ContainsFunc(s.From, func(id string) bool { return r.IDs[id] && b.Short[id] }) {
			h := Hand{Asset: asset, Since: r.Now()}
			if !s.Stopped.IsZero() {
				if h.Remove = r.Now().Sub(s.Stopped) >= GoneAfter; !h.Remove {
					continue
				}
				h.Into = b.right(asset, there)
			}
			if err := give(h, nil); err != nil {
				return err
			}
		}
	}
	return flush()
}

// right finds the asset that one with a wrong name is now, when that is certain: the name tells it, or everything under it
// was the same build.
func (b *Book) right(asset string, there map[string]bool) string {
	name, image := strings.CutPrefix(asset, "image:")
	repo, tag, sure, wrong := report.Misnamed(name)
	if !image || !wrong {
		return ""
	}
	tagged := AssetKey("image", repo+":"+tag)
	if sure {
		if there[tagged] {
			return tagged
		}
		return ""
	}
	d := b.Assets[asset]
	if d == nil || len(d.Builds) != 1 {
		return ""
	}
	var found []string
	for build := range d.Builds {
		found = []string{tagged, AssetKey("image", repo+"@"+build)}
	}
	found = slices.DeleteFunc(found, func(key string) bool { return key == asset || !there[key] })
	if len(found) != 1 {
		return ""
	}
	return found[0]
}

// Forget takes a connection out of the book. It returns the assets that no other connection has.
func (b *Book) Forget(id string, findings bool) (alone []string) {
	newBook(b)
	left, had := map[string]bool{}, map[string]bool{}
	for key, k := range b.Units {
		if k.Line != id {
			for _, c := range k.Covers {
				left[c.Asset] = true
			}
			continue
		}
		for _, c := range k.Covers {
			if d := b.Assets[c.Asset]; d != nil {
				d.Quiet, d.Forget = true, findings && (d.Forget || !d.Quiet) // when less is read as well, nobody knows which of the two it is
			}
			had[c.Asset] = true
		}
		delete(b.Units, key)
	}
	delete(b.Marks, id)
	delete(b.Whole, id)
	delete(b.Half, id)
	delete(b.Short, id)
	delete(b.Seen, id)
	delete(b.Again, id)
	for asset := range had {
		if !left[asset] {
			delete(b.Assets, asset)
			alone = append(alone, asset)
		}
	}
	slices.Sort(alone)
	return alone
}

func (b *Book) quiet(k *Known) {
	for _, c := range k.Covers {
		if d := b.Assets[c.Asset]; d != nil {
			d.Quiet, d.Forget = true, false
		}
	}
}

// group is the one that the first of its connections gives.
func (r *Round) group(p *plan) string {
	for _, id := range p.lines() {
		if l := r.Lines[id]; l != nil && l.Group != "" {
			return l.Group
		}
	}
	return ""
}

func (p *plan) lines() (names []string) {
	for _, x := range p.parts {
		if !slices.Contains(names, x.Line) {
			names = append(names, x.Line)
		}
	}
	slices.Sort(names)
	return names
}

func (p *plan) from() string {
	var keys []string
	for _, x := range p.parts {
		keys = append(keys, unitKey(x.Line, x.Key))
	}
	slices.Sort(keys)
	return strings.Join(keys, "\n")
}

// merge makes one report from the parts of a plan, or nil when none can be read now. Whole is false when it should be
// done again.
func (r *Round) merge(ctx context.Context, p *plan) (out *report.Report, whole bool, err error) {
	whole = true
	partial, signedIn := p.partial, false
	var in []sight // the scans that it is made from, as they came
	for _, x := range p.parts {
		covers := x.Known.Covers
		list, err := r.get(r.again, x.Known)
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		damaged := new(report.Error)
		found := false
		var about []int
		if h := r.held[unitKey(x.Line, x.Key)]; h != nil {
			about = h.about[p.asset] // a report can be about thousands of hosts, and each of them comes here
		}
		for _, i := range about {
			y := &list[i]
			if y.Asset.Kind == "image" && y.Asset.ID != "" && y.Asset.ID != x.Build {
				continue
			}
			found = true
			if h := r.held[unitKey(x.Line, x.Key)]; y.Scanned.After(x.Scanned) && h != nil && !h.future {
				// Its source has something newer than it listed. Until the list is read again, nobody knows whether another
				// report about the same build is newer still.
				x.Known.Covers, whole = covers, false
				partial = cmp.Or(partial, "The report of "+cmp.Or(x.Name, x.Place, x.Key)+" is newer than the list, which is read again soon")
			}
			s := sight{y, unitKey(x.Line, x.Key), x.Cover.since(y), x.Known.cover(p.asset)}
			if slices.ContainsFunc(in, func(o sight) bool { return o.apart(s) }) {
				// The newest scan saw the machine that is there now, and this one saw the one before, or nobody can tell. It
				// lends nothing, or what the new machine does not have would count as fixed on the old one. Nothing is fixed
				// either while it stays like this: an asset that was made from both before would lose what only this one found.
				p.apart, partial = true, cmp.Or(partial, "Another scan of this address seems to have seen another machine, so it is left out: "+cmp.Or(x.Name, x.Place, x.Key))
				if x.New {
					one := *y
					one.Findings, one.Asset.Used = slices.Clip(y.Findings), p.places
					one.Partial = cmp.Or(y.Partial, "A later scan of this address seems to have seen another machine")
					one.Method = hostMethod(y)
					p.others = append(p.others, other{x, &one})
				}
				continue
			}
			if out != nil && out.Size+y.Size > mostMerged {
				partial = cmp.Or(partial, "Its builds have more findings than FlawForge reads, so the older ones are left out")
				continue
			}
			in = append(in, s)
			partial = cmp.Or(partial, y.Partial)
			signedIn = signedIn || y.NoSignIn == ""
			method := hostMethod(y)
			if len(p.took) == 0 || p.took[len(p.took)-1] != x.Known {
				p.took = append(p.took, x.Known)
			}
			if out == nil {
				one := *y
				one.Method = method
				one.Findings = slices.Clip(y.Findings)
				one.Asset.Builds = y.Asset.KnownBuilds()
				out = &one
				continue
			}
			next := *y
			next.Method = method
			out.Unite(&next)
			name := better(out.Asset.Name, y.Asset.Name, out.Asset.Address)
			if y.Asset.Kind == "host" && out.Asset.ID == "" && y.Asset.ID != "" && ownName(&y.Asset) != "" && !report.OneName(name, y.Asset.Name) {
				name = y.Asset.Name // the one that goes with the ID, or the host is called another way after each scan
			}
			out.Asset.Name, out.Asset.OS, out.Asset.ID = name, cmp.Or(out.Asset.OS, y.Asset.OS), cmp.Or(out.Asset.ID, y.Asset.ID)
		}
		if !found {
			partial = cmp.Or(partial, "The report of "+cmp.Or(x.Name, x.Place, x.Key)+" cannot be read right now")
			if !errors.As(err, &damaged) {
				whole = false
			}
		}
	}
	if out != nil {
		if orKey(&out.Asset) == p.asset {
			out.Asset.Name = out.Asset.Or
		}
		out.Partial, out.Asset.Used = partial, p.places
		if built, pushed := p.dates(out.Asset.ID); out.Asset.ID != "" {
			out.Asset.Built, out.Asset.Pushed = built, pushed
		}
		if signedIn {
			out.NoSignIn = ""
		}
	}
	return out, whole, nil
}

// hostMethod is how a scan has looked. For a host, whether it has signed in decides what could be found at all.
func hostMethod(r *report.Report) string {
	if r.Method == "" || r.Asset.Kind != "host" {
		return r.Method
	}
	return r.Method + map[bool]string{true: "; with sign-in", false: "; without sign-in"}[r.NoSignIn == ""]
}

// better prefers a name to an address.
func better(a, b, address string) string {
	if a == "" || a == address && b != "" {
		return b
	}
	return a
}

func (r *Round) complain(text string) {
	if r.result.BadCount++; len(r.result.Bad) < mostBad {
		r.result.Bad = append(r.result.Bad, text)
	}
}

func (r *Round) count(line *Line) {
	assets, stopped := map[string]bool{}, map[string]bool{}
	for _, key := range slices.Sorted(maps.Keys(r.Book.Units)) {
		k := r.Book.Units[key]
		if k.Line != line.ID {
			continue
		}
		if why := cmp.Or(k.Bad, k.Behind); why != "" {
			r.complain(cmp.Or(k.Name, k.Key) + ": " + why)
		}
		if k.Gone.IsZero() {
			r.result.Units++
		}
		for _, c := range k.Covers {
			if k.Gone.IsZero() {
				assets[c.Asset] = true
			} else if k.Leaves {
				stopped[c.Asset] = true
			}
		}
	}
	for asset := range stopped {
		if !assets[asset] {
			r.result.Stopped++
		}
	}
	r.result.Assets = len(assets)
}
