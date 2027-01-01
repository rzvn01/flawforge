// Package connect fetches results from other scanners. Every scanner has a small connector; everything around it is
// here and in the server once: the settings and their form, the schedule, one replica at a time, what was fetched
// already, pauses, limits, certificates, proxies, passwords and what the pages say.
//
// To add a connector, write a file with a Kind and its Connector, and add the Kind to Kinds. The connector only says
// what there is (List) and reads one piece of it (Get). Leave the rest alone:
//   - Describe the settings of your own in Kind.Options. The form on the page, the checks of the values and the history
//     come from that. An option must never say where to connect: only the address does, because the password goes there.
//   - Get the address, password and options from Config, and the network from Tools: it knows the CA, the proxy, the time
//     limits and which addresses are forbidden, and it puts errors into words. Never open a connection in another way.
//   - Read a report as a stream with report.Parse, or make a report.Report from the answer. Never keep a whole answer.
//   - Return a *Problem for what a person has to solve, ErrGone for a unit that is not there any more, ErrLater for one
//     that has nothing right now, and an error of report.Parse as it is: it is about this unit only. Never put a password or the text of an answer into an error.
//   - Never change anything on the other side.
package connect

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// Kinds are the connectors that there are.
var Kinds = []*Kind{trivyKind, greenboneKind, harborKind, trackKind, nessusKind, tenableKind, defenderKind, insightKind, qualysKind, dependabotKind, inspectorKind, fleetKind, crowdstrikeKind, wazuhKind}

// standIn ends the About of a connector that nobody has tried against the real product yet. Take it away, there and in
// docs/technical.md, docs/settings.md and README.md, when somebody has.
const standIn = " It was tried against a stand-in made after the documentation, and not against the real product yet."

// Desks are the kinds of ticket systems. Package tickets has them: they share the settings, the passwords and the rules
// for the network with the scanners, and nothing else.
var Desks []*Kind

// Kind describes a connector.
type Kind struct {
	ID      string   // in the settings: "trivy-operator"
	Title   string   // on the pages: "Trivy Operator"
	Scanner string   // the Scanner of its reports, as package report writes it: "trivy"
	Assets  []string // the kinds of asset that its reports can be about: "host", "image" or "app". Empty: all
	About   string   // one sentence about what it reads
	Every   time.Duration
	// Asked is for a source that is asked what changed, and not for reports. Package server does that, see its wazuhs.go.
	Asked bool
	// Leaves is for a source that lists what is there now, such as what runs in a cluster. An asset that it does not list
	// any more leaves after Config.Gone, which is no fix. Without it, assets stay, as after a scan that does not cover them.
	Leaves bool
	// Local allows a connection without an address: the source is where FlawForge runs, and Open finds it without help.
	Local bool
	// Desk is a ticket system: nothing is fetched, so it has no schedule and no groups. Query allows an address with a ?
	// in the configuration of the server.
	Desk, Query bool

	// Schemes of the address. The first one is added when somebody leaves it out. All of them have to be encrypted.
	Schemes []string
	// OperatorSchemes are allowed in the configuration of the server only, such as "unix".
	OperatorSchemes []string
	Address         Field // Label, Hint and Example
	User            Field // without a Label there is none
	Secret          Field // the same
	Options         []Field
	Second          *Second // optional

	// Check returns what is wrong with the settings, by field. It connects to nothing. Optional.
	Check func(*Config) []Wrong
	// Open makes the connector. It connects to nothing either.
	Open func(*Config, Tools) (Connector, error)
}

// Field describes one setting for the form on the page.
type Field struct {
	ID      string   `json:"id"`
	Label   string   `json:"label"`
	Hint    string   `json:"hint,omitempty"`
	Example string   `json:"example,omitempty"`
	Type    string   `json:"type"` // text, secret, number, switch, choice, list, teams or certificate
	Needed  bool     `json:"needed,omitempty"`
	More    bool     `json:"more,omitempty"`   // in the second part of the form
	Target  bool     `json:"target,omitempty"` // says where the password goes, so a change needs the password again
	For     string   `json:"for,omitempty"`    // the only secret that this is about. Empty: all of them
	Private bool     `json:"-"`                // not for the history
	Hides   bool     `json:"-"`                // says which findings of an asset are left out, and not only which assets. A switch, or a text
	Choices []string `json:"choices,omitempty"`
	Min     float64  `json:"min,omitempty"`
	Max     float64  `json:"max,omitempty"`
	Most    int      `json:"-"` // bytes of a text or of an entry of a list, or 0 for the usual number
}

// Second names the options for another part of the same source, which has an address, an account and a certificate of its own.
// Its password is the only option of the type secret.
type Second struct {
	Address, User, Secret, Fingerprint string
}

// Wrong is what is wrong with the value of a field.
type Wrong struct {
	Field string `json:"field"`
	Text  string `json:"text"`
}

// Connector asks one source. The methods of one connector are never called at the same time, except for Check.
type Connector interface {
	// Check connects and signs in, and says in one sentence what it found: "Version 22.7, sees 12 tasks."
	Check(ctx context.Context) (string, error)
	// List says what there is, without the findings. Mark is what the last Listing had, or empty when everything has to be listed.
	List(ctx context.Context, mark string) (*Listing, error)
	// Get reads the reports of one unit.
	Get(ctx context.Context, u *Unit) ([]report.Report, error)
	// A connector that keeps something open has a method Done() as well. It is called after each round.
}

// Unit is a piece that is fetched as a whole: the report about a container, the last report of a scan task.
type Unit struct {
	Key     string `json:"key"`     // stays the same
	Version string `json:"version"` // another one whenever there is something new to fetch
	Name    string `json:"name,omitempty"`
	// Place is where an image runs, for the pages. A unit that is gone counts as replaced when another one has its Spot,
	// which is the place without what changes with every new version. Both are optional.
	Place string `json:"place,omitempty"`
	Spot  string `json:"spot,omitempty"`
	// Scope is a part of the source that can be unreadable alone, such as a namespace or a project. Optional.
	Scope string `json:"scope,omitempty"`
	// Later says that it is there, but that nothing can be fetched right now, for example while it is scanned again. What
	// is known of it stays.
	Later bool `json:"-"`
	// When the image was built and pushed, for a source that knows it. It tells which version is the newer one.
	Built  time.Time `json:"built,omitzero"`
	Pushed time.Time `json:"pushed,omitzero"`
}

// Listing is what a source has.
type Listing struct {
	Units []Unit
	// Mark is for the next List. With Changes, Units has only what is new since the mark, and nothing is gone because it
	// is not listed. Everything is listed again once a day, which is when things leave.
	Mark    string
	Changes bool
	Unread  map[string]error // by scope: what is known of it stays
	Left    map[string]bool  // the same for scopes that the note tells about
	Note    string           // something the administrator should know although all went well
}

// ErrGone says that a unit is not there any more.
var ErrGone = errors.New("it is not there any more")

// ErrLater says that a unit is there, but that it has nothing to fetch right now. It is like Unit.Later, for Get.
var ErrLater = errors.New("it has nothing right now")

// Problem is an error in words for the person who runs FlawForge.
type Problem struct {
	Text string // what went wrong: "The password was refused."
	Do   string // what to do about it
	Wait bool   // asking again soon does not help, and could lock the account
	Err  error  // for the log
	// The connector knows that it is about the source or the account, although it came up at one report.
	Whole bool
}

func (p *Problem) Error() string {
	if p.Err != nil {
		return p.Text + " (" + p.Err.Error() + ")"
	}
	return p.Text
}
func (p *Problem) Unwrap() error { return p.Err }

// KindOf returns nil for an unknown one.
func KindOf(id string) *Kind {
	for _, list := range [][]*Kind{Kinds, Desks} {
		if i := slices.IndexFunc(list, func(k *Kind) bool { return k.ID == id }); i >= 0 {
			return list[i]
		}
	}
	return nil
}
