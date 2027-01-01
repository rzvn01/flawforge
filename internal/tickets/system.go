// Package tickets creates tickets in other systems. osTicket and webhooks can only create, so their progress comes from
// the scanner alone. Jira, GitHub and GitLab also say whether a ticket is open, and take a comment.
//
// To add a system, write a file with a kind and its System, and add it to kinds. Its settings, their form, the password
// and the network are those of package connect. What scanners found is hostile: it goes only through a document, and an
// answer of the system is never repeated in an error, because it could come from any server in the network.
package tickets

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/connect"
	"github.com/rzvn01/flawforge/internal/triage"
)

// System creates tickets.
type System interface {
	// Check says in one sentence what it found. It changes nothing.
	Check(ctx context.Context) (string, error)
	// Create makes a ticket. The error is always an *Error.
	Create(ctx context.Context, t *Ticket) (*Made, error)
}

// Reader is a System that can be read. The errors are *connect.Problem or ErrGone.
type Reader interface {
	System
	State(ctx context.Context, ref string) (*State, error)
	// Comment tells that everything is fixed.
	Comment(ctx context.Context, ref string, about *Fixed) error
	// Find looks for the ticket with an ID of FlawForge among those that were made since then. It returns nil when there
	// is none.
	Find(ctx context.Context, id string, since time.Time) (*Made, error)
	// Known looks for open tickets with a key that the account of the token has made. When it cannot see all of them, that
	// is an error: an empty list means that there is none.
	Known(ctx context.Context, key string) ([]Known, error)
}

// Known is a ticket that is there already, with the ID that FlawForge wrote in it.
type Known struct {
	Made
	ID string
	// Doubt says that nobody can tell whether the account of the token made it. Anybody can copy a text.
	Doubt bool
}

// checkKey is in no ticket. A check looks for it, to find out whether the token may.
var checkKey = KeyOf("", "check")

// State is what a system says about a ticket.
type State struct {
	Open bool
	Word string // "In progress", of the system
	// They change when somebody moves the ticket.
	Number string
	URL    *string
}

// ErrGone says that a ticket is not there any more, or that the token may not see it.
var ErrGone = errors.New("the ticket is not there")

// Later is inside of a Problem when the system says how long to wait.
type Later struct{ For time.Duration }

func (l *Later) Error() string { return "asked to wait " + l.For.String() }

// Fixed is what a comment says.
type Fixed struct {
	Findings, Hosts int
	Link            string
}

type kind struct {
	connect.Kind
	open func(*connect.Config, connect.Tools) (System, error)
}

// These settings are the same for all systems.
const (
	fieldTeams   = "teams"
	fieldComment = "comment"
)

// standIn ends the About of a system that nobody has tried against the real product yet, like that of a connector. Take
// it away, there and in docs/settings.md and README.md, when somebody has.
const standIn = " It was tried against a stand-in made after the documentation, and not against the real product yet."

var kinds = []*kind{jiraCloudKind, jiraServerKind, githubKind, gitlabKind, osTicketKind, webhookKind, azureKind, serviceNowKind, giteaKind, forgejoKind, youTrackKind, redmineKind}

func init() {
	for _, k := range kinds {
		k.Desk = true
		k.Schemes = []string{"https"}
		k.Options = append(k.Options, connect.Field{ID: fieldTeams, Label: "Teams", Type: "teams", Hint: "Tickets of these teams go here by default. None: those of all teams without a system of their own."})
		if k.ID != osTicketKind.ID && k.ID != webhookKind.ID {
			k.Options = append(k.Options, connect.Field{ID: fieldComment, Label: "Comment when everything is fixed", Type: "switch", Hint: "Only when every finding of the ticket is proven to be fixed. FlawForge never closes a ticket."})
		}
		connect.Desks = append(connect.Desks, &k.Kind)
	}
}

// Open makes a system ready. It connects to nothing.
func Open(c *connect.Config, t connect.Tools) (System, error) {
	i := slices.IndexFunc(kinds, func(k *kind) bool { return &k.Kind == c.Kind })
	if i < 0 {
		return nil, errors.New("not a ticket system")
	}
	return kinds[i].open(c, t)
}

// Teams are the owner teams whose tickets go to a system by default.
func Teams(c *connect.Config) []string { return c.Items(fieldTeams) }

// Comments tells whether a system wants to hear that everything is fixed.
func Comments(c *connect.Config) bool { return c.On(fieldComment) }

var osTicketKind = &kind{connect.Kind{
	ID: "osticket", Title: "osTicket", About: "Creates tickets. osTicket cannot be read, so FlawForge does not know whether they are closed.", Query: true,
	Address: connect.Field{Label: "Address", Example: "https://support.example.org/api/tickets.json", Hint: "It ends with /api/tickets.json."},
	Secret:  connect.Field{Label: "API key", Needed: true, Hint: "Admin Panel, Manage, API Keys. It needs only the right to create tickets, and is tied to the address that osTicket sees."},
	Options: []connect.Field{
		{ID: "email", Label: "E-mail address of the requester", Type: "text", Needed: true, Example: "security@example.org"},
		{ID: "link", Label: "Address of a ticket", Type: "text", More: true, Most: 2000, Example: "https://support.example.org/scp/tickets.php?number={number}", Hint: "With {number} in it."},
		{ID: "topics", Label: "Help topics", Type: "list", More: true, Hint: "The ID of a topic by team, such as default: 1. A team is named by its ID."},
	},
	Check: func(c *connect.Config) []connect.Wrong {
		s, wrong := settingsOf(c)
		if address, _, _ := strings.Cut(s.URL, "?"); !strings.HasSuffix(address, "/api/tickets.json") {
			wrong = append(wrong, connect.Wrong{Field: "address", Text: "must end with /api/tickets.json"})
		}
		if !strings.Contains(s.Email, "@") {
			wrong = append(wrong, connect.Wrong{Field: "email", Text: "must be one e-mail address"})
		}
		return wrong
	},
}, openDesk}

var webhookKind = &kind{connect.Kind{
	ID: "webhook", Title: "Webhook", About: "Sends each ticket as JSON to an address of your own, for every system that is not in this list.", Query: true,
	Address: connect.Field{Label: "Address", Example: "https://automation.example.org/tickets"},
	Secret:  connect.Field{Label: "Bearer token"},
	Options: []connect.Field{{ID: "link", Label: "Address of a ticket", Type: "text", More: true, Most: 2000, Example: "https://tickets.example.org/{number}", Hint: "With {number} in it."}},
	Check: func(c *connect.Config) []connect.Wrong {
		_, wrong := settingsOf(c)
		return wrong
	},
}, openDesk}

// settingsOf reads the settings of osTicket and webhooks.
func settingsOf(c *connect.Config) (s Settings, wrong []connect.Wrong) {
	s = Settings{System: c.Kind.ID, URL: c.Address, Email: c.Text("email"), Link: c.Text("link")}
	if s.Link != "" && !(webAddress.MatchString(s.Link) && strings.Contains(s.Link, "{number}")) {
		wrong = append(wrong, connect.Wrong{Field: "link", Text: "must be an address with {number} in it"})
	}
	for _, text := range c.Items("topics") {
		i := strings.LastIndex(text, ":")
		n, err := strconv.Atoi(strings.TrimSpace(text[i+1:]))
		if i < 1 || err != nil || n < 1 {
			return s, append(wrong, connect.Wrong{Field: "topics", Text: "must have a team and a number on each line, such as default: 1"})
		}
		if s.Topics == nil {
			s.Topics = map[string]int{}
		}
		s.Topics[strings.TrimSpace(text[:i])] = n
	}
	return s, wrong
}

func openDesk(c *connect.Config, t connect.Tools) (System, error) {
	s, _ := settingsOf(c)
	client, err := clientOf(c, t)
	if err != nil {
		return nil, err
	}
	return &later{New(s, client), c}, nil
}

// later reads the key when it is needed, because its file can change.
type later struct {
	*Desk
	config *connect.Config
}

func (l *later) Create(ctx context.Context, t *Ticket) (*Made, error) {
	key, err := l.config.Password.Read()
	if err != nil {
		return nil, &Error{Text: err.Error(), Cause: err}
	}
	d := *l.Desk
	d.c.Key = strings.TrimSpace(key)
	return d.Create(ctx, t)
}

// bySeverity reads lines such as "Critical: Highest".
func bySeverity(c *connect.Config, field string) (map[string]string, []connect.Wrong) {
	out := map[string]string{}
	for _, text := range c.Items(field) {
		name, value, found := strings.Cut(text, ":")
		i := slices.IndexFunc(triage.Levels[:], func(l triage.Level) bool { return strings.EqualFold(string(l), strings.TrimSpace(name)) })
		if value = strings.TrimSpace(value); !found || value == "" || i < 0 {
			return nil, []connect.Wrong{{Field: field, Text: "must have a severity and a value on each line, such as Critical: Highest"}}
		}
		out[string(triage.Levels[i])] = value
	}
	return out, nil
}

// earliest is the first deadline of the hosts, or nothing.
func (t *Ticket) earliest() (day string) {
	for _, h := range t.Hosts {
		if h.Due != "" && (day == "" || h.Due < day) {
			day = h.Due
		}
	}
	return day
}

func waits(yes bool) string {
	if yes {
		return ", a decision about it awaits approval"
	}
	return ""
}

func plural(n int, one, many string) string {
	return strconv.Itoa(n) + " " + map[bool]string{true: one, false: many}[n == 1]
}

func (m *Made) name() string { return cmp.Or(m.Number, "without a number") }

// Name is what a sentence calls a kind of system.
func Name(id string) string {
	switch id {
	case "jira", "jira-cloud":
		return "Jira"
	case "webhook", "demo", "":
		return "the ticket system"
	}
	if i := slices.IndexFunc(kinds, func(k *kind) bool { return k.ID == id }); i >= 0 {
		return kinds[i].Title
	}
	return "the ticket system"
}
