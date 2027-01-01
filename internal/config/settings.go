package config

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Settings are what an administrator can change in the app. The environment gives the baseline.
type Settings struct {
	SLA               SLA               `json:"sla"`
	Owners            map[string]string `json:"owners"` // group claim value to team name
	HostOwners        []triage.TeamRule `json:"hostOwners"`
	HostContext       []triage.FactRule `json:"hostContext"`
	DefaultExpiryDays int               `json:"defaultExpiryDays"`
	MaxExpiryDays     int               `json:"maxExpiryDays"`
	// After so many days in which complete scans did not find it, a finding may leave without a proof. It is not fixed then.
	// Critical and known exploited ones never do. 0: only people close them.
	QuietDays int    `json:"quietDays"`
	Notice    string `json:"notice"`
	// How many months before its end the pages say that support ends. 0: only when it has ended.
	SupportMonths int                  `json:"supportMonths"`
	Support       []triage.SupportRule `json:"support"` // contracts, and systems that stay without support
	// A host counts as scanned when a scanner looked at it in so many days.
	ScanDays int    `json:"scanDays"`
	Notify   Notify `json:"notify"`
	// Who must agree to a decision that closes a finding without a fix: off (nobody), analyst or admin.
	Approval string `json:"approval"`
	// Which decisions that close a finding without a fix need a reason: off (none), critical (those about critical
	// findings and known exploited vulnerabilities) or always.
	Reason string `json:"reasonRequired"`
	// Whether people who see only the hosts of their teams see why something was decided and by whom: shown, or empty.
	TeamReaderNotes string     `json:"teamReaderNotes,omitempty"`
	Appearance      Appearance `json:"appearance,omitzero"`
	// Other deadlines for some hosts. The first fitting rule counts, without one the normal days.
	DeadlineRules []triage.DeadlineRule `json:"deadlineRules,omitempty"`
	// Whether people who can only read can ask for an exception: readers, or empty for nobody.
	AskExceptions string `json:"askExceptions,omitempty"`
}

// SLA are the remediation deadlines.
type SLA struct {
	Days          map[triage.Level]int `json:"days"` // by severity
	KEV           int                  `json:"kev"`
	CriticalShare int                  `json:"criticalShare"` // percent of the time on business-critical hosts
	// Which lists say that a vulnerability is known to be exploited: cisa (also when it is empty), eu or both.
	Lists string `json:"exploitedLists,omitempty"`
}

// Deadlines returns them in the form that package triage works with.
func (s SLA) Deadlines() (d triage.Deadlines) {
	for i, level := range triage.Levels {
		d.Days[i] = s.Days[level]
	}
	d.Exploited, d.CriticalShare = s.KEV, s.CriticalShare
	return
}

func (s *Settings) deadlinesBy(r *triage.DeadlineRule) triage.Deadlines {
	return SLA{Days: r.Days, KEV: r.KEV, CriticalShare: s.SLA.CriticalShare}.Deadlines()
}

// RuleDeadlines returns the deadlines of every rule, in the order of the rules. The share of business-critical hosts is
// the normal one.
func (s *Settings) RuleDeadlines() []triage.Deadlines {
	out := make([]triage.Deadlines, len(s.DeadlineRules))
	for i := range s.DeadlineRules {
		out[i] = s.deadlinesBy(&s.DeadlineRules[i])
	}
	return out
}

// DeadlinesOf returns the deadlines of a host of a team, and whether a rule gave them.
func (s *Settings) DeadlinesOf(h *triage.Host, team string) (triage.Deadlines, bool) {
	if i := triage.DeadlineRuleOf(s.DeadlineRules, h, team); i > 0 {
		return s.deadlinesBy(&s.DeadlineRules[i-1]), true
	}
	return s.SLA.Deadlines(), false
}

// Notify says when messages go out and to whom.
type Notify struct {
	Enabled    bool        `json:"enabled"`
	Hour       int         `json:"hour"` // UTC
	DueDays    int         `json:"dueDays"`
	Weekday    *int        `json:"weekday"` // Sunday is 0; nil: no weekly report
	Recipients []Recipient `json:"recipients"`
	// New findings are announced from this severity on: NewCritical, NewHigh, or empty for none.
	New string `json:"newFindings,omitempty"`
	// The day on which the report about the month before goes out, 1 to 28; 0 for none.
	MonthDay int `json:"monthDay,omitempty"`
	// Who gets that report alone, and no other message.
	MonthlyTo []Recipient `json:"monthlyRecipients,omitempty"`
}

// The severities from which on new findings are announced.
const (
	NewCritical = "critical"
	NewHigh     = "high"
)

// Recipient is a team, "all" or "none", with the addresses that get its messages.
type Recipient struct {
	Team   string   `json:"team"`
	Emails []string `json:"emails"`
	// "weekly" for the weekly report alone, empty for everything.
	Only string `json:"only,omitempty"`
}

const (
	OnlyWeekly = "weekly"
	Monthly    = "monthly"
)

// For returns the recipients of one kind of message.
func (n *Notify) For(kind string) (out []Recipient) {
	for _, to := range n.Recipients {
		if to.Only == "" || to.Only == kind {
			out = append(out, to)
		}
	}
	if kind == Monthly {
		out = append(out, n.MonthlyTo...)
	}
	return
}

// Overrides are the settings changed in the app, by their JSON name, as they are kept in the database.
type Overrides map[string]json.RawMessage

// Keys are the JSON names of the settings.
var Keys = []string{"sla", "owners", "hostOwners", "hostContext", "defaultExpiryDays", "maxExpiryDays", "quietDays", "scanDays", "supportMonths", "support", "notice", "notify", "approval", "reasonRequired", "teamReaderNotes", "appearance", "deadlineRules", "askExceptions"}

var (
	approvals = []string{"off", "analyst", "admin"}
	reasons   = []string{"off", "critical", "always"}
	teamKey   = regexp.MustCompile(`^[\w.\- ]{1,256}$`)
	address   = regexp.MustCompile(`^[^@<>,;"` + space + `]{1,64}@[^@<>,;"` + space + `]{1,190}$`)
)

// Standard returns the settings that apply when nothing is configured.
func Standard() Settings {
	monday := 1
	return Settings{
		SLA:               SLA{Days: map[triage.Level]int{"Critical": 15, "High": 30, "Medium": 90, "Low": 180, "Unknown": 180}, KEV: 15, CriticalShare: 50},
		Owners:            map[string]string{},
		HostOwners:        []triage.TeamRule{},
		HostContext:       []triage.FactRule{},
		DefaultExpiryDays: 30,
		MaxExpiryDays:     365,
		QuietDays:         30,
		SupportMonths:     6,
		ScanDays:          14,
		Support:           []triage.SupportRule{},
		Notify:            Notify{Hour: 6, DueDays: 3, Weekday: &monday, Recipients: []Recipient{}},
		Approval:          "off",
		DeadlineRules:     []triage.DeadlineRule{},
		Appearance:        Appearance{Look: Looks[0], Mode: "system", Density: Densities[0], Layout: Layouts[0], Language: Languages[0]},
	}
}

// Address tells whether the text is one e-mail address.
func Address(text string) bool { return address.MatchString(text) }

// length counts characters as browsers do, so that the limit of an input field is the limit here.
func length(text string) int { return len(utf16.Encode([]rune(text))) }

func trim(text string) string {
	return strings.TrimFunc(text, func(r rune) bool { return r == '\ufeff' || unicode.IsSpace(r) && r != '\u0085' })
}

// field returns a pointer to a setting.
func (s *Settings) field(key string) any {
	switch key {
	case "sla":
		return &s.SLA
	case "owners":
		return &s.Owners
	case "hostOwners":
		return &s.HostOwners
	case "hostContext":
		return &s.HostContext
	case "defaultExpiryDays":
		return &s.DefaultExpiryDays
	case "maxExpiryDays":
		return &s.MaxExpiryDays
	case "quietDays":
		return &s.QuietDays
	case "notice":
		return &s.Notice
	case "supportMonths":
		return &s.SupportMonths
	case "scanDays":
		return &s.ScanDays
	case "support":
		return &s.Support
	case "notify":
		return &s.Notify
	case "reasonRequired":
		return &s.Reason
	case "teamReaderNotes":
		return &s.TeamReaderNotes
	case "deadlineRules":
		return &s.DeadlineRules
	case "askExceptions":
		return &s.AskExceptions
	case "appearance":
		return &s.Appearance
	}
	return &s.Approval
}

func (s *Settings) setAll(values map[string]any) error {
	for _, key := range Keys {
		if v, ok := values[key]; ok {
			if err := s.set(key, v); err != nil {
				return err
			}
		}
	}
	return nil
}

// set checks a decoded JSON value and takes it. What a value leaves out gets its standard, not what was there before.
func (s *Settings) set(key string, v any) (err error) {
	switch key {
	case "sla":
		s.SLA, err = readSLA(v)
	case "owners":
		s.Owners, err = readOwners(v)
	case "hostOwners":
		s.HostOwners, err = readHostOwners(v)
	case "hostContext":
		s.HostContext, err = readHostContext(v)
	case "support":
		s.Support, err = readSupport(v)
	case "scanDays":
		n, ok := whole(v, 1, 365)
		if !ok {
			return errors.New("The days within which a host counts as scanned must be a whole number from 1 to 365")
		}
		s.ScanDays = n
	case "supportMonths":
		n, ok := whole(v, 0, 60)
		if !ok {
			return errors.New("The months before the end of support must be a whole number from 0 to 60")
		}
		s.SupportMonths = n
	case "notify":
		s.Notify, err = readNotify(v)
	case "appearance":
		s.Appearance, err = readAppearance(v)
	case "approval":
		text, _ := v.(string)
		if !slices.Contains(approvals, text) {
			return errors.New("Approval is off, analyst or admin")
		}
		s.Approval = text
	case "reasonRequired":
		text, _ := v.(string)
		if !slices.Contains(reasons, text) {
			return errors.New("A reason is required off, critical or always")
		}
		s.Reason = text
	case "deadlineRules":
		s.DeadlineRules, err = readDeadlineRules(v)
	case "askExceptions":
		text, ok := v.(string)
		if !ok || text != "" && text != "readers" && text != "off" {
			return errors.New("Requesting an exception is off, or for readers")
		}
		if s.AskExceptions = text; text == "off" {
			s.AskExceptions = ""
		}
	case "teamReaderNotes":
		text, ok := v.(string)
		if !ok || text != "" && text != "shown" && text != "hidden" {
			return errors.New("Notes and names of decisions are shown or hidden for people with own teams only")
		}
		if s.TeamReaderNotes = text; text == "hidden" {
			s.TeamReaderNotes = ""
		}
	case "notice":
		text, ok := v.(string)
		if !ok || !plain(text, 300) {
			return errors.New("The notice is plain text of up to 300 characters, without < and >")
		}
		s.Notice = trim(text)
	default:
		if key == "quietDays" {
			n, ok := whole(v, 0, 1095)
			if !ok {
				return errors.New("The days until something that no scan finds any more may leave must be whole days from 0 to 1095")
			}
			s.QuietDays = n
			return nil
		}
		n, ok := whole(v, 1, 1095)
		if !ok {
			return errors.New("Decision lengths must be whole days from 1 to 1095")
		}
		*s.field(key).(*int) = n
	}
	return err
}

func plain(text string, most int) bool {
	return length(text) <= most && !strings.ContainsAny(text, "<>")
}

func whole(v any, lowest, highest float64) (int, bool) {
	n, ok := v.(float64)
	if !ok || !(n >= lowest && n <= highest) || !isWhole(n) {
		return 0, false
	}
	return int(n), true
}

// checkKeys refuses what readSLA and readNotify pass over: a key that does not exist, and another shape. It is for what
// somebody configures or enters. A saved value can be from a newer version, and must not be lost for a key more.
func checkKeys(key string, v any) error {
	given, _ := v.(map[string]any)
	switch key {
	case "sla":
		if err := onlyKeys("deadlines", v, namesIn(reflect.TypeFor[SLA]())); err != nil {
			return err
		}
		if days := given["days"]; days != nil {
			var levels, words []string
			for _, level := range slices.Backward(triage.Levels) {
				levels, words = append(levels, string(level)), append(words, triage.Word(level))
			}
			return onlyKeys("days", days, levels, words...)
		}
	case "notify":
		if err := onlyKeys("notifications", v, namesIn(reflect.TypeFor[Notify]())); err != nil {
			return err
		}
		if enabled, ok := given["enabled"]; ok {
			if _, isSwitch := enabled.(bool); !isSwitch {
				return errors.New(`"enabled" has to be true or false`)
			}
		}
		for _, name := range []string{"recipients", "monthlyRecipients"} {
			list, _ := given[name].([]any)
			for _, r := range list {
				if err := onlyKeys("recipients", r, namesIn(reflect.TypeFor[Recipient]())); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// onlyKeys names the first key that is not known. The other spellings count too, but no message names them.
func onlyKeys(what string, v any, known []string, others ...string) error {
	last := len(known) - 1
	names := strings.Join(known[:last], ", ") + " and " + known[last]
	given, ok := v.(map[string]any)
	if !ok {
		return fmt.Errorf("The %s have to be an object with %s", what, names)
	}
	for _, key := range slices.Sorted(maps.Keys(given)) {
		if !slices.Contains(known, key) && !slices.Contains(others, key) {
			return fmt.Errorf("The %s have no %.40q, only %s", what, key, names)
		}
	}
	return nil
}

// namesIn returns the JSON names of the fields of a struct.
func namesIn(t reflect.Type) (out []string) {
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		out = append(out, name)
	}
	return
}

func readSLA(v any) (SLA, error) {
	out := Standard().SLA
	given, ok := v.(map[string]any)
	days, dated := given["days"].(map[string]any)
	ok = ok && (dated || given["days"] == nil)
	for level, d := range days {
		n, fits := whole(d, 1, 3650)
		name, known := triage.Named(triage.Levels, level)
		ok = ok && fits && known
		out.Days[name] = n
	}
	if !ok {
		return out, errors.New("Deadlines must be whole days from 1 to 3650")
	}
	if kev := given["kev"]; kev != nil {
		if out.KEV, ok = whole(kev, 1, 3650); !ok {
			return out, errors.New("The KEV deadline must be whole days from 1 to 3650")
		}
	}
	if share := given["criticalShare"]; share != nil {
		if out.CriticalShare, ok = whole(share, 1, 100); !ok {
			return out, errors.New("The time for business-critical hosts must be 1 to 100 percent")
		}
	}
	if lists := given["exploitedLists"]; lists != nil {
		if out.Lists, ok = lists.(string); !ok || !slices.Contains([]string{"", "cisa", "eu", "both"}, out.Lists) {
			return out, errors.New("The lists of exploited vulnerabilities are cisa, eu or both")
		}
		if out.Lists == "cisa" { // as it is without the setting
			out.Lists = ""
		}
	}
	return out, nil
}

// The most rules for other deadlines.
const mostDeadlineRules = 50

func readDeadlineRules(v any) ([]triage.DeadlineRule, error) {
	out := []triage.DeadlineRule{}
	list, ok := v.([]any)
	if !ok || len(list) > mostDeadlineRules {
		return nil, errors.New("At most 50 deadline rules")
	}
	for _, v := range list {
		r, _ := v.(map[string]any)
		match, _ := r["match"].(string)
		team, _ := r["team"].(string)
		days, _ := r["days"].(map[string]any)
		rule := triage.DeadlineRule{Match: trim(match), Team: team, Days: map[triage.Level]int{}}
		if (rule.Match == "") == (team == "") || !plain(match, 120) || team != "" && !teamKey.MatchString(team) {
			return nil, errors.New("Each deadline rule needs a host group or name pattern, or an owner team, and not both")
		}
		for level, d := range days {
			n, fits := whole(d, 1, 3650)
			if name, known := triage.Named(triage.Levels, level); fits && known {
				rule.Days[name] = n
			}
		}
		if rule.KEV, ok = whole(r["kev"], 1, 3650); !ok || len(rule.Days) != len(triage.Levels) || len(days) != len(triage.Levels) {
			return nil, errors.New("Each deadline rule needs whole days from 1 to 3650 for every severity and for known exploited")
		}
		out = append(out, rule)
	}
	return out, nil
}

func readOwners(v any) (map[string]string, error) {
	given, ok := v.(map[string]any)
	if len(given) > 200 {
		return nil, errors.New("At most 200 owner teams")
	}
	out := make(map[string]string, len(given))
	for id, v := range given {
		name, isText := v.(string)
		out[id] = trim(name)
		ok = ok && isText && teamKey.MatchString(id) && out[id] != "" && length(name) <= 120
	}
	if !ok {
		return nil, errOwners
	}
	return out, nil
}

// readRules calls read for each entry of a list of at most 5,000 host rules, until one is wrong.
func readRules(v any, read func(match string, r map[string]any) bool) bool {
	list, ok := v.([]any)
	if !ok || len(list) > 5000 {
		return false
	}
	for _, v := range list {
		r, _ := v.(map[string]any)
		match, _ := r["match"].(string)
		if trim(match) == "" || !plain(match, 120) || !read(trim(match), r) {
			return false
		}
	}
	return true
}

func readHostOwners(v any) ([]triage.TeamRule, error) {
	out := []triage.TeamRule{}
	ok := readRules(v, func(match string, r map[string]any) bool {
		team, _ := r["team"].(string)
		out = append(out, triage.TeamRule{Match: match, Team: team})
		return teamKey.MatchString(team)
	})
	if !ok {
		return nil, errors.New("Each host rule needs a host group or name pattern and an owner team")
	}
	return out, nil
}

func readHostContext(v any) ([]triage.FactRule, error) {
	out := []triage.FactRule{}
	ok := readRules(v, func(match string, r map[string]any) bool {
		text := func(key string, most int) (string, bool) {
			t, isText := r[key].(string)
			return trim(t), (isText || r[key] == nil) && plain(t, most)
		}
		control, controlFits := text("control", 200)
		window, windowFits := text("window", 40)
		out = append(out, triage.FactRule{Match: match, Critical: r["critical"] == true, Exposed: r["exposed"] == true, Control: control, Window: window})
		return controlFits && windowFits
	})
	if !ok {
		return nil, errors.New("Each host rule needs a host group or name pattern; a compensating control has up to 200 characters")
	}
	for _, r := range out {
		if r.Window != "" && !isWindow(r.Window) {
			return nil, errors.New("A maintenance window is a date (2027-01-10), a weekday (Sunday) or a monthly day (2nd Sunday, last Friday)")
		}
		if !r.Critical && !r.Exposed && r.Control == "" && r.Window == "" {
			return nil, errors.New(`The rule for "` + r.Match + `" says nothing yet: mark it business-critical or reachable from the internet, or add a control or a window`)
		}
	}
	return out, nil
}

func readSupport(v any) ([]triage.SupportRule, error) {
	out := []triage.SupportRule{}
	ok := readRules(v, func(match string, r map[string]any) bool {
		until, dated := r["until"].(string)
		reason, isText := r["reason"].(string)
		_, err := time.Parse(time.DateOnly, trim(until))
		out = append(out, triage.SupportRule{Match: match, Until: trim(until), Paid: r["paid"] == true, Reason: trim(reason)})
		return dated && err == nil && (isText || r["reason"] == nil) && plain(reason, 200)
	})
	if !ok {
		return nil, errors.New("Each line about support needs a host group or name pattern and a last day such as 2028-10-10; a reason has up to 200 characters")
	}
	for _, r := range out {
		if !r.Paid && r.Reason == "" {
			return nil, errors.New(`Say why "` + r.Match + `" stays without support, or that there is a contract`)
		}
	}
	return out, nil
}

func isWindow(text string) bool {
	_, err := time.Parse(time.DateOnly, text)
	return err == nil || triage.NextWindow(text, time.Now()) != ""
}

func readNotify(v any) (Notify, error) {
	out := Standard().Notify
	given, _ := v.(map[string]any)
	take := func(key string, byDefault any) any {
		if v, ok := given[key]; ok {
			return v
		}
		return byDefault
	}
	enabled, isSwitch := take("enabled", false).(bool)
	hour, ok := whole(take("hour", 6.0), 0, 23)
	if !isSwitch || !ok {
		return out, errors.New("The time for messages is an hour from 0 to 23 (UTC)")
	}
	out.Enabled, out.Hour = enabled, hour
	if out.DueDays, ok = whole(take("dueDays", 3.0), 1, 30); !ok {
		return out, errors.New("Findings can be announced 1 to 30 days before they are due")
	}
	// Helm drops keys set to null, so "off" means no weekly report as well.
	if day := take("weekday", 1.0); day == nil || day == "off" {
		out.Weekday = nil
	} else if *out.Weekday, ok = whole(day, 0, 6); !ok {
		return out, errors.New("Choose a weekday for the weekly report")
	}
	if day := take("monthDay", 0.0); day != nil && day != "off" {
		if out.MonthDay, ok = whole(day, 0, 28); !ok {
			return out, errors.New("The monthly report goes out on a day from 1 to 28, or not at all (0)")
		}
	}
	if from := take("newFindings", ""); from != nil && from != "off" {
		if out.New, _ = from.(string); from != "" && out.New != NewCritical && out.New != NewHigh {
			return out, errors.New("New findings are announced from critical or high on, or not at all (off)")
		}
	}
	var err error
	if out.Recipients, err = readRecipients(take("recipients", []any{})); err != nil {
		return out, err
	}
	if given["monthlyRecipients"] == nil {
		return out, nil
	}
	if out.MonthlyTo, err = readRecipients(given["monthlyRecipients"]); err == nil && slices.ContainsFunc(out.MonthlyTo, func(r Recipient) bool { return r.Only != "" }) {
		err = errors.New("Who gets the monthly report alone gets no other message")
	}
	if len(out.MonthlyTo) == 0 {
		out.MonthlyTo = nil // as without the setting
	}
	return out, err
}

func readRecipients(v any) ([]Recipient, error) {
	out := []Recipient{}
	list, ok := v.([]any)
	ok = ok && len(list) <= 200
	for _, v := range list {
		r, _ := v.(map[string]any)
		team, _ := r["team"].(string)
		emails, _ := r["emails"].([]any)
		to := Recipient{Team: team}
		if only := r["only"]; only != nil && only != "" {
			if to.Only, _ = only.(string); to.Only != OnlyWeekly {
				return out, errors.New(`A recipient gets everything, or with "only": "weekly" the weekly report alone`)
			}
		}
		for _, v := range emails {
			email, _ := v.(string)
			ok = ok && Address(email)
			to.Emails = append(to.Emails, email)
		}
		ok = ok && teamKey.MatchString(team) && len(emails) > 0 && len(emails) <= 20
		out = append(out, to)
	}
	if !ok {
		return out, errors.New("Each recipient line needs a team and one or more e-mail addresses, separated by commas")
	}
	return out, nil
}

// With returns the settings in force: the baseline with what was changed in the app.
func (s Settings) With(saved Overrides) (Settings, error) {
	values := map[string]any{}
	for key, raw := range saved {
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			return s, err
		}
		values[key] = v
	}
	if err := s.setAll(values); err != nil {
		return s, err
	}
	// Rules for teams that no longer exist are ignored rather than blocking the start.
	s.HostOwners = slices.DeleteFunc(slices.Clone(s.HostOwners), s.teamless)
	s.DeadlineRules = slices.DeleteFunc(slices.Clone(s.DeadlineRules), s.ruleless)
	if s.DefaultExpiryDays > s.MaxExpiryDays {
		return s, errors.New("The default length cannot exceed the longest allowed")
	}
	return s, nil
}

// teamless tells whether the team of a rule does not exist.
func (s *Settings) teamless(r triage.TeamRule) bool {
	_, ok := s.Owners[r.Team]
	return !ok
}

// ruleless tells whether a deadline rule names a team that does not exist.
func (s *Settings) ruleless(r triage.DeadlineRule) bool {
	return r.Team != "" && s.teamless(triage.TeamRule{Team: r.Team})
}

var errOwners = errors.New("Each owner team needs a group claim value and a name of up to 120 characters")

// tabs are the names that the page gives to the parts of the settings.
var tabs = map[string]string{"teamReaderNotes": "Teams", "owners": "Teams", "hostOwners": "Teams", "hostContext": "Host facts", "support": "Host facts", "notify": "Notifications", "appearance": "Appearance"}

// Change adds what an administrator entered to the overrides and returns the new ones. The settings are the baseline:
// null resets a setting to it, and a value equal to it is not kept, so that a later change of the baseline applies.
func (s Settings) Change(saved Overrides, values map[string]json.RawMessage) (Overrides, error) {
	next := maps.Clone(saved)
	if next == nil {
		next = Overrides{}
	}
	for _, key := range slices.Sorted(maps.Keys(values)) {
		if !slices.Contains(Keys, key) {
			return nil, errors.New("Unknown setting " + key)
		}
		next[key] = values[key]
	}
	after := s
	for _, key := range Keys {
		raw, ok := next[key]
		if !ok {
			continue
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil, err
		}
		if v == nil {
			delete(next, key)
			continue
		}
		var err error
		_, given := values[key]
		if given {
			err = checkKeys(key, v)
		}
		if err == nil {
			err = after.set(key, v)
		}
		// These two mean something else. Only a change is refused: settings that were saved before must stay readable.
		if err == nil && given && key == "owners" && after.Owners["all"]+after.Owners["none"] != "" {
			err = errOwners
		}
		if err != nil {
			return nil, errors.New(cmp.Or(tabs[key], "General") + ": " + err.Error())
		}
		if reflect.DeepEqual(after.field(key), s.field(key)) {
			delete(next, key)
			continue
		}
		clean, err := json.Marshal(after.field(key))
		if err != nil {
			return nil, err
		}
		next[key] = clean
	}
	if _, own := next["hostOwners"]; own && slices.ContainsFunc(after.HostOwners, after.teamless) {
		return nil, errors.New("Teams: Each default owner rule needs an existing owner team")
	}
	if _, own := next["deadlineRules"]; own && slices.ContainsFunc(after.DeadlineRules, after.ruleless) {
		return nil, errors.New("General: A deadline rule needs an existing owner team")
	}
	return next, nil
}

// Changed names the settings that differ.
func Changed(before, after Settings) []string {
	out := []string{}
	for _, key := range Keys {
		if !reflect.DeepEqual(before.field(key), after.field(key)) {
			out = append(out, key)
		}
	}
	return out
}
