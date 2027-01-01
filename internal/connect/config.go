package connect

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/hostname"
)

// Values are the settings of a connection by field, as JSON. The configuration of the server has them, and what
// administrators change on the page is kept beside them field by field, so that the rest still follows the configuration.
type Values map[string]json.RawMessage

// Config is one connection as it is used.
type Config struct {
	ID       string // what was fetched belongs to it
	Name     string
	Kind     *Kind
	Address  string // empty with Kind.Local
	Username string
	Password Secret // or token
	Every    time.Duration
	Gone     time.Duration // after which something that is not listed any more counts as gone, 0 for the default
	Group    string        // for the assets
	Paused   bool          // nothing is fetched, and nothing leaves

	values      Values
	ca          string // PEM
	caFile      string
	fingerprint string
	proxy       string // empty: as the environment says; "none"; or an address
	typed       bool   // somebody typed where it goes on the page, so it may not go everywhere

	// Second is the other part of the source, or nil when it is not used. Waits is why it cannot be, although it is set.
	Second *Config
	Waits  *Problem
}

// These fields are the same for all kinds.
const (
	fieldName, fieldKind, fieldAddress, fieldUser, fieldSecret              = "name", "kind", "address", "username", "password"
	fieldCA, fieldFingerprint, fieldDirect                                  = "ca", "fingerprint", "direct"
	fieldMinutes, fieldGone, fieldGroup, fieldPaused                        = "minutes", "goneDays", "group", "paused"
	fieldPasswordFile, fieldPasswordEnv, fieldCAFile, fieldProxy, fieldHTTP = "passwordFile", "passwordEnv", "caFile", "proxy", "allowHTTP"
)

// operatorOnly are fields of the configuration that the page cannot set: they name files and variables of the server, or
// weaken the encryption.
var operatorOnly = []string{fieldPasswordFile, fieldPasswordEnv, fieldCAFile, fieldProxy, fieldHTTP}

// targets are the fields that say where the password goes and who may answer there.
var targets = []string{fieldAddress, fieldCA, fieldCAFile, fieldFingerprint, fieldDirect, fieldProxy, fieldHTTP}

// secondTargets are the same for the second part. It shares the CA and the way with the first one.
func (k *Kind) secondTargets() []string {
	return []string{k.Second.Address, k.Second.Fingerprint, fieldCA, fieldCAFile, fieldDirect, fieldProxy}
}

// secondSources are where the configuration takes the password of the second part from.
func (k *Kind) secondSources() (file, env string) {
	if k.Second == nil {
		return "", ""
	}
	return k.Second.Secret + "File", k.Second.Secret + "Env"
}

// operators tells whether only the configuration can have a setting.
func (k *Kind) operators(id string) bool {
	file, env := k.secondSources()
	return slices.Contains(operatorOnly, id) || id != "" && (id == file || id == env)
}

// PasswordPrefix begins the name of every environment variable that a connection may take its password from, so that a
// typing error cannot send the password of the database to a scanner. Ticket systems have a prefix of their own.
const (
	PasswordPrefix = "CONNECTION_"
	TicketPrefix   = "TICKET_"
)

const (
	mostConnections = 50
	mostText        = 300
	mostAddress     = 2000 // of a ticket system: the address of a webhook can have a long key
)

var (
	names        = regexp.MustCompile(`^[\p{L}\p{N}]([\p{L}\p{N} ._-]{0,58}[\p{L}\p{N}.])?$`)
	fingerprints = regexp.MustCompile(`(?i)^([0-9a-f]{2}:?){31}[0-9a-f]{2}$`)
)

// Fields are the settings that the page can change, in the order of the form.
func (k *Kind) Fields() []Field {
	named := func(f Field, id, kind string) Field { f.ID, f.Type = id, kind; return f }
	list := []Field{{ID: fieldName, Label: "Name", Type: "text", Needed: true, Hint: "How the pages call it."}}
	address := named(k.Address, fieldAddress, "text")
	address.Target, address.Needed = true, !k.Local
	if k.Query {
		address.Most = mostAddress
	}
	address.Label = cmp.Or(address.Label, "Address")
	list = append(list, address)
	if k.User.Label != "" {
		list = append(list, named(k.User, fieldUser, "text"))
	}
	if k.Secret.Label != "" {
		list = append(list, named(k.Secret, fieldSecret, "secret"))
	}
	list = append(list, k.Options...)
	own := "source"
	if k.Desk {
		own = "system"
	} else {
		list = append(list,
			Field{ID: fieldMinutes, Label: "Minutes between two fetches", Type: "number", Min: 5, Max: 1440, Example: fmt.Sprint(k.Every.Minutes())},
			Field{ID: fieldGroup, Label: "Host group", Type: "text", More: true, Hint: "For everything that comes from here. Empty: the usual rules."})
	}
	list = append(list,
		Field{ID: fieldCA, Label: labelCA, Type: "certificate", More: true, Target: true, Hint: "The certificate of the CA as PEM text, when it is not a public one."},
		Field{ID: fieldFingerprint, Label: labelFingerprint, Type: "text", More: true, Target: true, Hint: "SHA-256. Only this certificate is accepted then. For one that the server made itself."},
		Field{ID: fieldDirect, Label: labelDirect, Type: "switch", More: true, Target: true, Hint: "For a " + own + " in the own network."})
	if k.Leaves {
		list = append(list, Field{ID: fieldGone, Label: "Days until something leaves", Type: "number", Min: 1, Max: 365, More: true, Example: fmt.Sprint(GoneAfter.Hours() / 24), Hint: "When it is not listed any more. That is no fix."})
	}
	if k.Second != nil {
		for i := range list {
			if list[i].ID == fieldAddress || list[i].ID == fieldFingerprint {
				list[i].For = fieldSecret
			}
		}
	}
	return list
}

func (k *Kind) field(id string) *Field {
	list := k.Fields()
	if i := slices.IndexFunc(list, func(f Field) bool { return f.ID == id }); i >= 0 {
		return &list[i]
	}
	return nil
}

// Entry is a connection of the configuration.
type Entry struct {
	Kind     *Kind
	Values   Values
	password Secret
	second   Secret // password of the second part
}

func (e *Entry) Name() string { return e.Values.text(fieldName) }

func (v Values) text(id string) (s string) {
	_ = json.Unmarshal(v[id], &s) // another type was refused already
	return strings.TrimSpace(s)
}

func (v Values) number(id string) (n float64) {
	_ = json.Unmarshal(v[id], &n)
	return n
}

func (v Values) on(id string) (b bool) {
	_ = json.Unmarshal(v[id], &b)
	return b
}

func (v Values) list(id string) (out []string) {
	_ = json.Unmarshal(v[id], &out)
	return out
}

// target is a mark of where the password goes. It is another one whenever that changes.
func (v Values) target(kind *Kind) string { return v.mark(kind, targets) }

func (v Values) secondTarget(kind *Kind) string {
	if kind.Second == nil {
		return ""
	}
	return v.mark(kind, kind.secondTargets())
}

func (v Values) mark(kind *Kind, targets []string) string {
	sum := sha256.New()
	fmt.Fprintf(sum, "%s\n", kind.ID)
	for _, id := range targets {
		text, b := v.text(id), v.on(id)
		fmt.Fprintf(sum, "%s %d %s %t\n", id, len(text), text, b)
	}
	return hex.EncodeToString(sum.Sum(nil))
}

// Text, Items and On return the options of a kind.
func (c *Config) Text(id string) string    { return c.values.text(id) }
func (c *Config) Items(id string) []string { return c.values.list(id) }
func (c *Config) On(id string) bool        { return c.values.on(id) }

// reads stands for the settings that say what is read of the source, with its address and account: another server can have
// something else under the same name, and another account can see less. It is never empty.
func (c *Config) reads() string {
	sum := sha256.New()
	fmt.Fprintf(sum, "%q %q\n", strings.ToLower(strings.TrimRight(c.Address, "/")), c.Username)
	for _, f := range c.Kind.Options {
		// What is not set and what is set to nothing are the same.
		if v := string(bytes.TrimSpace(c.values[f.ID])); !slices.Contains([]string{"", "null", "false", "0", `""`, "[]"}, v) {
			fmt.Fprintf(sum, "%s %s\n", f.ID, v)
		}
	}
	return hex.EncodeToString(sum.Sum(nil)[:8])
}

// looks stands for the settings that say which findings of an asset can be seen, again with the address and the account. Those
// that only say which assets are read are not in it.
func (c *Config) looks() string {
	sum := sha256.New()
	fmt.Fprintf(sum, "%q %q\n", strings.ToLower(strings.TrimRight(c.Address, "/")), c.Username)
	for _, f := range c.Kind.Options {
		if f.Hides {
			if f.Type == "text" {
				fmt.Fprintf(sum, "%s %q\n", f.ID, c.Text(f.ID))
				continue
			}
			fmt.Fprintf(sum, "%s %t\n", f.ID, c.On(f.ID))
		}
	}
	return hex.EncodeToString(sum.Sum(nil)[:8])
}

// Load reads the JSON list of connections of the configuration. The problems are sentences that name the connection, all
// of them at once.
func Load(data []byte, env func(string) string) (list []*Entry, problems []string) {
	return load(data, env, Kinds, "connection", PasswordPrefix)
}

// LoadDesks does the same for ticket systems.
func LoadDesks(data []byte, env func(string) string) (list []*Entry, problems []string) {
	return load(data, env, Desks, "ticket system", TicketPrefix)
}

func load(data []byte, env func(string) string, kinds []*Kind, what, prefix string) (list []*Entry, problems []string) {
	var in []Values
	d := json.NewDecoder(bytes.NewReader(data))
	if err := d.Decode(&in); err != nil {
		return nil, []string{"it must be a JSON list of " + what + "s: " + err.Error()}
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, []string{"there is something after the end of the list"}
	}
	if len(in) > mostConnections {
		return nil, []string{fmt.Sprintf("at most %d %ss are possible", mostConnections, what)}
	}
	for i, v := range in {
		e, wrong := entry(v, env, kinds, prefix)
		if slices.ContainsFunc(list, func(o *Entry) bool { return strings.EqualFold(o.Name(), v.text(fieldName)) }) {
			wrong = append(wrong, "the name is used twice")
		}
		for _, w := range wrong {
			problems = append(problems, fmt.Sprintf("%s %s: %s", what, cmp.Or(v.text(fieldName), fmt.Sprint("number ", i+1)), w))
		}
		list = append(list, e)
	}
	return list, problems
}

func entry(v Values, env func(string) string, kinds []*Kind, prefix string) (*Entry, []string) {
	e := &Entry{Values: v}
	var ids []string
	for _, k := range kinds {
		if ids = append(ids, k.ID); k.ID == v.text(fieldKind) {
			e.Kind = k
		}
	}
	if e.Kind == nil {
		return e, []string{"kind must be one of: " + strings.Join(ids, ", ")}
	}
	var wrong []string
	if v[fieldSecret] != nil || v["token"] != nil {
		delete(v, fieldSecret)
		wrong = append(wrong, "a password cannot stand between the settings: use passwordFile, or passwordEnv with the name of an environment variable")
	}
	take := func(into *Secret, byFile, byEnv string) {
		file, name := v.text(byFile), v.text(byEnv)
		switch {
		case file != "" && name != "":
			wrong = append(wrong, "use "+byFile+" or "+byEnv+", not both")
		case file != "":
			into.file = file
			if _, err := into.Read(); err != nil {
				wrong = append(wrong, err.Error())
			}
		case name != "" && !strings.HasPrefix(name, prefix):
			wrong = append(wrong, "the variable in "+byEnv+" must begin with "+prefix)
		case name != "":
			if into.text = strings.TrimRight(env(name), "\r\n"); into.text == "" {
				wrong = append(wrong, "the variable "+name+" is empty")
			}
		}
	}
	take(&e.password, fieldPasswordFile, fieldPasswordEnv)
	if x := e.Kind.Second; x != nil {
		byFile, byEnv := e.Kind.secondSources()
		if v[x.Secret] != nil {
			delete(v, x.Secret)
			wrong = append(wrong, "a password cannot stand between the settings: use "+byFile+", or "+byEnv+" with the name of an environment variable")
		}
		if take(&e.second, byFile, byEnv); v.text(x.Address) != "" && v.text(byFile)+v.text(byEnv) == "" {
			wrong = append(wrong, x.Address+" needs "+byFile+" or "+byEnv)
		}
	}
	_, bad := build(e.Kind, v, nil)
	for _, w := range bad {
		wrong = append(wrong, w.Field+": "+w.Text)
	}
	return e, wrong
}

// checked tells whether a value has the right form for a field.
func (f *Field) checked(raw json.RawMessage) string {
	var err error
	most := cmp.Or(f.Most, mostText)
	switch f.Type {
	case "number":
		var n float64
		if err = json.Unmarshal(raw, &n); err == nil && n != 0 && !(n >= f.Min && n <= f.Max && !math.IsInf(n, 0)) {
			return fmt.Sprintf("must be from %v to %v", f.Min, f.Max)
		}
	case "switch":
		err = json.Unmarshal(raw, new(bool))
	case "list", "teams":
		var list []string
		if err = json.Unmarshal(raw, &list); err == nil && (len(list) > 200 || slices.ContainsFunc(list, func(s string) bool { return !plain(s, most) || strings.TrimSpace(s) == "" })) {
			return "has too many entries, or one that is empty or too long"
		}
	case "certificate":
		var s string
		if err = json.Unmarshal(raw, &s); err == nil && s != "" {
			if len(s) > 256<<10 {
				return "is too long"
			}
			if _, err := roots([]byte(s)); err != nil {
				return "has no certificate as PEM text"
			}
		}
	default:
		var s string
		if err = json.Unmarshal(raw, &s); err == nil {
			if !plain(s, most) {
				return "is too long or has characters that cannot be shown"
			}
			if f.Type == "choice" && s != "" && !slices.Contains(f.Choices, s) {
				return "must be one of: " + strings.Join(f.Choices, ", ")
			}
		}
	}
	if err != nil {
		return "has the wrong type"
	}
	return ""
}

func plain(s string, most int) bool {
	return len(s) <= most && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f })
}

// build makes a connection from its values. Typed are the fields that come from the page.
func build(k *Kind, v Values, typed map[string]bool) (*Config, []Wrong) {
	var wrong []Wrong
	fail := func(field, format string, args ...any) {
		wrong = append(wrong, Wrong{field, fmt.Sprintf(format, args...)})
	}
	for _, id := range slices.Sorted(maps.Keys(v)) {
		f := k.field(id)
		switch {
		case id == fieldPaused || id == fieldHTTP:
			f = &Field{Type: "switch"}
		case id == fieldKind || k.operators(id):
			f = &Field{Type: "text"}
		case f != nil && f.Type == "secret":
			fail(id, "cannot stand between the settings")
			continue
		case f == nil:
			fail(id, "this setting is not known")
			continue
		}
		if text := f.checked(v[id]); text != "" {
			fail(id, "%s", text)
		}
	}
	if len(wrong) > 0 {
		return nil, wrong
	}
	c := &Config{Name: v.text(fieldName), Kind: k, Address: v.text(fieldAddress), Username: v.text(fieldUser), Group: v.text(fieldGroup), Paused: v.on(fieldPaused), values: v,
		ca: v.text(fieldCA), caFile: v.text(fieldCAFile), fingerprint: v.text(fieldFingerprint), proxy: v.text(fieldProxy),
		typed: slices.ContainsFunc(targets, func(id string) bool { return typed[id] })}
	if v.on(fieldDirect) {
		c.proxy = "none"
	}
	if !names.MatchString(c.Name) {
		fail(fieldName, "is needed: up to 60 letters, digits, spaces and . _ -")
	}
	if len(c.Group) > 60 {
		fail(fieldGroup, "can have up to 60 characters")
	}
	wrong = append(wrong, c.address(v.on(fieldHTTP) && !typed[fieldAddress])...)
	if c.caFile != "" {
		if _, err := readRoots(c.caFile); err != nil {
			fail(fieldCAFile, "%v", err)
		}
	}
	if c.fingerprint != "" && !fingerprints.MatchString(c.fingerprint) {
		fail(fieldFingerprint, "must be the SHA-256 fingerprint of the certificate (64 hex digits, colons allowed)")
	}
	if c.proxy != "" && c.proxy != "none" {
		if u, err := url.Parse(c.proxy); err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
			fail(fieldProxy, `must be "none" or an http:// address`)
		} else if u.User != nil {
			fail(fieldProxy, "must not contain a password; set HTTPS_PROXY for one that needs it")
		}
	}
	wrong = append(wrong, c.second(typed)...)
	c.Every = k.Every
	if n := v.number(fieldMinutes); n != 0 {
		c.Every = time.Duration(math.Round(n * float64(time.Minute)))
	}
	c.Gone = time.Duration(v.number(fieldGone) * float64(24*time.Hour))
	if len(wrong) == 0 && k.Check != nil {
		wrong = k.Check(c)
	}
	return c, wrong
}

// second makes the settings of the second part, when it has an address.
func (c *Config) second(typed map[string]bool) (wrong []Wrong) {
	x := c.Kind.Second
	if x == nil {
		return nil
	}
	address, user, print := c.Text(x.Address), c.Text(x.User), c.Text(x.Fingerprint)
	if address == "" {
		if user+print != "" {
			wrong = append(wrong, Wrong{x.Address, "is needed for the other settings about it"})
		}
		return wrong
	}
	if user == "" {
		wrong = append(wrong, Wrong{x.User, "is needed"})
	}
	if print != "" && !fingerprints.MatchString(print) {
		wrong = append(wrong, Wrong{x.Fingerprint, "must be the SHA-256 fingerprint of the certificate (64 hex digits, colons allowed)"})
	}
	next := &Config{ID: c.ID, Name: c.Name, Kind: c.Kind, Address: address, Username: user, ca: c.ca, caFile: c.caFile, fingerprint: print, proxy: c.proxy,
		typed: slices.ContainsFunc(c.Kind.secondTargets(), func(id string) bool { return typed[id] })}
	if strings.HasPrefix(strings.ToLower(address), "http:") {
		return append(wrong, Wrong{x.Address, "must begin with https://"})
	}
	for _, w := range next.address(false) {
		wrong = append(wrong, Wrong{x.Address, w.Text})
	}
	c.Second = next
	return wrong
}

// address checks the address and brings it into one form.
func (c *Config) address(plainHTTP bool) (wrong []Wrong) {
	fail := func(format string, args ...any) {
		wrong = append(wrong, Wrong{fieldAddress, fmt.Sprintf(format, args...)})
	}
	k := c.Kind
	if c.Address == "" {
		if !k.Local {
			fail("is needed")
		}
		return wrong
	}
	if !strings.Contains(c.Address, "://") {
		c.Address = k.Schemes[0] + "://" + c.Address
	}
	u, err := url.Parse(c.Address)
	if err != nil {
		fail("is not an address")
		return wrong
	}
	switch {
	case u.User != nil:
		fail("must not contain a user name or password")
	case slices.Contains(k.OperatorSchemes, u.Scheme) && !c.typed:
		return wrong
	case u.Scheme == "http" && slices.Contains(k.Schemes, "https"):
		if !plainHTTP {
			fail("must begin with https://. Only the configuration of the server can allow http://, with \"allowHTTP\": true")
		}
	case !slices.Contains(k.Schemes, u.Scheme):
		fail("must begin with %s://", k.Schemes[0])
	}
	host := hostname.ASCII(u.Hostname())
	switch {
	case host == "" || u.RawQuery != "" && (c.typed || !k.Query) || u.Fragment != "":
		fail("must be a host with an optional port and path")
	case !hostname.Valid(host) && (c.typed || strings.Contains(host, " ")): // the operator may know better
		fail("must have a name or a whole IP address as its host, such as scanner.example.org or 10.20.0.5")
	case host != strings.ToLower(u.Hostname()):
		// The form that is looked up, so that every check sees what is dialled.
		u.Host = strings.Replace(u.Host, u.Hostname(), host, 1)
		c.Address = u.String()
	}
	return wrong
}

const (
	labelCA          = "Own CA"
	labelFingerprint = "Fingerprint of the certificate"
	labelDirect      = "Do not use the proxy"
)

// Who says who changed something and when.
type Who struct {
	By string    `json:"by"`
	At time.Time `json:"at"`
}

// Saved is what administrators set on the page: a connection of their own, or changes to one of the configuration.
type Saved struct {
	ID     string         `json:"id"`
	Config string         `json:"config,omitempty"` // the name of the one in the configuration
	Kind   string         `json:"kind"`
	Values Values         `json:"values"`
	Set    map[string]Who `json:"set"` // by field, also of the password
	// The password, locked with Keys. Target marks where it may go.
	Secret string  `json:"secret,omitempty"`
	Target string  `json:"target,omitempty"`
	Second *Locked `json:"second,omitempty"`
	Leaves string  `json:"leaves,omitempty"` // somebody removed it, and "keep" or "forget" its findings is not done yet
}

// Locked is the password of the second part, like Secret and Target.
type Locked struct {
	Secret string `json:"secret"`
	Target string `json:"target"`
}

// HasSecond tells whether the password of the second part was typed on the page.
func (s *Saved) HasSecond() bool { return s.Second != nil && s.Second.Secret != "" }

// DropPasswords forgets what was typed.
func (s *Saved) DropPasswords() { s.Secret, s.Target, s.Second = "", "", nil }

// Name is empty for changes to a connection of the configuration.
func (s *Saved) Name() string { return s.Values.text(fieldName) }

// LockAgain returns a copy with the password locked with the new key.
func (s *Saved) LockAgain(keys *Keys) (*Saved, error) {
	next := *s
	again := func(sealed, bound string) (string, error) {
		secret, _, err := keys.Open(sealed, bound)
		if err != nil {
			return "", err
		}
		return keys.Seal(secret, bound)
	}
	var err error
	if s.Secret != "" {
		if next.Secret, err = again(s.Secret, s.bound()); err != nil {
			return nil, err
		}
	}
	if s.HasSecond() {
		sealed, err := again(s.Second.Secret, s.secondBound())
		if err != nil {
			return nil, err
		}
		next.Second = &Locked{sealed, s.Second.Target}
	}
	return &next, nil
}

// bound is what a secret is locked together with: nobody can move it to another connection or another address, not even
// in the database.
func (s *Saved) bound() string { return "connection\n" + s.ID + "\n" + s.Kind + "\n" + s.Target }

// secondBound has one more line, so that neither password can stand in the place of the other one.
func (s *Saved) secondBound() string {
	return "connection\n" + s.ID + "\n" + s.Kind + "\nsecond\n" + s.Second.Target
}

// together lays the changes of the page over the configuration. Either can be nil, but not both.
func together(e *Entry, s *Saved) (*Kind, Values, map[string]bool) {
	v, typed := Values{}, map[string]bool{}
	var k *Kind
	if e != nil {
		k = e.Kind
		maps.Copy(v, e.Values)
	} else {
		k = KindOf(s.Kind)
	}
	if s == nil || k == nil {
		return k, v, typed
	}
	for id, raw := range s.Values {
		if f := k.field(id); f != nil && f.Type != "secret" || id == fieldPaused {
			v[id], typed[id] = raw, true
		}
	}
	// What the operator allowed for the old value does not hold for the one that was typed.
	for id, also := range map[string]string{fieldCA: fieldCAFile, fieldAddress: fieldHTTP, fieldDirect: fieldProxy} {
		if typed[id] {
			delete(v, also)
		}
	}
	return k, v, typed
}

// Use puts the configuration and the changes of the page together. A connection that cannot be used has a reason: it
// waits for a person. Old tells that the password should be locked again with the new key.
func Use(e *Entry, s *Saved, keys *Keys) (c *Config, reason *Problem, old bool, wrong []Wrong) {
	k, v, typed := together(e, s)
	if k == nil {
		return nil, &Problem{Text: "This version of FlawForge does not know the kind " + s.Kind + "."}, false, nil
	}
	if c, wrong = build(k, v, typed); len(wrong) > 0 {
		return c, &Problem{Text: "The settings do not fit together any more: " + wrong[0].Field + " " + wrong[0].Text + "."}, false, wrong
	}
	c.ID = c.Name
	if e == nil {
		c.ID = s.ID
	}
	if old = c.openSecond(e, s, v, keys); k.Secret.Label == "" {
		return c, nil, old, nil
	}
	target := v.target(k)
	switch {
	case s != nil && s.Secret != "":
		if s.Target != target {
			return c, &Problem{Text: "The address or the certificate has changed since someone typed the password here, so it is not sent there.", Do: "Type the password again, or go back to the one of the configuration."}, false, nil
		}
		text, isOld, err := keys.Open(s.Secret, s.bound())
		if err != nil {
			p := &Problem{Text: "The stored password cannot be opened: the key in CONNECTIONS_KEY is another one than when it was typed.", Do: "Set the earlier key, also as CONNECTIONS_KEY_OLD, or type the password again.", Err: err}
			if !keys.Ready() {
				p.Text = "The stored password cannot be opened, because CONNECTIONS_KEY is not set."
			}
			return c, p, false, nil
		}
		c.Password.text, old = text, old || isOld
	case e != nil && e.password.Given():
		// The password of the configuration goes only where the configuration says.
		if target != e.Values.target(k) {
			return c, &Problem{Text: "The address or the certificate was changed on this page, and the password of the configuration is not sent there.", Do: "Type a password for it."}, false, nil
		}
		c.Password = e.password
	}
	return c, nil, old, nil
}

// openSecond gives the second part its password. Without one, only that part waits.
func (c *Config) openSecond(e *Entry, s *Saved, v Values, keys *Keys) (old bool) {
	if c.Second == nil {
		return false
	}
	target := v.secondTarget(c.Kind)
	switch {
	case s != nil && s.HasSecond():
		if s.Second.Target != target {
			c.Waits = &Problem{Text: "Its address or certificate has changed since someone typed the password here, so it is not sent there.", Do: "Type the password again."}
			return false
		}
		text, isOld, err := keys.Open(s.Second.Secret, s.secondBound())
		if err != nil {
			c.Waits = &Problem{Text: "The stored password cannot be opened with the key in CONNECTIONS_KEY.", Do: "Set the earlier key, also as CONNECTIONS_KEY_OLD, or type the password again.", Err: err}
			return false
		}
		c.Second.Password.text = text
		return isOld
	case e != nil && e.second.Given():
		if target != e.Values.secondTarget(c.Kind) {
			c.Waits = &Problem{Text: "Its address or certificate was changed on this page, and the password of the configuration is not sent there.", Do: "Type a password for it."}
			return false
		}
		c.Second.Password = e.second
	default:
		c.Waits = &Problem{Text: "There is no password for it.", Do: "Type one."}
	}
	return false
}

// Seal keeps a password for the settings as they are now.
func (s *Saved) Seal(e *Entry, secret string, keys *Keys) error {
	k, v, _ := together(e, s)
	if k == nil {
		return errors.New("unknown kind")
	}
	s.Target = v.target(k)
	var err error
	s.Secret, err = keys.Seal(secret, s.bound())
	return err
}

// SealSecond does the same for the password of the second part.
func (s *Saved) SealSecond(e *Entry, secret string, keys *Keys) error {
	k, v, _ := together(e, s)
	if k == nil || k.Second == nil {
		return errors.New("there is no second part")
	}
	s.Second = &Locked{Target: v.secondTarget(k)}
	var err error
	s.Second.Secret, err = keys.Seal(secret, s.secondBound())
	return err
}

// Host is where a connection goes, for the pages: the name without the rest of the address.
func (c *Config) Host() string {
	if c.Address == "" {
		return "this cluster"
	}
	u, err := url.Parse(c.Address)
	if err != nil {
		return ""
	}
	return cmp.Or(u.Host, u.Path)
}

// HasPassword tells whether the configuration gives one.
func (e *Entry) HasPassword() bool { return e.password.Given() }

// HasSecond tells the same about the second part.
func (e *Entry) HasSecond() bool { return e.second.Given() }

// Shown are the settings in force that the page may show. Names of files and variables of the server are left out.
func Shown(e *Entry, s *Saved) Values {
	if e == nil && s == nil {
		return Values{}
	}
	k, v, _ := together(e, s)
	if k == nil {
		return Values{}
	}
	maps.DeleteFunc(v, func(id string, _ json.RawMessage) bool { return id != fieldPaused && k.field(id) == nil })
	if address, _, found := strings.Cut(v.text(fieldAddress), "?"); found {
		v[fieldAddress], _ = json.Marshal(address) // the rest can be a key
	}
	return v
}

// Target is a mark of where the password goes with these settings.
func Target(e *Entry, s *Saved) string { return targetOf(e, s, Values.target) }

// SecondTarget is the same for the password of the second part.
func SecondTarget(e *Entry, s *Saved) string { return targetOf(e, s, Values.secondTarget) }

// SecondAddress is where the second part is, or empty.
func SecondAddress(e *Entry, s *Saved) string {
	return targetOf(e, s, func(v Values, k *Kind) string {
		if k.Second == nil {
			return ""
		}
		return strings.ToLower(strings.TrimRight(v.text(k.Second.Address), "/"))
	})
}

func targetOf(e *Entry, s *Saved, of func(Values, *Kind) string) string {
	if e == nil && s == nil {
		return ""
	}
	k, v, _ := together(e, s)
	if k == nil {
		return ""
	}
	return of(v, k)
}

// Public describes a connection of the configuration for the history: its kind, its group and its switches. It leaves out
// where it goes and who signs in there.
func (e *Entry) Public() []string {
	out := []string{"kind " + e.Kind.Title}
	add := func(id, label string) {
		if raw, ok := e.Values[id]; ok {
			value := e.Values.text(id)
			if value == "" {
				value = string(raw)
			}
			out = append(out, label+" "+value)
		}
	}
	add(fieldGroup, "group")
	add(fieldPaused, "paused")
	add(fieldGone, "gone after days")
	for _, f := range e.Kind.Options {
		if f.Type != "secret" && f.Type != "certificate" && !f.Target && !f.Private {
			add(f.ID, f.Label)
		}
	}
	return out
}
