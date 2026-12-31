package app

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
)

// Configured is what the environment or the chart said from a moment on: the settings behind those of the app, and other
// things that move a number. It never holds a secret.
type Configured struct {
	At       string          `json:"at"` // empty for the first one
	Settings config.Settings `json:"settings"`
	// By name, such as FIX_VERIFY_DAYS, one value or several lines.
	Others map[string][]string `json:"others,omitempty"`
}

// RuleChange is one change of the settings, in the app or in the configuration.
type RuleChange struct {
	At, Actor, Name string
	Changed         []string // the settings by their name
	Text            string   // with the earlier and the new values

	before, after config.Settings
	old, now      map[string][]string
}

// byConfiguration is who changed something that nobody changed in the app.
const byConfiguration = "Configuration"

// Rules goes through the changes of the settings, the oldest first: those that were saved in the app and those of the
// configuration. It keeps only what was in force last, because a save can be large and there can be thousands.
type Rules struct {
	base   Configured
	next   []Configured // of the configuration, not reached yet
	saved  config.Overrides
	before config.Settings
}

func NewRules(conf []Configured) *Rules {
	if len(conf) == 0 {
		conf = []Configured{{Settings: config.Standard()}}
	}
	r := &Rules{base: conf[0], next: conf[1:]}
	r.before = r.now()
	return r
}

func (r *Rules) now() config.Settings {
	if set, err := r.base.Settings.With(r.saved); err == nil {
		return set
	}
	return r.base.Settings
}

// Save takes the next one that was saved in the app, and calls do for each change until then and for this one.
func (r *Rules) Save(save *store.SettingsChange, do func(*RuleChange)) {
	for len(r.next) > 0 && r.next[0].At < save.At {
		r.configured(do)
	}
	x := &RuleChange{before: r.before, old: r.base.Others}
	r.saved = save.Values
	x.At, x.Actor, x.Name, x.Changed = save.At, save.Actor, cmp.Or(save.Name, save.Actor), save.Changed
	x.after = r.now()
	r.tell(x, do)
}

// Rest calls do for the changes of the configuration after the last save. More saves can follow, because it forgets that.
func (r *Rules) Rest(do func(*RuleChange)) {
	for rest := *r; len(rest.next) > 0; {
		rest.configured(do)
	}
}

func (r *Rules) configured(do func(*RuleChange)) {
	x := &RuleChange{before: r.before, old: r.base.Others}
	r.base, r.next = r.next[0], r.next[1:]
	x.At, x.Name = r.base.At, byConfiguration
	x.after = r.now()
	x.Changed = config.Changed(x.before, x.after)
	r.tell(x, do)
}

func (r *Rules) tell(x *RuleChange, do func(*RuleChange)) {
	x.now, r.before = r.base.Others, x.after
	var parts []string
	for _, key := range x.Changed {
		name := cmp.Or(settingNames[key], key)
		if text := changedText(key, &x.before, &x.after); text != "" {
			name += ": " + text
		}
		parts = append(parts, name)
	}
	for _, name := range otherNames(x.old, x.now) {
		x.Changed = append(slices.Clone(x.Changed), name)
		parts = append(parts, name+": "+linesText(x.old[name], x.now[name]))
	}
	x.Text = shortened(strings.Join(parts, "; "))
	// The configuration can change something that was set in the app long ago. That moves nothing.
	if len(parts) > 0 || x.Name != byConfiguration {
		do(x)
	}
}

// EachRule calls do for every change of the settings, the oldest first. It must not keep one of them as a whole, see Words.
func EachRule(ctx context.Context, conf []Configured, db *store.Store, do func(*RuleChange)) error {
	r := NewRules(conf)
	if err := db.EachSave(ctx, 0, func(_ int, save *store.SettingsChange) error {
		r.Save(save, do)
		return nil
	}); err != nil {
		return err
	}
	r.Rest(do)
	return nil
}

// Words is a change without the settings around it, which can be large.
func (x *RuleChange) Words() RuleChange {
	return RuleChange{At: x.At, Actor: x.Actor, Name: x.Name, Changed: x.Changed, Text: x.Text}
}

// RuleWords are all changes in words.
func RuleWords(ctx context.Context, conf []Configured, db *store.Store) (out []RuleChange, err error) {
	err = EachRule(ctx, conf, db, func(x *RuleChange) { out = append(out, x.Words()) })
	return out, err
}

// otherNames lists what differs.
func otherNames(a, b map[string][]string) (out []string) {
	all := map[string]bool{}
	for _, m := range []map[string][]string{a, b} {
		for name := range m {
			all[name] = all[name] || !slices.Equal(a[name], b[name])
		}
	}
	for _, name := range sortedKeys(all) {
		if all[name] {
			out = append(out, name)
		}
	}
	return
}

// linesText is "7 days to 14 days" for a single value, and what was removed and added for a list.
func linesText(a, b []string) string {
	if len(a) == 1 && len(b) == 1 {
		return a[0] + " to " + b[0]
	}
	var parts []string
	some := func(what string, from, without []string) {
		var list []string
		for _, x := range from {
			if !slices.Contains(without, x) {
				list = append(list, x)
			}
		}
		if len(list) > 0 {
			parts = append(parts, what+" "+strings.Join(list, "; "))
		}
	}
	some("removed", a, b)
	some("added", b, a)
	if len(parts) == 0 && !slices.Equal(a, b) {
		return "another order"
	}
	return strings.Join(parts, ", ")
}

func shortened(text string) string {
	if all := []rune(text); len(all) > 1000 {
		return string(all[:1000]) + "…"
	}
	return text
}
