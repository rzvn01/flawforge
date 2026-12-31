package app

import (
	"cmp"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
)

func changesOf(conf []Configured, saves []store.SettingsChange) (out []RuleChange) {
	r := NewRules(conf)
	do := func(x *RuleChange) { out = append(out, *x) }
	for i := range saves {
		r.Save(&saves[i], do)
	}
	r.Rest(do)
	return out
}

// allAtOnce is how it was worked out while every save stayed in memory. What the pages say has to be the same.
func allAtOnce(conf []Configured, saves []store.SettingsChange) (out []RuleChange) {
	if len(conf) == 0 {
		conf = []Configured{{Settings: config.Standard()}}
	}
	base, conf := conf[0], conf[1:]
	var saved config.Overrides
	now := func() config.Settings {
		if set, err := base.Settings.With(saved); err == nil {
			return set
		}
		return base.Settings
	}
	before := now()
	for len(conf)+len(saves) > 0 {
		x := RuleChange{before: before, old: base.Others}
		if len(saves) == 0 || len(conf) > 0 && conf[0].At < saves[0].At {
			base, conf = conf[0], conf[1:]
			x.At, x.Name = base.At, byConfiguration
			x.after = now()
			x.Changed = config.Changed(x.before, x.after)
		} else {
			save := saves[0]
			saves, saved = saves[1:], save.Values
			x.At, x.Actor, x.Name, x.Changed = save.At, save.Actor, cmp.Or(save.Name, save.Actor), save.Changed
			x.after = now()
		}
		x.now, before = base.Others, x.after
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
			out = append(out, x)
		}
	}
	return out
}

func rulesAtOnce(conf []Configured, saves []store.SettingsChange, from, to string) (last, now RuleChange, on map[string]string) {
	first := RuleChange{after: conf[0].Settings, now: conf[0].Others}
	last, now, on = first, first, map[string]string{}
	begun := false
	for _, x := range allAtOnce(conf, saves) {
		if !begun {
			first.after, first.now, begun = x.before, x.old, true
			last, now = first, first
		}
		if len(x.At) < 10 || x.At[:10] > to {
			continue
		}
		now = x
		if x.At[:10] <= from {
			last = x
			continue
		}
		for _, name := range x.Changed {
			on[name] = x.At[:10]
		}
	}
	return last, now, on
}

func TestChangesOfTheSettingsAreTheSameFromTheDatabase(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	at := func() string {
		if r.IntN(20) == 0 {
			return ""
		}
		return fmt.Sprintf("2027-%02d-%02dT10:00:00.000Z", 1+r.IntN(3), 1+r.IntN(9))
	}
	value := func() config.Overrides {
		out := config.Overrides{}
		for key, values := range map[string][]string{
			"approval": {`"off"`, `"admin"`}, "notice": {`"a"`, `"b"`, "7"}, "sla": {`{"kev":15}`, `{"kev":30}`}, "maxExpiryDays": {"60", "100", "5"}, "defaultExpiryDays": {"30", "90"},
			"owners": {`{"g":"Web"}`, `{"g":"Web","o":"OT"}`}, "ofANewerVersion": {"1"},
		} {
			if r.IntN(4) == 0 {
				out[key] = json.RawMessage(values[r.IntN(len(values))])
			}
		}
		return out
	}
	many := 0
	for range 400 {
		db, err := store.OpenSQLite(t.Context(), ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		conf := []Configured{{Settings: config.Standard()}}
		for range r.IntN(4) {
			next := config.Standard()
			next.SLA.KEV = 10 + r.IntN(3)
			next.Approval = []string{"off", "analyst"}[r.IntN(2)]
			conf = append(conf, Configured{At: at(), Settings: next, Others: map[string][]string{"FIX_VERIFY_DAYS": {fmt.Sprint(r.IntN(2), " days")}}})
		}
		if r.IntN(10) == 0 {
			conf = nil
		}
		var saves []store.SettingsChange
		for n := range r.IntN(12) {
			c := store.SettingsChange{Values: value(), Changed: []string{}, Actor: fmt.Sprint("a", n%2), Name: []string{"", "Root"}[r.IntN(2)], At: at()}
			for _, key := range config.Keys {
				if r.IntN(3) == 0 {
					c.Changed = append(c.Changed, key)
				}
			}
			saves = append(saves, c)
			if err := db.SaveSettings(t.Context(), c, n); err != nil {
				t.Fatal(err)
			}
		}
		var got, want []string
		words := func(x RuleChange) string {
			return fmt.Sprintf("%s|%s|%s|%q|%s", x.At, x.Actor, x.Name, x.Changed, x.Text)
		}
		all, err := RuleWords(t.Context(), conf, db)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range all {
			got = append(got, words(x))
			if x.after.Owners != nil || x.before.Owners != nil || x.now != nil {
				t.Fatal("a line of the history keeps the settings")
			}
		}
		for _, x := range allAtOnce(conf, saves) {
			want = append(want, words(x))
		}
		many += len(want)
		if !slices.Equal(got, want) {
			t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		if conf != nil {
			from, to := at(), at()
			last, now, on, err := rulesOf(t.Context(), conf, db, from[:min(10, len(from))], to[:min(10, len(to))])
			last2, now2, on2 := rulesAtOnce(conf, saves, from[:min(10, len(from))], to[:min(10, len(to))])
			if err != nil || !reflect.DeepEqual(last.after, last2.after) || !reflect.DeepEqual(last.now, last2.now) || !reflect.DeepEqual(now.after, now2.after) || !reflect.DeepEqual(now.now, now2.now) || !reflect.DeepEqual(on, on2) {
				t.Fatalf("%s to %s: %+v %+v %v, want %+v %+v %v, %v", from, to, last, now, on, last2, now2, on2, err)
			}
		}
		db.Close()
	}
	if many < 2000 {
		t.Error("only", many, "changes")
	}
}
