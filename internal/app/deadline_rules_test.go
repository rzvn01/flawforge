package app

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
)

func entered(t *testing.T, base config.Settings, values string) (config.Overrides, error) {
	t.Helper()
	var v map[string]json.RawMessage
	if err := json.Unmarshal([]byte(values), &v); err != nil {
		t.Fatal(err)
	}
	return base.Change(nil, v)
}

const longer = `"days":{"critical":60,"high":90,"medium":180,"low":365,"unknown":365},"kev":90`

func TestWhatADeadlineRuleMustSay(t *testing.T) {
	base := config.Standard()
	base.Owners = map[string]string{"g": "Web team"}
	many := `{"match":"a",` + longer + `}`
	for range 50 {
		many += `,{"match":"a",` + longer + `}`
	}
	for _, bad := range []string{
		`{` + longer + `}`, `{"match":"a","team":"g",` + longer + `}`, `{"team":"nobody",` + longer + `}`, many,
		`{"match":"a","kev":1,"days":{"critical":1}}`, `{"match":"a","days":{"critical":1,"high":1,"medium":1,"low":1,"unknown":1}}`,
		`{"match":"a","kev":1,"days":{"critical":0,"high":1,"medium":1,"low":1,"unknown":1}}`,
	} {
		if _, err := entered(t, base, `{"deadlineRules":[`+bad+`]}`); err == nil {
			t.Error("taken:", bad[:min(len(bad), 80)])
		}
	}
	saved, err := entered(t, base, `{"deadlineRules":[{"team":"g",`+longer+`}]}`)
	if err != nil {
		t.Fatal(err)
	}
	// A team that was removed takes its rule with it, and does not stop the start.
	base.Owners = map[string]string{}
	if after, err := base.With(saved); err != nil || len(after.DeadlineRules) != 0 {
		t.Errorf("%v %v", after.DeadlineRules, err)
	}
	// Without rules the setting is not kept.
	if saved, err := entered(t, base, `{"deadlineRules":[]}`); err != nil || len(saved) != 0 {
		t.Errorf("%v %v", saved, err)
	}
}

func TestDeadlineRulesAreNoFixes(t *testing.T) {
	s := newStill(t)
	s.record(t, false)
	open := len(s.world(t).Sum.Queue)
	save := func(at, values string) {
		t.Helper()
		overrides, err := entered(t, s.base, values)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.db.SaveSettings(t.Context(), store.SettingsChange{Values: overrides, Changed: []string{"deadlineRules"}, Actor: "root", Name: "Root", At: at}, s.db.Settings().N); err != nil {
			t.Fatal(err)
		}
	}
	// The first fitting rule counts: web-1 gets the long days, although the second rule fits it too.
	save("2027-02-26T10:00:00.000Z", `{"deadlineRules":[{"match":"web",`+longer+`},{"match":"web-*","days":{"critical":1,"high":1,"medium":1,"low":1,"unknown":1},"kev":1}]}`)
	const rule = "The deadline rules for some hosts were changed on 26 February 2027: added web = critical 60 / high 90 / medium 180 / low 365 / no severity 365 / known exploited 90 days; web-* = critical 1 / high 1 / medium 1 / low 1 / no severity 1 / known exploited 1 days. With the earlier rules, 2 findings would be past due."
	m := s.report(t)
	if *m.Overdue.Then != 2 || *m.Overdue.Now != 0 || !slices.Equal(m.Rules, []string{rule}) || m.Why != "" {
		t.Errorf("%d past due, %d before: %q %q", *m.Overdue.Now, *m.Overdue.Then, m.Rules, m.Why)
	}
	if m.Balance.All.Fixed != 0 || len(s.world(t).Sum.Queue) != open {
		t.Errorf("%d fixed, %d open", m.Balance.All.Fixed, len(s.world(t).Sum.Queue))
	}
	says(t, "the file", csvText(m.Table()), rule)
	says(t, "the message", s.mail(t), rule)

	w := s.world(t)
	page, err := w.HostPage("1")
	if err != nil {
		t.Fatal(err)
	}
	if page.Deadlines == nil || page.Deadlines.Rule != "rule 1 (hosts web)" || page.Deadlines.KEV != 90 {
		t.Errorf("%+v", page.Deadlines)
	}
	for _, c := range page.CVEs {
		// First seen on 20 January; CVE-2026-2 is critical: 60 days.
		if c.ID == "CVE-2026-2" && (value(c.Due) != "2027-03-21" || c.Overdue) {
			t.Error("due", value(c.Due), c.Overdue)
		}
	}
	if other, _ := w.HostPage("2"); other.Deadlines != nil {
		t.Errorf("%+v", other.Deadlines)
	}
	if !w.Figures(&User{}).OwnDeadlines {
		t.Error("the overview does not say that some hosts have other days")
	}
}
