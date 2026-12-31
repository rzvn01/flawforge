package app

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/rzvn01/flawforge/internal/config"
)

// ChangeSettings checks what an administrator entered, also against the decisions there are. It returns the overrides to
// save and the names of the settings that change.
func (w *World) ChangeSettings(base config.Settings, saved config.Overrides, values map[string]json.RawMessage, mail, webhook bool) (config.Overrides, []string, error) {
	next, err := base.Change(saved, values)
	if err != nil {
		return nil, nil, fail(bad, err.Error())
	}
	after, invalid := base.With(next)
	owners := after.Owners
	// A team that still owns something cannot be removed by accident.
	for _, t := range w.Teams() {
		if has(owners, t.ID) {
			continue
		}
		owned := 0
		for _, e := range slices.Concat(w.Sum.Active, w.Sum.Waiting, w.liveEvents()) {
			if e.OwnerGroup == t.ID {
				owned++
			}
		}
		if owned > 0 {
			return nil, nil, fail(bad, fmt.Sprintf("%s still owns %d active decision%s. Give them to another team first (Edit on each decision).", t.Name, owned, plural(owned)))
		}
		rules := 0
		if _, own := next["hostOwners"]; !own {
			for _, r := range base.HostOwners { // they count then, whatever was changed here before
				if r.Team == t.ID {
					rules++
				}
			}
		}
		if rules > 0 {
			return nil, nil, fail(bad, fmt.Sprintf("%s is used by %d default owner rule%s. Remove or change them first.", t.Name, rules, plural(rules)))
		}
	}
	if invalid != nil {
		return nil, nil, fail(bad, invalid.Error())
	}
	for _, t := range w.Teams() {
		if !has(owners, t.ID) && slices.ContainsFunc(after.Notify.Recipients, func(r config.Recipient) bool { return r.Team == t.ID }) {
			return nil, nil, fail(bad, t.Name+" still receives notifications. Remove its recipients first.")
		}
	}
	changed := config.Changed(*w.Settings, after)
	if len(changed) == 0 {
		return nil, nil, fail(bad, "Nothing changed")
	}
	if slices.Contains(changed, "notify") && after.Notify.Enabled && !webhook {
		if !mail {
			return nil, nil, fail(bad, "Notifications have no channel yet. Set SMTP_URL or NOTIFY_WEBHOOK_URL first.")
		}
		if len(after.Notify.Recipients) == 0 {
			return nil, nil, fail(bad, "Add at least one recipient, or switch notifications off.")
		}
	}
	return next, changed, nil
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
