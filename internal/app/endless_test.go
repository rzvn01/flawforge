package app

import (
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// A risk can be accepted without an end, but only when somebody says so and gives a reason.
func TestARiskWithoutAnEnd(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	ask := func(expires *string, reason string, state triage.State) *Request {
		return &Request{CVE: "CVE-1", Scope: "group", Value: "Web", Severity: "all", Terms: Terms{State: &state, Owner: text("me"), Reason: &reason, Expires: expires}}
	}
	decide := func(r *Request) ([]triage.Event, error) {
		w := small("off", now)
		p, err := w.Propose(r, ann)
		if err != nil {
			return nil, err
		}
		r.Fingerprint = p.Fingerprint
		return w.Decide(r, ann)
	}
	refuse := func(r *Request, part string) {
		t.Helper()
		_, err := decide(r)
		refusedFor(t, err, part)
	}
	refuse(ask(nil, "It cannot be updated", accepted), "Choose an end date")
	refuse(ask(text(""), "It cannot be updated", accepted), "Choose an end date")
	refuse(ask(text("Never"), "It cannot be updated", accepted), "Choose a future end date")
	refuse(ask(text(NoEnd), " ", accepted), "without an end date needs one")
	made, err := decide(ask(text(NoEnd), "It cannot be updated", accepted))
	if err != nil || len(made) != 1 || made[0].Expires != "" {
		t.Fatalf("%+v, %v", made, err)
	}
	later := now.AddDate(20, 0, 0)
	w := small("off", later, made...)
	if len(w.Sum.Active) != 1 || w.Figures(&User{}).Expiring != 0 {
		t.Errorf("after 20 years: %d decisions, %d end soon", len(w.Sum.Active), w.Figures(&User{}).Expiring)
	}
	// An edit that does not mention the end keeps it, and a date ends it.
	next, err := w.Edit(made[0].ID, w.Events.Len(), Terms{Reason: text("The machine is certified as it is")}, ann)
	if err != nil || next[0].Expires != "" {
		t.Errorf("an edit: %+v, %v", next, err)
	}
	if _, err = w.Edit(made[0].ID, w.Events.Len(), Terms{Reason: text("")}, ann); err == nil || !strings.Contains(err.Error(), "needs one") {
		t.Error("the reason was taken away:", err)
	}
	day := later.AddDate(0, 0, 30).Format(time.DateOnly)
	if next, err = w.Edit(made[0].ID, w.Events.Len(), Terms{Expires: &day}, ann); err != nil || next[0].Expires != day {
		t.Errorf("with a day: %+v, %v", next, err)
	}
	// Other decisions take it for what it is.
	if made, err = decide(ask(text(NoEnd), "", "Not affected")); err != nil || made[0].Expires != "" {
		t.Errorf("not affected: %+v, %v", made, err)
	}
}

// The same for many findings at once. What rises in severity comes back all the same.
func TestManyWithoutAnEnd(t *testing.T) {
	s, m := newManySite(t), openssl()
	m.Expires = NoEnd
	p, _, err := s.look().PreviewMany(m)
	if err != nil || p.Expires != "" || p.Then != 0 || p.Count != 8 {
		t.Fatalf("%+v, %v", p, err)
	}
	s.sign(m)
	if !s.sets[0].Endless || s.sets[0].Expires != "" {
		t.Fatalf("%+v", s.sets[0])
	}
	s.now = s.now.AddDate(10, 0, 0)
	s.total(8)
	if n := s.look().Figures(&User{}).Expiring; n != 0 {
		t.Error("it ends soon:", n)
	}
	s.sets[0].Endless = false // a date that got lost is no decision for ever
	s.total(0)
}
