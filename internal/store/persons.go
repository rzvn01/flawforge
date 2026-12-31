package store

import (
	"context"
	"strings"
)

// Person is an account of the sign-in provider. Everything that people do is saved with the ID of their account, which never
// changes and which nobody knows by heart. This says who it is.
type Person struct {
	Actor    string `json:"actor"`
	Username string `json:"username"` // with which the person signs in; empty when the provider sends none
	Name     string `json:"name,omitempty"`
	At       string `json:"at"` // of the last sign-in
}

// SavePerson keeps the last sign-in. When the provider sent no username this time, the one from before stays.
func (s *Store) SavePerson(ctx context.Context, p Person) error {
	return s.within(ctx, func(s *Store) error {
		if p.Username == "" {
			before, err := s.Person(ctx, p.Actor)
			if err != nil {
				return err
			}
			if before != nil {
				p.Username = before.Username
			}
		}
		return s.put(ctx, "INSERT INTO triage_persons(actor,payload) VALUES ($1,$2) ON CONFLICT(actor) DO UPDATE SET payload=excluded.payload", p, p.Actor)
	})
}

// Person returns nil for somebody whose sign-in is not kept.
func (s *Store) Person(ctx context.Context, actor string) (*Person, error) {
	return payload[Person](ctx, s, "SELECT payload FROM triage_persons WHERE actor=$1", actor)
}

// Usernames returns them by the ID of the account. Of people who have not signed in since these are kept, the record of
// their first sign-in has the mail address. A store that goes on from another one knows its people too.
func (s *Store) Usernames(ctx context.Context) (map[string]string, error) {
	out := map[string]string{}
	if s.shared != nil {
		below, err := s.shared.Usernames(ctx)
		if err != nil {
			return nil, err
		}
		out = below
	}
	persons, err := payloads[Person](ctx, s, "SELECT payload FROM triage_persons")
	if err != nil {
		return nil, err
	}
	first, err := payloads[Record](ctx, s, "SELECT payload FROM triage_records WHERE id LIKE 'sign-in-%' ORDER BY at, id")
	if err != nil {
		return nil, err
	}
	for _, r := range first {
		if r.Kind == FirstSignIn && strings.TrimSpace(r.Subject) != "" {
			out[r.Actor] = r.Subject
		}
	}
	for _, p := range persons {
		if p.Username != "" {
			out[p.Actor] = p.Username
		}
	}
	return out, nil
}
