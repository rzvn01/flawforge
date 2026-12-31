package server

import (
	"context"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/store"
)

// accounts gives package auth the people in the database. The sessions fit as they are.
type accounts struct{ *store.Store }

func account(u *store.User) *auth.Account {
	if u == nil {
		return nil
	}
	out := &auth.Account{Username: u.Username, Name: u.Name, Role: u.Role, Groups: u.Groups, Hash: u.Hash, MustChange: u.MustChange, Created: u.Created, Changed: u.Changed,
		Failed: u.Failed, LockedUntil: u.LockedUntil, LastLogin: u.LastLogin, Disabled: u.Disabled, FailedSince: u.FailedSince, Temporary: u.Temporary}
	for _, t := range u.Tries {
		out.Tries = append(out.Tries, auth.Try(t))
	}
	for _, p := range u.Known {
		out.Known = append(out.Known, auth.Place(p))
	}
	return out
}

// take copies an account over a stored record, which can have more fields.
func take(u *store.User, a *auth.Account) {
	*u = store.User{Username: a.Username, Name: a.Name, Role: a.Role, Groups: a.Groups, Hash: a.Hash, MustChange: a.MustChange, Created: a.Created, Changed: a.Changed,
		Failed: a.Failed, LockedUntil: a.LockedUntil, LastLogin: a.LastLogin, Disabled: a.Disabled, FailedSince: a.FailedSince, Temporary: a.Temporary, Unknown: u.Unknown}
	for _, t := range a.Tries {
		u.Tries = append(u.Tries, store.Try(t))
	}
	for _, p := range a.Known {
		u.Known = append(u.Known, store.Place(p))
	}
}

func (s accounts) Users(ctx context.Context) ([]auth.Account, error) {
	all, err := s.Store.Users(ctx)
	out := make([]auth.Account, len(all))
	for i := range all {
		out[i] = *account(&all[i])
	}
	return out, err
}

func (s accounts) User(ctx context.Context, username string) (*auth.Account, error) {
	u, err := s.Store.User(ctx, username)
	return account(u), err
}

func (s accounts) SaveUser(ctx context.Context, a auth.Account) error {
	var u store.User
	take(&u, &a)
	return s.Store.SaveUser(ctx, u)
}

func (s accounts) ChangeUser(ctx context.Context, username string, change func(*auth.Account) bool) (*auth.Account, error) {
	u, err := s.Store.ChangeUser(ctx, username, func(u *store.User) bool {
		a := account(u)
		ok := change(a)
		take(u, a)
		return ok
	})
	return account(u), err
}

func (s accounts) Token(ctx context.Context, hash string) (*auth.Token, error) {
	t, err := s.Store.Token(ctx, hash)
	if t == nil {
		return nil, err
	}
	return &auth.Token{Hash: t.Hash, Name: t.Name, By: t.By, Actor: t.Actor, Created: t.Created, Expires: t.Expires, Used: t.Used, Kind: t.Kind, Team: t.Team}, err
}

func stored(t auth.Token) store.Token {
	return store.Token{Hash: t.Hash, Name: t.Name, By: t.By, Actor: t.Actor, Created: t.Created, Expires: t.Expires, Used: t.Used, Kind: t.Kind, Team: t.Team}
}
