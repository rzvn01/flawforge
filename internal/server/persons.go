package server

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/store"
)

// personsFor is how long the usernames are kept: another replica can have let somebody new in.
const personsFor = time.Minute

type persons struct {
	at time.Time
	by map[string]string
}

// usernames returns the names with which people sign in, by the ID that their entries have. When they cannot be read, those
// from before count: they are beside the names, which are in the entries themselves.
func (s *Server) usernames(ctx context.Context) map[string]string {
	known := s.persons.Load()
	if known != nil && time.Since(known.at) < personsFor {
		return known.by
	}
	by, err := s.db.Usernames(ctx)
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("The usernames could not be read", "detail", err.Error())
		}
		if known == nil {
			return nil
		}
		by = known.by
	}
	s.persons.Store(&persons{time.Now(), by})
	return by
}

// username is that of one account, or empty when nobody knows it: a script has none.
func (s *Server) username(actor string) string {
	if name, ok := strings.CutPrefix(actor, localActor); ok {
		return name
	}
	ctx, done := context.WithTimeout(context.Background(), 5*time.Second)
	defer done()
	return s.usernames(ctx)[actor]
}

// savePerson keeps when and how somebody signed in. Nobody is kept out when that fails.
func (s accounts) savePerson(ctx context.Context, u *auth.User) {
	report("The sign-in of a person could not be kept, and the API tokens of this person depend on it", s.SavePerson(ctx, store.Person{Actor: u.Actor, Username: u.SignsInAs, Name: u.Name, At: stamp()}))
}

// LastSignIn is when somebody from the provider signed in last, or empty when that is not kept.
func (s accounts) LastSignIn(ctx context.Context, actor string) (string, error) {
	p, err := s.Person(ctx, actor)
	if p == nil {
		return "", err
	}
	return p.At, err
}
