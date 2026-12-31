package store

import (
	"encoding/json"
	"strings"

	"github.com/rzvn01/flawforge/internal/person"
	"github.com/rzvn01/flawforge/internal/triage"
)

// unpack reads what was saved as JSON. Everybody gets the names of people, on the pages, in the files and in what goes to
// other systems, and a name can be saved with a mail address in it. What is saved is never changed, so the names lose the
// address here, on the one way out: administrators get it with the username.
func unpack(text string, into any) error {
	if err := json.Unmarshal([]byte(text), into); err != nil {
		return err
	}
	short := func(names ...*string) {
		for _, name := range names {
			*name = person.Name(*name)
		}
	}
	switch x := into.(type) {
	case *triage.Event:
		short(&x.Name)
	case *triage.SetEntry:
		short(&x.Name)
	case *Record:
		short(&x.Name, &x.OfName)
		switch x.Kind { // these say in words whom they are about
		case RatingWithdrawn, FindingTaken:
			short(&x.Note)
		case ExceptionRefused:
			short(&x.Subject)
		}
	case *Rating:
		short(&x.Name)
	case *AcceptedCheck:
		short(&x.Name)
	case *Comment:
		short(&x.Name)
	case *Ticket:
		short(&x.Name)
	case *Ask:
		short(&x.Name, &x.ByName)
	case *Taken:
		if !strings.HasPrefix(x.Actor, "connection:") { // the names of connections are no people
			short(&x.Name)
		}
	case *Token:
		short(&x.By)
	case *User:
		short(&x.Name)
	case *Person:
		short(&x.Name)
	case *SettingsChange:
		short(&x.Name)
	case *ConnectionChange:
		short(&x.Name)
	}
	return nil
}
