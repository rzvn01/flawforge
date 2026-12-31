package auth

import (
	"net/http/httptest"
	"testing"
	"time"
)

// The token of a calendar stands in an address, which logs and calendar programs keep. So it fetches the calendar and
// nothing else, however it is sent, and nothing but such a token fetches the calendar.
func TestACalendarTokenFetchesOnlyTheCalendar(t *testing.T) {
	db := newMemory()
	a := start(t, localOnly, db, nil) // makes the account, which has to be there before its token
	secret, record := NewCalendarToken("wall", "Ana", "g-ot", time.Hour)
	record.Actor = "local:admin"
	db.write(db.tokens, record.Hash, record)
	ask := func(what Ask, path, bearer string) (*User, error) {
		r := httptest.NewRequest("GET", origin+path, nil)
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		return a.Authenticate(httptest.NewRecorder(), r, what)
	}
	const feed = "/api/v1/calendar.ics"
	u, err := ask(Ask{Calendar: true}, feed+"?token="+secret, "")
	if err != nil || u == nil || u.Team != "g-ot" || u.Actor != "token:wall" || u.Edit || u.Admin || u.Reports || u.Decides || u.TeamReader {
		t.Fatalf("the calendar: %+v, %v", u, err)
	}

	others := map[string]Ask{"data": {Data: true}, "reports": {Reports: true}, "decisions": {Decides: true}, "all of them": {Data: true, Reports: true, Decides: true}, "a page": {Page: true}, "nothing": {}}
	// The same kind under a secret that looks like the one of a token that reads.
	plain, odd := NewToken("odd", "Ana", time.Hour)
	odd.Kind, odd.Actor = CalendarToken, "user-1"
	db.write(db.tokens, odd.Hash, odd)
	for name, what := range others {
		for way, sent := range map[string][2]string{
			"as a header":               {"/api/summary", secret},
			"in the address":            {"/api/summary?token=" + secret, ""},
			"in both":                   {"/api/summary?token=" + secret, secret},
			"under a secret that reads": {"/api/summary", plain},
		} {
			if u, _ := ask(what, sent[0], sent[1]); u != nil {
				t.Errorf("%s, %s: the token of a calendar got through as %+v", name, way, u)
			}
		}
		// Past the check of how a secret looks: the kind alone must stop it.
		r := httptest.NewRequest("GET", origin+"/api/summary", nil)
		for _, s := range []string{secret, plain} {
			if u, err := a.tokenUser(r, what, s); u != nil || err == nil {
				t.Errorf("%s: a token of the kind calendar is a user for the rest: %+v", name, u)
			}
		}
	}

	// Nothing else fetches the calendar: no other token, no token as a header, and none that has ended.
	read, reader := NewToken("script", "Ana", time.Hour)
	reader.Actor = "user-1"
	db.write(db.tokens, reader.Hash, reader)
	looksRight, other := NewCalendarToken("other", "Ana", "", time.Hour)
	other.Kind, other.Actor = "", "user-1"
	db.write(db.tokens, other.Hash, other)
	for name, sent := range map[string][2]string{
		"a token that reads, in the address":      {feed + "?token=" + read, ""},
		"a token that reads, as a header":         {feed, read},
		"the token of a calendar, as a header":    {feed, secret},
		"a token of another kind with its look":   {feed + "?token=" + looksRight, ""},
		"no token":                                {feed, ""},
		"the token of a calendar with more to it": {feed + "?token=" + secret + "x", ""},
	} {
		if u, err := ask(Ask{Calendar: true}, sent[0], sent[1]); u != nil || err == nil {
			t.Errorf("%s fetches the calendar: %+v", name, u)
		}
	}
	a.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if u, err := ask(Ask{Calendar: true}, feed+"?token="+secret, ""); u != nil || err == nil {
		t.Errorf("a token that has ended fetches the calendar: %+v", u)
	}
}
