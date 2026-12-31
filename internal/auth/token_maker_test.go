package auth

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Somebody from single sign-on who leaves never signs in again, and nothing else tells it. So the tokens of such a person,
// of every kind, work only for some time after the last sign-in, and again after the next one.
func TestTokensWaitForTheSignInOfTheirMaker(t *testing.T) {
	p, db := entra(t), newMemory()
	made := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	now := made
	db.now = func() time.Time { return now }
	const long = 3000 * 24 * time.Hour
	kinds := map[string]func() (string, Token){
		"read":        func() (string, Token) { return NewToken("read", "Kim", long) },
		ReportToken:   func() (string, Token) { return NewReportToken(ReportToken, "Kim", long) },
		DecisionToken: func() (string, Token) { return NewDecisionToken(DecisionToken, "Kim", long) },
		CalendarToken: func() (string, Token) { return NewCalendarToken(CalendarToken, "Kim", "", long) },
	}
	secrets := map[string]string{}
	for kind, create := range kinds {
		secret, token := create()
		token.Actor, token.Created, secrets[kind] = "oid-kim", timestamp(made), secret
		db.write(db.tokens, token.Hash, token)
	}
	a := start(t, entraEnv(), db, p.client)
	a.now = db.now
	ask := func(kind string) (*User, error) {
		r, what := httptest.NewRequest("GET", origin+"/api/v1/summary", nil), Ask{Data: true}
		switch kind {
		case ReportToken:
			what = Ask{Reports: true}
		case CalendarToken:
			r, what = httptest.NewRequest("GET", origin+"/api/v1/calendar.ics?token="+secrets[kind], nil), Ask{Calendar: true}
		}
		if kind != CalendarToken {
			r.Header.Set("Authorization", "Bearer "+secrets[kind])
		}
		return a.Authenticate(httptest.NewRecorder(), r, what)
	}
	var log bytes.Buffer
	before := slog.Default()
	defer slog.SetDefault(before)
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	expect := func(when, since string) { // an empty day: they work
		t.Helper()
		for kind := range kinds {
			u, err := ask(kind)
			if since == "" {
				if u == nil || err != nil {
					t.Errorf("%s, %s: %v", when, kind, err)
				}
				continue
			}
			var refused *Error
			if u != nil || !errors.As(err, &refused) || refused.Status != http.StatusUnauthorized || !strings.Contains(refused.Text, "suspended: the person who made it has not signed in since "+since+".") {
				t.Errorf("%s, %s: %+v %v", when, kind, u, err)
			}
		}
	}
	day := 24 * time.Hour
	kim := &User{Actor: "oid-kim"}

	expect("no sign-in is kept, and the tokens are new", "")
	now = made.Add(90*day - time.Minute)
	expect("just before the 90 days are over", "")
	now = made.Add(90 * day)
	expect("90 days after the tokens were made", "10 January 2027")

	db.SignedInAs(t.Context(), kim, "admin")
	expect("after a sign-in", "")
	user, err := ask("read")
	if err != nil {
		t.Fatal(err)
	}
	signedIn := now
	now = signedIn.Add(90*day - time.Minute)
	expect("just before 90 days without a sign-in", "")
	log.Reset()
	now = signedIn.Add(90 * day)
	expect("after 90 days without a sign-in", "10 April 2027")
	expect("a second time on this day", "10 April 2027")
	if a.Still(t.Context(), user) == nil {
		t.Error("a request that began before may go on")
	}
	lines := func() int { return strings.Count(log.String(), "An API token is suspended") }
	if lines() != len(kinds) || !strings.Contains(log.String(), "token=read maker=Kim since=\"10 April 2027\" days=90") {
		t.Errorf("on one day each token has one line in the log: %s", log.String())
	}
	now = now.Add(day)
	expect("on the next day", "10 April 2027")
	if lines() != 2*len(kinds) {
		t.Errorf("on the next day each token has one more line: %s", log.String())
	}

	db.SignedInAs(t.Context(), kim, "reader")
	if _, err := ask("read"); err == nil || !strings.Contains(err.Error(), "no administrator any more") {
		t.Error("a sign-in without the role brings the token back:", err)
	}
	db.SignedInAs(t.Context(), kim, "admin")
	expect("after the next sign-in as an administrator", "")
}

func TestTokenMakerDays(t *testing.T) {
	const signedIn, made = "2027-03-01T10:00:00.000Z", "2027-01-01T10:00:00.000Z"
	for days, want := range map[string]string{"": "2027-05-30", "1": "2027-03-02", "730": "2029-02-28"} {
		c, err := ReadConfig(environment(entraEnv("TOKEN_MAKER_DAYS", days)))
		if err != nil {
			t.Fatal(err)
		}
		if got := c.Suspends(signedIn, made).Format(time.DateOnly); got != want {
			t.Errorf("%q days after 1 March: %s, want %s", days, got, want)
		}
	}
	c := &Config{TokenMakerDays: 10}
	if got := c.Suspends("", made).Format(time.DateOnly); got != "2027-01-11" {
		t.Error("without a sign-in it counts from when the token was made:", got)
	}
	if !c.Suspends("yesterday", made).IsZero() {
		t.Error("a sign-in that cannot be read counts")
	}
	for _, wrong := range []string{"0", "731", "-1", "1.5", "many"} {
		if _, err := ReadConfig(environment(entraEnv("TOKEN_MAKER_DAYS", wrong))); err == nil || !strings.Contains(err.Error(), "TOKEN_MAKER_DAYS must") {
			t.Errorf("%s: %v", wrong, err)
		}
	}
}

// Without single sign-on nobody can sign in as the maker of such a token any more.
func TestTokensOfSwitchedOffSingleSignOn(t *testing.T) {
	p, db := entra(t), newMemory()
	key, token := NewToken("grafana", "Kim", time.Hour)
	token.Actor = "oid-kim"
	db.write(db.tokens, token.Hash, token)
	for want, a := range map[int]*Auth{200: start(t, entraEnv("AUTH", "oidc,local"), db, p.client), 401: start(t, localOnly, db, nil)} {
		got := (&browser{auth: a, header: map[string]string{"Authorization": "Bearer " + key}}).get("/api/summary")
		if got.code() != want || want == 401 && !strings.Contains(got.err.Error(), "single sign-on is switched off") {
			t.Error(got.code(), want, got.err)
		}
	}
}
