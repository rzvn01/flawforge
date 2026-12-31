package auth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Two replicas share the database.
func replicas(t *testing.T, more ...string) (*memory, func(time.Duration), []*Auth) {
	db, at := newMemory(), time.Duration(0)
	list := []*Auth{start(t, with(localOnly, more...), db, nil), start(t, with(localOnly, more...), db, nil)}
	for _, a := range list {
		a.now = func() time.Time { return time.Now().Add(at) }
	}
	return db, func(d time.Duration) { at += d }, list
}

func from(a *Auth, address string) *browser { return &browser{auth: a, address: address} }

// Whoever knows a user name must not be able to keep its owner out, and guessing has to stay slow.
func TestGuessingKeepsOnlyTheGuesserOut(t *testing.T) {
	_, wait, on := replicas(t)
	for i := range freeTries {
		if got := from(on[i%2], "10.0.0.1").login("admin", "wrong password"); got.code() != 401 {
			t.Fatal(got.code())
		}
	}
	for _, a := range on {
		if from(a, "10.0.0.1").login("admin", firstPassword).code() != 401 {
			t.Error("ten wrong passwords cost nothing, or the replicas count apart")
		}
	}
	if from(on[0], "10.0.0.2").login("admin", firstPassword).code() != 302 {
		t.Error("the owner is kept out at another address")
	}
	// After the pause there is one more try, and then a longer pause.
	wait(16 * time.Minute)
	from(on[0], "10.0.0.1").login("admin", "wrong password")
	wait(16 * time.Minute)
	if from(on[1], "10.0.0.1").login("admin", firstPassword).code() != 401 {
		t.Error("the pause does not grow")
	}
	wait(15 * time.Minute)
	if from(on[1], "10.0.0.1").login("admin", firstPassword).code() != 302 {
		t.Error("the pause does not end")
	}
}

func TestManyAddresses(t *testing.T) {
	db, wait, on := replicas(t)
	owner, elsewhere := from(on[0], "192.0.2.1"), from(on[0], "192.0.2.2")
	if owner.login("admin", firstPassword).code() != 302 {
		t.Fatal("no sign-in")
	}
	guess := func(n, net int) (checked int) {
		for i := range n {
			before := db.users["admin"]
			from(on[i%2], fmt.Sprintf("10.%d.%d.%d", net, i/250, i%250)).login("admin", fmt.Sprint("wrong password ", i))
			if db.users["admin"] != before {
				checked++
			}
		}
		return
	}
	if n := guess(300, 1); n != strangers {
		t.Errorf("%d of 300 passwords were tried in an hour", n)
	}
	if elsewhere.login("admin", firstPassword).code() != 401 {
		t.Error("there is no limit for strangers together")
	}
	// The browser that the owner used before, at an address that nobody knows, and the address without the browser.
	owner.address = "198.51.100.7"
	if owner.login("admin", firstPassword).code() != 302 {
		t.Error("a known browser is kept out")
	}
	if from(on[1], "192.0.2.1").login("admin", firstPassword).code() != 302 {
		t.Error("a known address is kept out")
	}
	if elsewhere.login("admin", firstPassword).code() != 401 {
		t.Error("the sign-in of the owner lets strangers go on")
	}
	wait(61 * time.Minute)
	if elsewhere.login("admin", firstPassword).code() != 302 {
		t.Error("the limit does not end")
	}
	for i := range 24 {
		wait(61 * time.Minute)
		guess(60, i+2)
	}
	if u := account(db, "admin"); len(u.Tries) > mostTries || len(db.users["admin"]) > 12000 {
		t.Errorf("%d senders, %d bytes", len(u.Tries), len(db.users["admin"]))
	}
	day := 24 * strangers
	if day > 24*60/15*10 {
		t.Errorf("%d guesses a day are more than before", day)
	}
}

// With a proxy in front that is not configured, everybody has the same address.
func TestBehindOneAddress(t *testing.T) {
	db, _, on := replicas(t)
	owner := from(on[0], "10.0.0.1")
	owner.login("admin", firstPassword)
	for i := range 3 * maxAttempts {
		from(on[0], "10.0.0.1").login([]string{"admin", "nobody"}[i%2], "wrong password")
	}
	if got := from(on[0], "10.0.0.1").login("admin", firstPassword); got.code() != 429 {
		t.Error("no limit for the address:", got.code())
	}
	if owner.login("admin", firstPassword).code() != 302 {
		t.Error("a known browser is kept out")
	}
	// It is known for this account only, and has a limit of its own.
	if owner.login("nobody", "wrong password").code() != 429 {
		t.Error("the browser is known for other names")
	}
	for range freeTries {
		owner.login("admin", "wrong password")
	}
	if owner.login("admin", firstPassword).code() != 429 { // and then it costs no hash any more
		t.Error("a known browser may guess without end")
	}
	change(db, "admin", func(u *Account) { u.Tries, u.Disabled = nil, true })
	if owner.login("admin", "wrong password").code() != 429 {
		t.Error("the browser of an account that is off goes past the limit")
	}
}

// With two wrong passwords from each of a hundred addresses, the list of an account is full. Whoever comes then has to be
// counted all the same.
func TestAFullListCountsNewSenders(t *testing.T) {
	db, _, on := replicas(t)
	fill := func(u *Account) {
		u.Tries = nil
		for i := range mostTries {
			u.Tries = append(u.Tries, Try{From: mark("address", fmt.Sprint("10.1.0.", i)), N: 2, At: timestamp(time.Now())})
		}
	}
	change(db, "admin", fill)
	who := &User{Username: "admin", session: "borrowed"}
	for range freeTries {
		on[0].ChangePassword(t.Context(), who, "a wrong password", "a brand new passphrase")
	}
	if on[0].ChangePassword(t.Context(), who, firstPassword, "a brand new passphrase") == nil {
		t.Error("a borrowed session may guess without end")
	}
	// Strangers cannot push it out either.
	for i := range 30 {
		from(on[0], fmt.Sprint("10.2.0.", i)).login("admin", "wrong password")
	}
	if u := account(db, "admin"); len(u.Tries) != mostTries || !slices.ContainsFunc(u.Tries, func(x Try) bool { return x.From == mark("session", "borrowed") && x.N >= freeTries }) {
		t.Errorf("%d senders", len(u.Tries))
	}
}

// Somebody has just installed FlawForge, and strangers guess before the first sign-in.
func TestTheFirstAdministratorComesIn(t *testing.T) {
	var log bytes.Buffer
	before := slog.Default()
	defer slog.SetDefault(before)
	slog.SetDefault(slog.New(slog.NewJSONHandler(&log, nil)))
	db, wait, on := replicas(t)
	for i := range strangers {
		from(on[i%2], fmt.Sprint("10.3.0.", i)).login("admin", "wrong password")
	}
	owner := from(on[0], "192.0.2.1")
	if owner.login("admin", firstPassword).code() != 401 {
		t.Fatal("strangers are not kept out")
	}
	found := ""
	for text := range strings.Lines(log.String()) {
		var line struct{ Msg, Username, Address string }
		if json.Unmarshal([]byte(text), &line); line.Address != "" {
			found += line.Address
		}
	}
	way, ok := strings.CutPrefix(found, origin)
	if !ok || strings.Contains(way, "https://") || strings.Contains(log.String(), firstPassword) {
		t.Fatalf("the log has to say it once: %q", found)
	}
	// Not with something else, and not without the password.
	other := from(on[1], "192.0.2.3")
	if other.get(strings.Replace(way, "first=first", "first=firsT", 1)); other.known != "" {
		t.Error("known with a wrong code")
	}
	if got := owner.get(way); got.code() != 302 || got.location() != "/" || got.user != nil || owner.known == "" {
		t.Fatal(got.code(), got.location())
	}
	// The other replica knows it too, but only as long as strangers are kept out. The next time it is another one.
	owner.auth = on[1]
	saved := db.users["admin"]
	wait(61 * time.Minute)
	if late := from(on[1], "192.0.2.4"); late.get(way).code() != 302 || late.known != "" {
		t.Error("the address holds for ever")
	}
	change(db, "admin", func(u *Account) { u.LockedUntil = timestamp(time.Now().Add(2 * time.Hour)) })
	if u := account(db, "admin"); u.firstCode(time.Now()) == "" || strings.Contains(way, u.firstCode(time.Now())) {
		t.Error("the next address is the same")
	}
	wait(-61 * time.Minute)
	db.users["admin"] = saved
	if owner.login("admin", "wrong password").code() != 401 || owner.login("admin", firstPassword).code() != 302 {
		t.Error("the first administrator is kept out")
	}
	// The code is worth nothing after that, and the browser has a secret of its own.
	if strings.Contains(way, owner.known) {
		t.Error("the browser keeps the code from the log")
	}
	if other.get(way); other.known != "" || other.login("admin", firstPassword).code() == 302 {
		t.Error("the address works after the first sign-in")
	}
	if u := account(db, "admin"); !u.knows(mark("browser", owner.known), time.Now()) || u.firstCode(time.Now()) != "" {
		t.Errorf("%+v", u)
	}
	// A restart says it again, and other accounts have no such way.
	log.Reset()
	change(db, "admin", func(u *Account) { u.LastLogin, u.LockedUntil = "", timestamp(time.Now().Add(time.Hour)) })
	start(t, localOnly, db, nil)
	if !strings.Contains(log.String(), "/login?first=") {
		t.Error("not said after a restart:", log.String())
	}
	until := timestamp(time.Now().Add(time.Hour))
	for _, u := range []*Account{nil, {Username: "a", Hash: "x", LockedUntil: until}, {Username: "a", Hash: "x", MustChange: true}, {Username: "a", Hash: "x", MustChange: true, LockedUntil: until, Temporary: true}, {Username: "a", Hash: "x", MustChange: true, LockedUntil: until, LastLogin: "2026"}, {Username: "a", Hash: "x", MustChange: true, LockedUntil: until, Disabled: true}} {
		if u.firstCode(time.Now()) != "" {
			t.Errorf("%+v has a code", u)
		}
	}
}

func TestWhatIsKept(t *testing.T) {
	db, _, on := replicas(t)
	for i := range 15 {
		from(on[0], fmt.Sprint("10.0.0.", i)).login("admin", firstPassword)
	}
	u := account(db, "admin")
	if len(u.Known) != 2*mostPlaces || u.Failed != 0 || len(u.Tries) != 0 {
		t.Errorf("%+v", u)
	}
	if text := db.users["admin"]; strings.Contains(text, "10.0.0.") {
		t.Error("addresses are readable in the database")
	}
	b := from(on[0], "10.9.9.9")
	got := b.login("admin", firstPassword)
	cookie := got.Result().Cookies()[1]
	if cookie.Name != browserCookie || !cookie.HttpOnly || !cookie.Secure || strings.Contains(db.users["admin"], cookie.Value) {
		t.Errorf("%+v", cookie)
	}
	// The cookie alone signs nobody in.
	if (&browser{auth: on[0], header: map[string]string{"Cookie": browserCookie + "=" + cookie.Value}}).get("/api/summary").user != nil {
		t.Error("signed in without a password")
	}
}

// The answer to a wrong password takes one write to the database, whether there is such an account or not.
func TestUnknownNamesCostTheSame(t *testing.T) {
	db, _, on := replicas(t)
	for _, name := range []string{"nobody", "Not A Name"} {
		before := db.sessionWrites
		from(on[0], "10.0.0.1").login(name, "wrong password")
		if db.sessionWrites != before+1 {
			t.Errorf("%s: %d writes", name, db.sessionWrites-before)
		}
	}
	if len(db.sessions) != 1 {
		t.Errorf("%d rows for names that do not exist", len(db.sessions))
	}
}

// The owner of a new password that FlawForge made has no known browser yet.
func TestTemporaryPasswordWhileStrangersGuess(t *testing.T) {
	db, _, on := replicas(t)
	change(db, "admin", func(u *Account) { u.Temporary, u.LockedUntil = true, timestamp(time.Now().Add(time.Hour)) })
	if from(on[0], "192.0.2.9").login("admin", firstPassword).code() != 302 {
		t.Error("the owner is kept out")
	}
	if err := on[0].ChangePassword(t.Context(), &User{Username: "admin"}, firstPassword, "a brand new passphrase"); err != nil || account(db, "admin").Temporary {
		t.Error(err, "the password counts as made here")
	}
	change(db, "admin", func(u *Account) {
		u.LockedUntil = timestamp(time.Now().Add(time.Hour))
	})
	if from(on[0], "192.0.2.10").login("admin", "a brand new passphrase").code() == 302 {
		t.Error("strangers can go on guessing")
	}
}

// Tokens of accounts that nobody can use any more end with them.
func TestTokensOfSwitchedOffAccounts(t *testing.T) {
	db := newMemory()
	start(t, localOnly, db, nil)
	key, token := NewToken("grafana", "Ana", time.Hour)
	token.Actor = "local:admin"
	db.write(db.tokens, token.Hash, token)
	p := newIDP(t, "https://id.example.org")
	for want, a := range map[int]*Auth{200: start(t, localOnly, db, nil), 401: start(t, p.env(), db, p.client)} {
		if got := (&browser{auth: a, header: map[string]string{"Authorization": "Bearer " + key}}).get("/api/summary"); got.code() != want {
			t.Error(got.code(), want)
		}
	}
}

// Guesses that are refused anyway still take their time, and the owner in a known browser does not wait for them.
func TestRefusedGuessesDoNotHoldTheOwnerUp(t *testing.T) {
	db, _, on := replicas(t)
	owner := from(on[0], "192.0.2.1")
	if owner.login("admin", firstPassword).code() != 302 {
		t.Fatal("no sign-in")
	}
	change(db, "admin", func(u *Account) { u.LockedUntil = timestamp(time.Now().Add(time.Hour)) })
	before, open := scryptKey, make(chan struct{})
	var guesses sync.WaitGroup
	var hashing atomic.Int32
	t.Cleanup(func() { scryptKey = before })
	scryptKey = func(password, salt []byte, n, r, p, length int) ([]byte, error) {
		if string(password) == "a wrong guess" {
			hashing.Add(1)
			<-open
		}
		return before(password, salt, n, r, p, length)
	}
	for i := range 3 { // one place is left for a hash
		guesses.Go(func() { from(on[0], fmt.Sprintf("2001:db8:%d::1", i)).login("admin", "a wrong guess") })
	}
	waitFor(t, "a guess is checked", func() bool { return hashing.Load() > 0 })
	done := make(chan int, 1)
	go func() { done <- owner.login("admin", firstPassword).code() }()
	select {
	case code := <-done:
		if code != 302 {
			t.Error("the owner is refused:", code)
		}
	case <-time.After(3 * time.Second):
		t.Error("the owner waits for the guesses of others")
	}
	close(open)
	guesses.Wait()
	if hashing.Load() != 3 {
		t.Error("a refused guess is answered without its hash:", hashing.Load())
	}
}

// Which guesses wait for each other does not depend on whether there is such an account, whoever has to wait already and
// whoever comes first.
func TestUnknownNamesWaitTheSame(t *testing.T) {
	const one, two = "10.8.0.1", "10.8.0.2"
	type guess struct{ prefix, address string }
	for what, c := range map[string]struct {
		before  int // wrong passwords of the first sender
		guesses []guess
		at      int // checked at the same time
	}{
		"one sender":                         {0, []guess{{"", one}, {"", one}, {"", one}}, 1},
		"one that has to wait":               {freeTries, []guess{{"", one}, {"", one}, {"", one}}, 1},
		"two senders":                        {0, []guess{{"", one}, {"", two}}, 2},
		"one that has to wait, then another": {freeTries, []guess{{"", one}, {"", two}}, 2},
		"another, then one that has to wait": {freeTries, []guess{{"", two}, {"", one}}, 2},
		"a name with a line break":           {freeTries, []guess{{"", one}, {"refused\n", one}}, 2},
	} {
		for _, name := range []string{"admin", "nobody-here"} {
			t.Run(what+", "+name, func(t *testing.T) {
				a := start(t, localOnly, newMemory(), nil)
				try := func(g guess) { (&browser{auth: a, address: g.address}).login(g.prefix+name, "wrong password") }
				for range c.before {
					try(guess{"", one})
				}
				runs, most, open := countHashes(t)
				waiting := func() (n int) {
					a.accounts.mu.Lock()
					defer a.accounts.mu.Unlock()
					for _, l := range a.accounts.byName {
						n += l.users - 1
					}
					return
				}
				var all sync.WaitGroup
				for i, g := range c.guesses {
					all.Go(func() { try(g) })
					waitFor(t, "the guess is checked, or waits", func() bool { return int(runs.Load())+waiting() == i+1 })
				}
				if n := int(runs.Load()); n != c.at {
					t.Errorf("%d at once, expected %d", n, c.at)
				}
				close(open)
				all.Wait()
				if int(runs.Load()) != len(c.guesses) || int(most.Load()) != c.at {
					t.Errorf("%d checked, %d at once", runs.Load(), most.Load())
				}
			})
		}
	}
}

// The tries of strangers can be used up while the right password is checked. Then it does not count.
func TestTriesUsedUpDuringTheCheck(t *testing.T) {
	db := newMemory()
	a := start(t, localOnly, db, nil)
	before := scryptKey
	t.Cleanup(func() { scryptKey = before })
	scryptKey = func(password, salt []byte, n, r, p, length int) ([]byte, error) {
		change(db, "admin", func(u *Account) { u.LockedUntil = timestamp(time.Now().Add(time.Hour)) })
		return before(password, salt, n, r, p, length)
	}
	writes := db.sessionWrites
	if (&browser{auth: a, address: "10.8.0.1"}).login("admin", firstPassword).code() == 302 || account(db, "admin").LastLogin != "" {
		t.Error("signed in after the last try")
	}
	if n := db.sessionWrites - writes; n != 1 {
		t.Errorf("%d writes, a wrong password takes one", n)
	}
}
