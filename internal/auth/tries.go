package auth

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Wrong passwords are counted for each sender and account, in the account itself, so that all replicas see them. Who
// guesses keeps only that sender out. All strangers together have a limit as well, because an attacker can have many
// addresses; it does not hold for a browser or an address from which somebody signed in to the account before.
const (
	freeTries    = 10 // of one sender, then a pause that doubles with each further one
	firstPause   = 15 * time.Minute
	longestPause = 24 * time.Hour
	strangers    = 40 // wrong passwords of all unknown senders in an hour, then they wait for an hour
	strangerSpan = time.Hour
	mostTries    = 100 // senders in an account
	mostPlaces   = 10  // browsers and as many addresses
	knownFor     = 180 * 24 * time.Hour
)

// Try is how often a sender had the wrong password.
type Try struct {
	From string `json:"from"`
	N    int    `json:"n"`
	At   string `json:"at"` // the last one
}

// Place is a browser or an address from which somebody signed in.
type Place struct {
	From string `json:"from"`
	At   string `json:"at"`
}

// sender is where a password comes from, as the hashes that are stored. Either can be empty.
type sender struct {
	browser, address string
	next             string // what the browser is remembered as from now on, when that is something else
	request          string // its ID, for the log
}

func mark(kind, value string) string {
	if value == "" && kind != "session" { // which is not a stranger, whatever it is called
		return ""
	}
	sum := sha256.Sum256([]byte(kind + "\n" + value))
	return kind[:1] + hex.EncodeToString(sum[:8])
}

func (u *Account) knows(from string, now time.Time) bool {
	if from == "" {
		return false
	}
	code := u.firstCode(now)
	return code != "" && from == mark("browser", code) || slices.ContainsFunc(u.Known, func(p Place) bool { return p.From == from && later(p.At, now.Add(-knownFor)) })
}

// counted is what the tries of a sender are counted for, and whether it is a stranger.
func (u *Account) counted(s sender, now time.Time) (from string, stranger bool) {
	if strings.HasPrefix(s.browser, "s") || u.knows(s.browser, now) { // a session, or a browser
		return s.browser, false
	}
	return s.address, !u.knows(s.address, now)
}

func (t Try) pause() time.Duration {
	if t.N < freeTries {
		return 0
	}
	return min(firstPause<<min(t.N-freeTries, 10), longestPause)
}

// refuses tells whether a sender has to wait, even with the right password.
func (u *Account) refuses(s sender, now time.Time) bool {
	from, stranger := u.counted(s, now)
	return stranger && u.shutsOut(now) || slices.ContainsFunc(u.Tries, func(t Try) bool { return t.From == from && later(t.At, now.Add(-t.pause())) })
}

// shutsOut tells whether strangers are kept out. Nobody guesses a password that FlawForge made, and its owner is a stranger
// until the first sign-in.
func (u *Account) shutsOut(now time.Time) bool {
	return u.Locked(now) && !u.Temporary
}

// fail counts a wrong password.
func (u *Account) fail(s sender, now time.Time) {
	from, stranger := u.counted(s, now)
	// A day after its pause a sender begins anew.
	u.Tries = slices.DeleteFunc(slices.Clone(u.Tries), func(t Try) bool { return !later(t.At, now.Add(-t.pause()-24*time.Hour)) })
	next := Try{From: from, N: 1, At: timestamp(now)}
	if i := slices.IndexFunc(u.Tries, func(t Try) bool { return t.From == from }); i >= 0 {
		next.N += u.Tries[i].N
		u.Tries = slices.Delete(u.Tries, i, i+1)
	}
	if u.Tries = append(u.Tries, next); len(u.Tries) > mostTries {
		// Those that wait stay the longest, and so do those that are no strangers, because nothing else counts them. The one
		// of now stays in any case, or it could go on without an end.
		own := func(t Try) int {
			if strings.HasPrefix(t.From, "s") || u.knows(t.From, now) {
				return 1
			}
			return 0
		}
		oldest := slices.MinFunc(u.Tries[:len(u.Tries)-1], func(a, b Try) int {
			return cmp.Or(cmp.Compare(own(a), own(b)), cmp.Compare(min(a.N, freeTries), min(b.N, freeTries)), cmp.Compare(a.At, b.At))
		})
		u.Tries = slices.DeleteFunc(u.Tries, func(t Try) bool { return t == oldest })
	}
	if !stranger {
		return
	}
	if !later(u.FailedSince, now.Add(-strangerSpan)) {
		u.Failed, u.FailedSince = 0, timestamp(now)
	}
	if u.Failed++; u.Failed >= strangers {
		u.Failed, u.FailedSince, u.LockedUntil = 0, "", timestamp(now.Add(strangerSpan))
	}
}

// succeed forgets the wrong passwords of a sender and remembers its browser and address.
func (u *Account) succeed(s sender, now time.Time) {
	from, stranger := u.counted(s, now)
	u.Tries = slices.DeleteFunc(slices.Clone(u.Tries), func(t Try) bool {
		if t.From == from && stranger {
			u.Failed = max(0, u.Failed-t.N)
		}
		return t.From == from
	})
	for _, from := range []string{cmp.Or(s.next, s.browser), s.address} {
		if from == "" {
			continue
		}
		n := 0
		known := []Place{{from, timestamp(now)}}
		for _, p := range u.Known { // the latest first
			if p.From[:1] == from[:1] {
				n++
			}
			if p.From != from && (p.From[:1] != from[:1] || n < mostPlaces) && later(p.At, now.Add(-knownFor)) {
				known = append(known, p)
			}
		}
		u.Known = known
	}
}

const browserCookie = "__Host-flawforge-browser"

var browserID = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// browserOf is the secret with which a browser shows that somebody signed in with it before. It signs nobody in.
func browserOf(r *http.Request) string {
	if c, err := r.Cookie(browserCookie); err == nil && browserID.MatchString(c.Value) {
		return c.Value
	}
	return ""
}
