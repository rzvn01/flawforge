package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Strangers who guess the password of an account keep other strangers out, and its owner comes in from a known browser or
// is let in by another administrator. The first administrator has neither before the first sign-in. So the log has an
// address that makes a browser known. It signs nobody in: the password is needed all the same, with the usual pauses. It
// holds as long as strangers are kept out, an hour at most, and the next time there is another one. It can be opened more
// than once, because programs that look at links would use it up.

const firstMark = "first" // in front of such a code, which otherwise looks like the secret of a browser

// firstCode is the code of an account that somebody chose a password for in the settings and that nobody has signed in to,
// while strangers are kept from it, and empty for every other one. It follows from what is stored, so all replicas know it.
func (u *Account) firstCode(now time.Time) string {
	if u == nil || !u.MustChange || u.Temporary || u.Disabled || u.LastLogin != "" || !u.Locked(now) {
		return ""
	}
	sum := sha256.Sum256([]byte("first sign-in\n" + u.Username + "\n" + u.LockedUntil + "\n" + u.Hash))
	return firstMark + base64.RawURLEncoding.EncodeToString(sum[:])[:43-len(firstMark)]
}

// tellTheWayIn writes the address into the log, for whoever runs FlawForge.
func (a *Auth) tellTheWayIn(u *Account) {
	if code := u.firstCode(a.now()); code != "" {
		slog.Warn("To sign in as the first administrator now, open this address in your browser and use the password from the settings. Somebody guesses that password, so only known browsers are let in, and the address makes yours known. It holds until the time in \"until\".",
			"username", u.Username, "address", a.origin+"/login?"+url.Values{"user": {u.Username}, "first": {code}}.Encode(), "until", u.LockedUntil)
	}
}

// first makes the browser known that comes with the address from the log.
func (v *visit) first() error {
	q := v.r.URL.Query()
	if name := q.Get("user"); ValidUsername(name) {
		u, err := v.db.User(v.ctx, name)
		if err != nil {
			return err
		}
		if code := u.firstCode(v.now()); code != "" && subtle.ConstantTimeCompare([]byte(code), []byte(q.Get("first"))) == 1 {
			v.rememberAs(code, time.Hour)
		}
	}
	return v.location("/", http.StatusFound)
}

func (v *visit) rememberAs(browser string, length time.Duration) {
	http.SetCookie(v.w, &http.Cookie{Name: browserCookie, Value: browser, Path: "/", MaxAge: int(length.Seconds()), Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

// ofFirst tells whether the secret of a browser is such a code. Others can read the log, so after the sign-in the browser
// gets one of its own.
func ofFirst(browser string) bool { return strings.HasPrefix(browser, firstMark) }
