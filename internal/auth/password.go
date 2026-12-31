package auth

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/scrypt"
)

const (
	minPassword = 12
	maxPassword = 200
)

// The cost of a new hash. The parameters are part of the stored value, so they can change later.
const costR, costP, keyLength = 8, 1, 32

var (
	costN     = 32768 // tests use less
	scryptKey = scrypt.Key
)

// A hash takes 32 MB, so only a few are computed at once: many sign-ins together must not fill the memory.
var hashing = make(chan struct{}, 4)

// derive fails only when the request ends while it waits for its turn, or for a wrong cost.
func derive(ctx context.Context, password string, salt []byte, n, r, p, length int) ([]byte, error) {
	select {
	case hashing <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-hashing }()
	return scryptKey([]byte(password), salt, n, r, p, length)
}

// HashPassword returns the stored form of a password: scrypt$N$r$p$salt$key.
func HashPassword(ctx context.Context, password string) (string, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := derive(ctx, password, salt, costN, costR, costP, keyLength)
	if err != nil {
		return "", err
	}
	text := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("scrypt$%d$%d$%d$%s$%s", costN, costR, costP, text(salt), text(key)), nil
}

// VerifyPassword compares a password with its stored form. An error means that the password was not checked.
func VerifyPassword(ctx context.Context, password, stored string) (bool, error) {
	parts := strings.Split(stored, "$")
	if len(parts) != 6 || parts[0] != "scrypt" {
		return false, nil
	}
	var cost [3]int
	for i := range cost {
		v, err := strconv.Atoi(parts[i+1])
		if err != nil || v < 1 || v > 1<<16 {
			return false, nil
		}
		cost[i] = v
	}
	salt, err := base64.StdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, nil
	}
	// An empty key would match every password.
	key, err := base64.StdEncoding.DecodeString(parts[5])
	if err != nil || len(key) < 16 || cost[0]&(cost[0]-1) != 0 || cost[0] == 1 || 128*cost[0]*cost[1]*cost[2] > 64<<20 {
		return false, nil
	}
	actual, err := derive(ctx, password, salt, cost[0], cost[1], cost[2], len(key))
	return err == nil && subtle.ConstantTimeCompare(actual, key) == 1, err
}

// PasswordProblem says why a password cannot be used, or nothing.
func PasswordProblem(password, username string) string {
	switch n := textLength(password); {
	case n < minPassword:
		return "Use at least " + strconv.Itoa(minPassword) + " characters"
	case n > maxPassword:
		return "Use at most " + strconv.Itoa(maxPassword) + " characters"
	case username != "" && strings.Contains(strings.ToLower(password), strings.ToLower(username)):
		return "Do not use your user name in the password"
	}
	if first := string([]rune(password)[0]); strings.ReplaceAll(password, first, "") == "" {
		return "Do not repeat one character"
	}
	return ""
}

// textLength counts characters as browsers do, so that the limit of an input field is the limit here.
func textLength(s string) int { return len(utf16.Encode([]rune(s))) }

// TemporaryPassword is for an account that an administrator creates or resets.
func TemporaryPassword() string { return random(12) }

func random(size int) string {
	b := make([]byte, size)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

var usernames = regexp.MustCompile(`^[a-z0-9._@-]{1,64}$`)

// ValidUsername wants the name in lower case.
func ValidUsername(name string) bool { return usernames.MatchString(name) }

func username(typed string) string { return strings.ToLower(strings.TrimSpace(typed)) }

// checkPassword returns the account when the password is right and the account may be used, otherwise nil. Who hangs up
// while waiting is not checked; from the check on, hanging up must not save a wrong guess from being counted.
func (a *Auth) checkPassword(ctx context.Context, name, password string, from sender) (*Account, error) {
	// The guesses of one sender for a name take turns, so that they cannot all read the same number of failures. Whose turn
	// it is does not depend on the account, or the time would tell whether there is one, and nobody waits for the guesses of
	// others.
	unlock, err := a.accounts.lock(ctx, name+"\n"+from.address)
	if err != nil {
		return nil, err
	}
	defer unlock()
	var u *Account
	if ValidUsername(name) {
		if u, err = a.db.User(ctx, name); err != nil {
			return nil, err
		}
	}
	refused := u != nil && u.refuses(from, a.now())
	usable, stored := u != nil && !u.Disabled && !refused, a.dummy
	if usable {
		stored = u.Hash
	}
	// Without a usable account this spends the same time.
	right, err := VerifyPassword(ctx, password, stored)
	if err != nil {
		return nil, err
	}
	ctx = context.WithoutCancel(ctx)
	if usable && right {
		// Nil when an administrator disabled, deleted or reset the account while the password was checked.
		saved, err := a.db.ChangeUser(ctx, name, func(now *Account) bool {
			// Other senders can have used up the tries of all strangers while this password was checked.
			if now.Hash != u.Hash || now.Disabled || now.refuses(from, a.now()) {
				return false
			}
			now.succeed(from, a.now())
			now.LastLogin = timestamp(a.now())
			return true
		})
		if err != nil || saved != nil {
			return saved, err
		}
	}
	if u == nil || refused || right {
		switch {
		case u == nil:
			a.Counts.Refused[UnknownAccount].Add(1) // and no line: what was typed can be a password
		case refused:
			a.refused(Waiting, "Sign-in refused: this sender has to wait after wrong passwords", u, from)
		default:
			a.refused(ChangedMeanwhile, "Sign-in refused: the account was changed or locked while its password was checked", u, from)
		}
		// The write that counts a wrong password for others, always to the same row.
		_, err := a.db.User(ctx, "nobody")
		return nil, cmp.Or(err, a.db.SaveSession(ctx, "nobody", struct{}{}, time.Minute))
	}
	return nil, a.wrongPassword(ctx, name, from)
}

func (a *Auth) wrongPassword(ctx context.Context, name string, from sender) error {
	before, pause := "", time.Duration(0)
	u, err := a.db.ChangeUser(ctx, name, func(now *Account) bool {
		before = now.LockedUntil
		now.fail(from, a.now())
		pause = now.Tries[len(now.Tries)-1].pause() // the latest is the last
		return true
	})
	if err != nil || u == nil {
		return err
	}
	var details []any
	if pause > 0 {
		details = []any{"pause", pause.String()}
	}
	if u.Disabled {
		a.refused(DisabledAccount, "Sign-in refused: the account is disabled", u, from, details...)
	} else {
		a.refused(WrongPassword, "Wrong password", u, from, details...)
	}
	if u.LockedUntil != before && u.shutsOut(a.now()) {
		a.Counts.Locks.Add(1)
		slog.Warn("Account locked after wrong passwords: only known browsers and addresses can sign in", append(from.inLog(), "actor", u.actor(), "until", u.LockedUntil)...)
		a.tellTheWayIn(u)
	}
	return nil
}

// ChangePassword changes the password of a signed-in user. Wrong current passwords are counted for each session,
// so a borrowed one cannot be used to guess the password, nor to keep the owner from changing it. Every session of the account ends, this one too.
func (a *Auth) ChangePassword(ctx context.Context, who *User, current, next string) error {
	name, own := who.Username, sender{browser: mark("session", who.session)}
	unlock, err := a.accounts.lock(ctx, name)
	if err != nil {
		return err
	}
	defer unlock()
	u, err := a.db.User(ctx, name)
	if err != nil {
		return err
	}
	locked := u != nil && u.refuses(own, a.now())
	right := false
	if locked {
		a.refused(Waiting, "Change of the password refused: this session has to wait after wrong passwords", u, own)
	}
	if u != nil && !locked {
		if right, err = VerifyPassword(ctx, current, u.Hash); err != nil {
			return err
		}
	}
	if !right {
		if u != nil && !locked {
			if err := a.wrongPassword(context.WithoutCancel(ctx), name, own); err != nil {
				return err
			}
		}
		return invalid("The current password is wrong, or there were too many attempts. Wait 15 minutes.")
	}
	if problem := PasswordProblem(next, name); problem != "" {
		return invalid(problem)
	}
	if next == current {
		return invalid("Choose a password different from the current one")
	}
	hash, err := HashPassword(ctx, next)
	if err != nil {
		return err
	}
	saved, err := a.db.ChangeUser(ctx, name, func(now *Account) bool {
		if now.Hash != u.Hash || now.Disabled {
			return false
		}
		now.Hash, now.MustChange, now.Changed = hash, false, timestamp(a.now())
		now.Tries = slices.DeleteFunc(slices.Clone(now.Tries), func(t Try) bool { return strings.HasPrefix(t.From, own.browser[:1]) })
		now.Temporary = false
		return true
	})
	if err == nil && saved == nil {
		return &Error{http.StatusConflict, "Your account was changed meanwhile. Sign in again."}
	}
	return err
}
