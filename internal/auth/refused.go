package auth

import (
	"log/slog"
	"sync/atomic"
)

// Reason is why somebody was not signed in to a FlawForge account.
type Reason int

const (
	WrongPassword Reason = iota
	UnknownAccount
	DisabledAccount
	Waiting // after wrong passwords; this one was not checked
	AddressLimit
	ChangedMeanwhile
)

// Reasons are their names in the metrics.
var Reasons = [...]string{"wrong_password", "unknown_account", "disabled_account", "waiting", "address_limit", "changed_meanwhile"}

// Counts are for the metrics, since the start.
type Counts struct {
	Refused [len(Reasons)]atomic.Int64
	Locks   atomic.Int64
}

// refused counts what was refused for an account and writes it into the log. The name is the one of the account and never
// what was typed: people type a password into the field for the name. The address is in no line; with the ID of the request
// it can be found in the log of the proxy.
func (a *Auth) refused(why Reason, msg string, u *Account, from sender, details ...any) {
	a.Counts.Refused[why].Add(1)
	slog.Warn(msg, append(from.inLog(), append([]any{"actor", u.actor()}, details...)...)...)
}

func (s sender) inLog() []any {
	if s.request == "" {
		return nil
	}
	return []any{"reqId", s.request}
}
