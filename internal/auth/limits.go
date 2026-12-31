package auth

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	maxAttempts = 20 // of one address
	attemptSpan = 10 * time.Minute
	maxTable    = 100000 // addresses in memory
	maxAddress  = 64     // characters; the longest IPv6 address has 45
)

// locks lets checks that belong together run one after another in this process: those of one sender for one account, and
// those of one account that change its password. Parallel guesses could otherwise all read the same number of failures
// before one of them writes it back.
type locks struct {
	mu     sync.Mutex
	byName map[string]*nameLock
}

type nameLock struct {
	turn  chan struct{} // holds one value while somebody has the lock
	users int
}

// lock fails when the request ends while it waits.
func (l *locks) lock(ctx context.Context, name string) (unlock func(), err error) {
	l.mu.Lock()
	if l.byName == nil {
		l.byName = map[string]*nameLock{}
	}
	n := l.byName[name]
	if n == nil {
		n = &nameLock{turn: make(chan struct{}, 1)}
		l.byName[name] = n
	}
	n.users++
	l.mu.Unlock()
	leave := func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if n.users--; n.users == 0 {
			delete(l.byName, name)
		}
	}
	select {
	case n.turn <- struct{}{}:
		return func() { <-n.turn; leave() }, nil
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
}

// limiter counts failed sign-ins per client address, on top of the lock of the account in the database.
type limiter struct {
	mu        sync.Mutex
	byAddress map[string]*attempts
}

type attempts struct {
	n     int
	until time.Time
	told  bool // that it is used up
}

// start counts an attempt before it is checked, so that parallel requests cannot all pass the limit.
func (l *limiter) start(address string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.byAddress == nil {
		l.byAddress = map[string]*attempts{}
	}
	a := l.byAddress[address]
	if a == nil || !a.until.After(now) {
		a = &attempts{until: now.Add(attemptSpan)}
		l.byAddress[address] = a
	}
	if a.n >= maxAttempts {
		return false
	}
	a.n++
	// Many addresses with a few failures each must not wipe the addresses that are blocked now.
	if len(l.byAddress) > 10000 {
		for k, a := range l.byAddress {
			if a.n < maxAttempts || !a.until.After(now) {
				delete(l.byAddress, k)
			}
		}
	}
	if len(l.byAddress) > maxTable {
		clear(l.byAddress)
	}
	return true
}

// refuse says until when an address has to wait, and whether it is refused for the first time in this span.
func (l *limiter) refuse(address string) (until time.Time, first bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.byAddress[address]
	if a == nil || a.told {
		return time.Time{}, false
	}
	a.told = true
	return a.until, true
}

// forgive gives back the attempt of a successful sign-in.
func (l *limiter) forgive(address string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if a := l.byAddress[address]; a != nil && a.n > 0 {
		a.n--
	}
}

// clientAddress is the address of the browser. Each proxy in front appends the address it saw, so the browser is that
// many entries from the right; entries further left are whatever the client sent.
func (c *Config) clientAddress(r *http.Request) string { return ClientAddress(r, c.proxies) }

// ClientAddress is the address of the browser behind a number of proxies.
func ClientAddress(r *http.Request, proxies int) string {
	if proxies > 0 {
		var chain []string
		for part := range strings.SplitSeq(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",") {
			if part = strings.TrimSpace(part); part != "" {
				chain = append(chain, part)
			}
		}
		if len(chain) >= proxies {
			// With fewer proxies than configured this is what the client sent, so it can be long.
			address := chain[len(chain)-proxies]
			address = strings.Clone(address[:min(len(address), maxAddress)])
			if Sender(address) != "" { // ":80" names nobody
				return address
			}
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// Sender is what the limit counts for an address. Some proxies add the port of the connection, which is another one each
// time. Everybody with IPv6 has at least a /64 network and can take any address in it, so the network counts there.
func Sender(address string) string {
	if host, _, err := net.SplitHostPort(address); err == nil {
		address = host
	}
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return address
	}
	if ip = ip.Unmap().WithZone(""); ip.Is6() {
		network, _ := ip.Prefix(64)
		return network.String()
	}
	return ip.String()
}
