package connect

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"

	"github.com/rzvn01/flawforge/internal/hostname"
)

// Allow is where connections that are typed on the page may go. Empty: everywhere except the places that Guard forbids.
type Allow struct {
	hosts    []string // "scanner.example.org" or "*.example.org"
	networks []netip.Prefix
}

// ParseAllow reads a list of hosts and networks with commas between them.
func ParseAllow(text string) (a Allow, err error) {
	for _, x := range strings.Split(text, ",") {
		if x = strings.ToLower(strings.TrimSpace(x)); x == "" {
			continue
		}
		if p, err := netip.ParsePrefix(x); err == nil {
			a.networks = append(a.networks, p.Masked())
			continue
		}
		if ip, err := netip.ParseAddr(x); err == nil {
			a.networks = append(a.networks, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
			continue
		}
		if strings.ContainsAny(x, "/: ") || strings.Contains(strings.TrimPrefix(x, "*."), "*") {
			return a, fmt.Errorf("%q is not a host such as scanner.example.org or *.example.org, nor a network such as 10.20.0.0/16", x)
		}
		a.hosts = append(a.hosts, hostname.ASCII(x))
	}
	return a, nil
}

func (a Allow) host(name string) bool {
	name = strings.TrimSuffix(hostname.ASCII(name), ".")
	return slices.ContainsFunc(a.hosts, func(h string) bool {
		end, any := strings.CutPrefix(h, "*")
		return h == name || any && strings.HasSuffix(name, end)
	})
}

func (a Allow) permits(name string, ip netip.Addr) bool {
	return len(a.hosts)+len(a.networks) == 0 || a.host(name) || slices.ContainsFunc(a.networks, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// Guard keeps an address that somebody typed on the page away from what only this server can reach: itself, and the
// services of a cloud that give out passwords. It looks at the address that is really dialled, because a name can lead
// somewhere else a moment later. Private networks are allowed: the scanners are there.
type Guard struct{ Allow Allow }

type dialled struct{} // the key of the name in a context

var errForbidden = errors.New("the address is forbidden")

// forbidden networks next to loopback, link-local and multicast ones.
var forbidden = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.100.100.200/32"), // the metadata services of clouds that are not link-local
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("fd00:ec2::/32"),
	netip.MustParsePrefix("fd20:ce::/32"),
}

// inside returns the IPv4 address that an IPv6 one stands for.
func inside(ip netip.Addr) netip.Addr {
	ip = ip.Unmap().WithZone("")
	if ip.Is4() {
		return ip
	}
	b := ip.As16()
	switch {
	case netip.MustParsePrefix("64:ff9b::/96").Contains(ip), netip.MustParsePrefix("::/96").Contains(ip) && ip != netip.IPv6Loopback() && ip != netip.IPv6Unspecified():
		return netip.AddrFrom4([4]byte(b[12:]))
	case netip.MustParsePrefix("2002::/16").Contains(ip):
		return netip.AddrFrom4([4]byte(b[2:6]))
	}
	return ip
}

func (g *Guard) check(name string, ip netip.Addr) error {
	real := inside(ip)
	if real.IsLoopback() || real.IsUnspecified() || real.IsLinkLocalUnicast() || real.IsMulticast() || slices.ContainsFunc(forbidden, func(p netip.Prefix) bool { return p.Contains(real) }) {
		return &Problem{Text: "This address leads to FlawForge itself or to a service of its host, where no connection from this page may go.", Do: "Use the address that it has in the network.", Err: errForbidden, Wait: true}
	}
	if !g.Allow.permits(name, real) {
		return &Problem{Text: "The configuration of the server does not allow connections to this address.", Do: "Add the host or its network to CONNECTIONS_ALLOW.", Err: errForbidden, Wait: true}
	}
	return nil
}

// control runs for every address that is dialled, after the name was looked up.
func (g *Guard) control(ctx context.Context, _, address string, _ syscall.RawConn) error {
	at, err := netip.ParseAddrPort(address)
	if err != nil {
		return errForbidden
	}
	name, _ := ctx.Value(dialled{}).(string)
	if host, _, err := net.SplitHostPort(name); err == nil {
		name = host
	}
	return g.check(name, at.Addr())
}

// throughProxy looks at a name that a proxy connects to. When only the proxy can look it up, it is outside.
func (g *Guard) throughProxy(ctx context.Context, name string) error {
	found, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	if err != nil {
		if plain := strings.ToLower(strings.TrimSuffix(name, ".")); plain == "localhost" || strings.HasSuffix(plain, ".localhost") {
			return g.check(name, netip.IPv6Loopback())
		}
		if !(len(g.Allow.hosts)+len(g.Allow.networks) == 0 || g.Allow.host(name)) {
			return g.check(name, netip.MustParseAddr("192.0.2.1"))
		}
		return nil
	}
	for _, ip := range found {
		if err := g.check(name, ip); err != nil {
			return err
		}
	}
	return nil
}
