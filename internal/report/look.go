package report

import (
	"slices"
	"strconv"
)

// Look is what a network scanner says about how well it looked at a host. The zero value means that nobody knows.
type Look struct {
	Host     string // "answered", "silent" when it was not reached, or "" when the file does not say
	Finished string // "yes", "no", or ""; the reason is in Report.Partial
	// What the scanner says it could do on the host: "local checks", "smb", "ssh". Sorted.
	Rights      []string
	RightsKnown bool
	Limited     string // the scanner says that the account may do less than it needs; for people
	// What tells one machine from another: "mac:…", "ssh:…", "cert:…", "bios:…", "agent:…", "name:…", "os:…". Sorted.
	Machine []string
	// The version of the checks, which sorts as text: "202203221555". An older one did not look for everything.
	Feed string
	// The ports that answered, such as "443/tcp". Sorted.
	Ports []string
}

const mostPorts = 1000

// port notes one that answered.
func (l *Look) port(number, protocol string) {
	if n, err := strconv.Atoi(number); err == nil && n > 0 && n < 1<<16 && len(l.Ports) < mostPorts {
		if p := strconv.Itoa(n) + "/" + protocol; (protocol == "tcp" || protocol == "udp") && !slices.Contains(l.Ports, p) {
			l.Ports = append(l.Ports, p)
		}
	}
}

// with is what two parts of a report say together: no more than the weaker one.
//
// What limited them, which machine they saw and which ports are left out here: that grows with every report.
func (l Look) with(o Look) Look {
	weaker := func(a, b, good, bad string) string {
		switch {
		case a == bad || b == bad:
			return bad
		case a == good && b == good:
			return good
		}
		return ""
	}
	out := Look{Host: weaker(l.Host, o.Host, "answered", "silent"), Finished: weaker(l.Finished, o.Finished, "yes", "no"), RightsKnown: l.RightsKnown && o.RightsKnown, Feed: min(l.Feed, o.Feed)}
	for _, right := range l.Rights {
		if slices.Contains(o.Rights, right) {
			out.Rights = append(out.Rights, right)
		}
	}
	return out // see joined for the rest
}
