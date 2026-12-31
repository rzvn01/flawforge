// Package hostname brings the name of a host into one form.
package hostname

import (
	"net/netip"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// ASCII writes a host name in the form the domain name system knows: "müller.example" is "xn--mller-kva.example".
func ASCII(host string) string {
	labels := strings.Split(strings.ReplaceAll(norm.NFKC.String(strings.ToLower(host)), "。", "."), ".")
	for i, label := range labels {
		// A label has 63 characters at most. A longer one stays as it is, so it is no valid name: the work below grows with the
		// square of the length.
		if strings.IndexFunc(label, func(r rune) bool { return r > 127 }) >= 0 && utf8.RuneCountInString(label) <= 63 {
			labels[i] = "xn--" + punycode([]rune(label))
		}
	}
	return strings.Join(labels, ".")
}

// punycode is the encoding of RFC 3492, with the names used there.
func punycode(label []rune) string {
	var out []byte
	for _, r := range label {
		if r < 128 {
			out = append(out, byte(r))
		}
	}
	basic := len(out)
	if basic > 0 {
		out = append(out, '-')
	}
	n, delta, bias := rune(128), 0, 72
	for done := basic; done < len(label); {
		next := rune(0x10ffff)
		for _, r := range label {
			if r >= n {
				next = min(next, r)
			}
		}
		delta += int(next-n) * (done + 1)
		n = next
		for _, r := range label {
			if r < n {
				delta++
			}
			if r != n {
				continue
			}
			q := delta
			for k := 36; ; k += 36 {
				t := min(max(k-bias, 1), 26)
				if q < t {
					break
				}
				out = append(out, digit(t+(q-t)%(36-t)))
				q = (q - t) / (36 - t)
			}
			out = append(out, digit(q))
			if done == basic {
				delta /= 700
			} else {
				delta /= 2
			}
			done++
			delta += delta / done
			for bias = 0; delta > 455; bias += 36 {
				delta /= 35
			}
			bias += 36 * delta / (delta + 38)
			delta = 0
		}
		delta++
		n++
	}
	return string(out)
}

func digit(d int) byte { return "abcdefghijklmnopqrstuvwxyz0123456789"[d] }

// Valid tells whether a host in the form of ASCII can stand in an address: an IP address, or a name that browsers and
// resolvers do not take for one.
func Valid(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	return host != "" && !strings.ContainsFunc(host, func(r rune) bool { return r <= ' ' || r > '~' || strings.ContainsRune("\"#%/:<>?@[\\]^`{|}", r) }) && !number(host)
}

// number tells whether a host is meant as an IP address, as browsers decide it: by its last part. Short and hexadecimal
// ways to write one are read by each program in its own way, so nobody could say where they lead.
func number(host string) bool {
	host = strings.TrimSuffix(host, ".")
	last := host[strings.LastIndexByte(host, '.')+1:]
	return last != "" && strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x") && strings.Trim(last[2:], "0123456789abcdef") == ""
}
