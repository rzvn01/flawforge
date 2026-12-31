// Package person says what everybody may know of a person. Only administrators get a mail address, with the username.
package person

import (
	"regexp"
	"strings"
)

// address is a mail address, or a username that looks like one. What begins with the @ is none.
var address = regexp.MustCompile(`([^\s@()<>]+)@[^\s,;()<>]+`)

// Name is the name of a person for everybody: of each mail address in it, only the part before the @ stays. Not every
// provider knows how a person is called, and then the address stands in for the name.
func Name(name string) string {
	if !strings.Contains(name, "@") {
		return name
	}
	return address.ReplaceAllString(name, "$1")
}
