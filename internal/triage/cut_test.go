package triage

import (
	"testing"
)

// "Up to 1.2.3" is about the version of the program. A package of it has a revision, which makes it no newer.
func TestTheLastVersionWithTheFlawAsAPackage(t *testing.T) {
	for _, c := range []struct {
		version, text string
		order         Order
		want          answer
	}{
		{"1.2.3-1", "Package less than or equal to 1.2.3", Dpkg, flawed},
		{"1:1.2.3-1ubuntu4", "Package less than or equal to 1.2.3", Dpkg, flawed},
		{"1.2.3+dfsg-1", "Package less than or equal to 1.2.3", Dpkg, flawed},
		{"1.2.3-1.el9", "Package less than or equal to 1.2.3", Rpm, flawed},
		{"1.2.3-r4", "Package equal to 1.2.3", Apk, flawed},
		{"1.2.4-1", "Package less than or equal to 1.2.3", Dpkg, fixed},
		{"1.2.3-1", "Package less than 1.2.3", Dpkg, fixed},
		{"1.2.3-2", "Package less than or equal to 1.2.3-1", Dpkg, fixed},
	} {
		if got := against(c.version, c.text, c.order); got != c.want {
			t.Errorf("%s, %s: %d", c.version, c.text, got)
		}
	}
}
