package triage

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The answers in testdata/versions are those of the real package managers.
func TestOrdersOfThePackageManagers(t *testing.T) {
	for file, order := range map[string]Order{"dpkg-debian12": Dpkg, "dpkg-ubuntu2404": Dpkg, "apk-alpine": Apk, "rpm-el9": Rpm} {
		raw, err := os.ReadFile(filepath.Join("testdata", "versions", file+".txt"))
		if err != nil {
			t.Fatal(err)
		}
		pairs, wrong, unknown, guessed, helped := 0, 0, 0, 0, 0
		for line := range strings.Lines(string(raw)) {
			if strings.HasPrefix(line, "#") {
				continue
			}
			f := strings.Fields(line)
			if len(f) != 4 {
				t.Fatalf("%s: %q", file, line)
			}
			want, err := strconv.Atoi(f[3])
			if err != nil {
				t.Fatal(err)
			}
			pairs++
			got, known := order.Compare(f[1], f[2])
			back, _ := order.Compare(f[2], f[1])
			switch {
			case !known:
				unknown++
				t.Errorf("%s: %s cannot be compared", file, strings.TrimSpace(line))
			case got != want || back != -want:
				if wrong++; wrong < 10 {
					t.Errorf("%s: %s: %d and %d", file, strings.TrimSpace(line), got, back)
				}
			}
			// Without knowing the package manager, no answer is right and a wrong one is not.
			if got, known := AnyOrder.Compare(f[1], f[2]); known {
				if helped++; got != want {
					guessed++
					t.Errorf("%s: %s: %d without knowing the order", file, strings.TrimSpace(line), got)
				}
			}
		}
		if pairs < 200 {
			t.Errorf("%s has only %d pairs", file, pairs)
		}
		t.Logf("%s: %d pairs, %d wrong, %d not compared; without the order %d answers, %d wrong", file, pairs, wrong, unknown, helped, guessed)
	}
}

func TestWhichOrderCounts(t *testing.T) {
	for system, want := range map[string]Order{
		"Red Hat Enterprise Linux 9": Rpm, "AlmaLinux 9": Rpm, "Rocky Linux 8": Rpm, "Oracle Linux Server 8": Rpm, "SUSE Linux Enterprise Server 15": Rpm,
		"openSUSE Leap 15": Rpm, "Amazon Linux 2": Rpm, "Fedora Linux 40": Rpm, "Ubuntu 22.04": Dpkg, "Debian GNU/Linux 12": Dpkg, "Alpine Linux 3": Apk,
		"Microsoft Windows 10 Pro 10": Numbers, "Microsoft Windows Server 2022 Standard 10": Numbers, "Arch Linux": AnyOrder, "Gentoo": AnyOrder, "Unknown": AnyOrder, "": AnyOrder,
	} {
		if got := OrderOf(system); got != want {
			t.Errorf("%q: %d", system, got)
		}
	}
	for kind, want := range map[string]Order{"deb": Dpkg, "rpm": Rpm, "apk": Apk, "npm": Numbers, "win": Numbers, "redhat": Rpm, "debian": Dpkg, "alpine": Apk, "wolfi": Apk, "pacman": AnyOrder, "snap": AnyOrder, "": AnyOrder} {
		if got, known := OrderOfKind(kind); got != want || known != (want != AnyOrder) {
			t.Errorf("%q: %d, %v", kind, got, known)
		}
	}
	for _, x := range []struct {
		order Order
		a, b  string
		want  int
		known bool
	}{
		{Numbers, "130.0", "130.0.0.0", 0, true},
		{AnyOrder, "130.0", "130.0.0.0", 0, true},
		{Rpm, "1.0-1.el9", "1.0.0-1.el9", -1, true},
		{AnyOrder, "5.14.0-427.el9_4", "5.14.0-427.20.1.el9_4", 0, false},
		{AnyOrder, "5.14.0-427.13.1.el9_4", "5.14.0-427.20.1.el9_4", -1, true},
		{AnyOrder, "1.0_rc1-r0", "1.0-r0", 0, false},
		{AnyOrder, "1.0a-1", "1.0-1", 0, false}, // pacman
		{Apk, "1.0+strange", "1.0-r0", 0, false},
		{Rpm, "3.0.7", "3.0.7-27.el9", -1, true}, // an unknown release is not above a limit
	} {
		got, known := x.order.Compare(x.a, x.b)
		if known != x.known || known && got != x.want {
			t.Errorf("%d: %s and %s: %d, %v", x.order, x.a, x.b, got, known)
		}
	}
}
