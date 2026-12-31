package server

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
)

// The list of a host loses a part for good. What is missing in it is not fixed, the pages say which package shows it, and
// all of that ends when the list is whole again.
func TestAHostWithAPartOfItsList(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := newUpgraded(t)
		defer u.db.Close()
		u.scanner.(*scan.Wazuh).Memory = &programMemory{s: u.Server}
		names := strings.Fields("base-files base-passwd bash bsdutils coreutils dash debianutils diffutils dpkg findutils grep gzip hostname init-system-helpers libacl1 libattr1 libaudit-common libaudit1 libblkid1 libbz2-1.0 libc-bin libc6 libcap-ng0 libcrypt1 libdebconfclient0 libgcc-s1 liblzma5 libmount1 libpam-modules libpam-modules-bin libpam-runtime libpam0g libpcre2-8-0 libselinux1 libsmartcols1 libsystemd0 libtinfo6 libudev1 libuuid1 libzstd1 ncurses-base ncurses-bin perl-base sed sysvinit-utils tar util-linux zlib1g wazuh-agent p")
		for a := range 10 {
			for _, name := range names {
				u.x.SetProgram(fmt.Sprintf("%03d", a+1), name, "1")
			}
		}
		days := func(n int) {
			for range 4 * 24 * n {
				ok(t, u.round())
			}
		}
		me := &person{t: t}
		says := func(what, one, list string, fixed int) {
			t.Helper()
			host := me.v1(u.Server, "GET /hosts/001@pc-001", nil, 200)
			got := fmt.Sprint(host["listLost"])
			equal(t, what+", the host", got, one)
			var some []string
			for _, h := range me.v1(u.Server, "GET /hosts?agent=list-incomplete", nil, 200)["items"].([]any) {
				some = append(some, h.(map[string]any)["name"].(string))
			}
			equal(t, what+", the list", fmt.Sprint(some), list)
			n := me.v1(u.Server, "GET /summary", nil, 200)["agents"].(map[string]any)["listLost"]
			equal(t, what+", the number", fmt.Sprint(n), map[bool]string{true: "1", false: "<nil>"}[list != "[]"])
			equal(t, what+", fixed", u.fixed(), fixed)
		}
		days(2)
		says("whole", "<nil>", "[]", 0)
		for _, name := range []string{"bash", "dpkg", "p"} {
			u.x.SetProgram("001", name, "")
		}
		for i := range 5 {
			u.x.Delete((&wazuhtest.Record{Agent: "001", Package: "p", CVE: fmt.Sprint("CVE-2026-", i)}).Key(), false)
		}
		days(12)
		says("a part", "bash", "[pc-001]", 0)
		u.x.SetProgram("001", "bash", "1")
		u.x.SetProgram("001", "dpkg", "1")
		days(5)
		says("whole again, and p is still missing", "<nil>", "[]", 0)
		u.x.SetProgram("001", "p", "9")
		days(1)
		says("p is there again, updated", "<nil>", "[]", 5)
	})
}
