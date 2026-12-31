package app

import (
	"testing"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

func TestTruthPackageOfAnotherImage(t *testing.T) {
	image := func(id string, flaw uint32) triage.Place {
		return triage.Place{Host: triage.Host{ID: "image:" + id, Name: id, Kind: "image", OS: "Debian 11", By: 2}, Sheets: []triage.Sheet{{Bit: 2, Family: "Debian 11", Hits: []triage.Hit{{Flaw: flaw, Code: 603, Seen: 20000}}}}}
	}
	inv := triage.Join(nil, &triage.Reports{Scanners: []string{"Wazuh", "Trivy"}, Flaws: []triage.Flaw{{CVE: "CVE-1", Pkg: "dpkg-dev", Installed: "1", Fixed: "2"}, {CVE: "CVE-1", Pkg: "libdpkg-perl", Installed: "1", Fixed: "3"}},
		Places: []triage.Place{image("a", 0), image("nginx", 1)}})
	page, err := worldOf(inv, config.Standard(), nil).HostPage("image:nginx")
	if err != nil || page.CVEs[0].Pkg != "libdpkg-perl" {
		t.Errorf("WRONG: nginx has libdpkg-perl, its page says %q", page.CVEs[0].Pkg)
	}
}
