package server

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/rzvn01/flawforge/internal/triage"
	"github.com/rzvn01/flawforge/internal/vex"
)

// readVEX tells what the VEX file of a maker says and which open findings it fits. It changes nothing and keeps nothing:
// a person makes decisions of it in the usual way.
func (s *Server) readVEX(c *call) (any, error) {
	data, err := s.uploadUpTo(c, vex.MostFile, "The file is larger than 5 MB")
	if err != nil {
		return nil, err
	}
	// The name is in a header and not in the address, which access logs keep.
	name, err := url.PathUnescape(c.r.Header.Get("X-File-Name"))
	if err != nil {
		return nil, errorf(http.StatusBadRequest, "The header X-File-Name must be the name of the file, percent-encoded.")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "without a name"
	}
	return vex.Fit(c.World, data, name, func(cve string) (map[string][]vex.Package, bool, error) {
		info, found, err := s.scannersSay(c, cve)
		// Without the answer of Wazuh, what it has installed is missing.
		if err != nil || info == nil || c.SeenBy(cve)&triage.ByWazuh != 0 && info.Hosts == nil {
			return nil, false, err
		}
		on := make(map[string][]vex.Package, len(found))
		for host, list := range found {
			for _, p := range list {
				on[host] = append(on[host], vex.Package{Name: p.Pkg, Version: p.Version, Wazuh: p.Scanner == triage.Wazuh})
			}
		}
		return on, !info.Truncated, nil
	})
}
