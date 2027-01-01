package server

import (
	"context"
	"errors"
	"log/slog"
	"slices"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/triage"
)

// whyHere answers why one host has a CVE.
func (s *Server) whyHere(c *call) (any, error) {
	cve, err := c.cve()
	if err != nil {
		return nil, err
	}
	host := c.host()
	n := c.Inv.Host(host)
	if n < 0 || c.Inv.Finding(c.Inv.CVE(cve), n) < 0 {
		return nil, errorf(missing, "This host does not have this vulnerability, or not any more")
	}
	found, silent := []app.Behind{}, false
	if c.Inv.Of(c.Inv.Finding(c.Inv.CVE(cve), n))&triage.ByWazuh != 0 {
		list, err := s.askBehind(c.ctx(), c.state, cve, host)
		if err != nil && !errors.Is(err, errNoDetails) {
			return nil, err
		}
		silent = err != nil
		for _, x := range list {
			one := app.Behind{Scanner: triage.Wazuh, Pkg: x.Pkg, Version: x.Version, Rule: x.Condition, Fix: triage.FixedIn(x.Condition), Source: x.Source}
			if x.Path != "" {
				one.Where = []string{x.Path}
			}
			found = append(found, one)
		}
	}
	reported, err := s.reportsBehind(c.ctx(), cve, host)
	if err != nil {
		return nil, err
	}
	for _, x := range reported {
		one := app.Behind{Scanner: x.Scanner, Pkg: x.Pkg, Version: x.Version, Fix: triage.FixedIn(x.Condition), Fixed: x.Fixed, Where: x.Where, Kept: x.Kept}
		if x.Fixed == "" && x.NoFix != triage.Unexplained {
			one.NoFix = x.NoFix.String()
		}
		found = append(found, one)
	}
	return c.Because(cve, host, found, silent, s.checked(c.Inv), s.cfg.FixConfirm)
}

// askBehind asks Wazuh about one finding. The error is errNoDetails when it cannot say everything now.
func (s *Server) askBehind(ctx context.Context, now *state, cve, host string) ([]scan.Evidence, error) {
	if !s.cfg.Live {
		d, err := s.ask(ctx, now, cve)
		if err != nil || d == nil {
			return nil, err
		}
		var out []scan.Evidence
		for _, x := range d.Hosts[host] {
			out = append(out, scan.Evidence{Installed: x, Source: d.Source})
		}
		return out, nil
	}
	witness, ok := s.scanner.(scan.Witness)
	if !ok && s.scanner != nil {
		return nil, errNoDetails
	}
	select {
	case s.asking <- struct{}{}:
		defer func() { <-s.asking }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	out, err := s.behindOn(ctx, now, witness, cve, host)
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, ctx.Err()
		}
		slog.Warn("What is behind a finding is unavailable", "cve", cve, "host", host, "detail", err.Error())
		return out, errNoDetails
	}
	return slices.Clip(out), nil
}

// reportsBehind reads the same from the reports. Their texts take a lot of memory until the one about this CVE is found.
func (s *Server) reportsBehind(ctx context.Context, cve, host string) ([]scan.Reported, error) {
	select {
	case s.unpacking <- struct{}{}:
		defer func() { <-s.unpacking }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return s.reports.Load().Behind(cve, host, func(asset string) ([]byte, error) { return s.db.ReportTexts(ctx, asset) })
}
