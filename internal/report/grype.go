package report

import (
	"cmp"
	"encoding/json"
	"path"
	"slices"
	"strings"
)

// grype reads the JSON report of an image, a directory or a package list.
type grype struct {
	b      *builder
	e      *entry
	source struct {
		Type   string
		Target json.RawMessage
	}
	distro     struct{ Name, Version string }
	descriptor struct {
		Name, Version, Timestamp string
		Configuration            struct {
			OnlyFixed    bool   `json:"only-fixed"`
			OnlyNotFixed bool   `json:"only-notfixed"`
			IgnoreStates string `json:"ignore-wontfix"`

			// They only matter where nothing else shows that something was repaired.
			Ignore, Exclude, Search json.RawMessage
			VEX                     json.RawMessage `json:"vex-documents"`
		}
	}
	matches bool
	ignored []grypeIgnored // the list can come before the matches
	more    bool           // it had more than are kept
}

type grypeVulnerability struct {
	ID, DataSource, Severity, Description string
	URLs                                  few[string]
	CVSS                                  few[grypeScore]
	Fix                                   struct {
		Versions few[string]
		State    string
	}
}

type grypeScore struct {
	Type, Version string
	Metrics       struct{ BaseScore float64 }
}

type grypeIgnored struct{ id, pkg string }

type grypeMatch struct {
	Vulnerability          grypeVulnerability
	RelatedVulnerabilities few[grypeVulnerability]
	MatchDetails           few[struct {
		Fix struct{ SuggestedVersion string }
	}]
	Artifact struct {
		Name, Version, Type string
		Locations           few[struct{ Path, LayerID string }]
	}
}

// read takes only what is needed: the rest of an artifact, such as a list of its files, can be larger than a value may be.
func (m *grypeMatch) read(x *jsonIn) error {
	return x.object(func(name string) error {
		switch name {
		case "vulnerability":
			return x.into(&m.Vulnerability)
		case "relatedVulnerabilities":
			return x.into(&m.RelatedVulnerabilities)
		case "matchDetails":
			return x.into(&m.MatchDetails)
		case "artifact":
			a := &m.Artifact
			return x.only(map[string]any{"name": &a.Name, "version": &a.Version, "type": &a.Type, "locations": &a.Locations})
		}
		return x.skip()
	})
}

func (g *grype) field(x *jsonIn, name string) (err error) {
	switch name {
	case "matches":
		g.matches = true
		if g.e, err = g.b.start("grype"); err != nil {
			return err
		}
		return x.array(func() error { return g.match(x) })
	case "ignoredMatches":
		return x.array(func() error {
			var m grypeMatch
			if err := m.read(x); err != nil {
				return err
			}
			names := []string{m.Vulnerability.ID}
			for _, r := range m.RelatedVulnerabilities {
				names = append(names, r.ID)
			}
			ids, _ := flawIDs(names)
			for _, id := range ids {
				if len(g.ignored) < mostListed {
					g.ignored = append(g.ignored, grypeIgnored{id, m.Artifact.Name})
				} else {
					g.more = true
				}
			}
			return nil
		})
	case "source":
		return x.into(&g.source)
	case "distro":
		return x.into(&g.distro)
	case "descriptor":
		return x.into(&g.descriptor)
	}
	return x.skip()
}

func (g *grype) match(x *jsonIn) error {
	var m grypeMatch
	if err := m.read(x); err != nil {
		return err
	}
	v, a := &m.Vulnerability, &m.Artifact
	names := []string{v.ID}
	for _, r := range m.RelatedVulnerabilities {
		names = append(names, r.ID)
	}
	ids, also := flawIDs(names)
	if len(ids) == 0 {
		g.e.skip(names...)
		return nil
	}
	fixed := v.Fix.Versions
	if len(m.MatchDetails) > 0 && m.MatchDetails[0].Fix.SuggestedVersion != "" {
		fixed = []string{m.MatchDetails[0].Fix.SuggestedVersion}
	}
	where := ""
	if len(a.Locations) > 0 {
		where = a.Locations[0].Path
		// The path of a system package is the database of the package manager.
		if a.Type == "deb" || a.Type == "rpm" || a.Type == "apk" {
			where = layer(a.Locations[0].LayerID)
		}
	}
	for _, id := range ids {
		f := Finding{
			CVE: id, Also: also, Package: a.Name, Installed: a.Version, Fixed: strings.Join(fixed[:min(len(fixed), 10)], ", "), NoFix: reason(v.Fix.State),
			Severity: level(v.Severity), Description: v.Description, Where: where,
		}
		scores, links := slices.Clip(v.CVSS), [][]string{{v.DataSource}, v.URLs}
		for i := range m.RelatedVulnerabilities {
			if r := &m.RelatedVulnerabilities[i]; cveID(r.ID) == id || r.ID == id {
				scores = append(scores, r.CVSS...)
				links = append(links, []string{r.DataSource}, r.URLs)
				f.Description = cmp.Or(f.Description, r.Description)
			}
		}
		f.Score = grypeCVSS(scores)
		f.Links, f.Cut = g.b.links(links...)
		if err := g.b.add(g.e, f); err != nil {
			return err
		}
	}
	return nil
}

// grypeCVSS takes the newest version, and of that the score of the CVE's own source.
func grypeCVSS(all []grypeScore) *float64 {
	var best *grypeScore
	for i := range all {
		s := &all[i]
		if score(s.Metrics.BaseScore) == nil || len(s.Version) > 8 {
			continue
		}
		if best == nil || s.Version > best.Version || s.Version == best.Version && s.Type == "Primary" && best.Type != "Primary" {
			best = s
		}
	}
	if best == nil {
		return nil
	}
	return score(best.Metrics.BaseScore)
}

func (g *grype) finish() error {
	if !g.matches {
		return errUnknown
	}
	e := g.e
	e.Version, e.Scanned = g.descriptor.Version, when(g.descriptor.Timestamp)
	switch set := &g.descriptor.Configuration; {
	case set.OnlyFixed:
		e.Partial = "Grype left out what has no fix (--only-fixed)"
	case set.OnlyNotFixed:
		e.Partial = "Grype left out what has a fix (--only-notfixed)"
	case set.IgnoreStates != "":
		e.Partial = "Grype left out findings by their state (--ignore-states " + set.IgnoreStates + ")"
	}
	for _, x := range g.ignored {
		g.b.ignored(e, []string{x.id}, x.pkg)
	}
	e.cutOut = e.cutOut || g.more
	if set := &g.descriptor.Configuration; len(set.Ignore)+len(set.Exclude)+len(set.Search)+len(set.VEX) > 0 {
		e.Method = methodOf(string(set.Ignore), string(set.Exclude), string(set.Search), string(set.VEX))
	}
	var file string
	var target struct {
		UserInput, ImageID, ManifestDigest string
		Architecture                       string
		Tags, RepoDigests                  []string
		Config                             []byte // in JSON, as base64
	}
	if len(g.source.Target) > 0 && g.source.Target[0] == '"' {
		json.Unmarshal(g.source.Target, &file)
		file = strings.Trim(file, `"`) // old versions quote it twice
	} else if len(g.source.Target) > 0 {
		json.Unmarshal(g.source.Target, &target)
	}
	os := osName(g.distro.Name, g.distro.Version)
	switch g.source.Type {
	case "image":
		e.Asset, e.Inside = image(target.UserInput, cmp.Or(target.ImageID, target.ManifestDigest), target.Tags, target.RepoDigests)
		var config struct{ Created string }
		if json.Unmarshal(target.Config, &config) == nil {
			e.Asset.Built = when(config.Created)
		}
		e.Asset.Platform = target.Architecture
	case "directory":
		e.Asset = Asset{Kind: "app", Name: file}
		if os != "" {
			e.Asset.Kind = "host"
		}
	case "sbom-file":
		e.Asset = Asset{Kind: "app", Name: path.Base(strings.ReplaceAll(file, `\`, "/"))}
	case "unknown", "":
		e.Asset = Asset{Kind: "app"}
	default:
		e.Asset = Asset{Kind: "app", Name: cmp.Or(file, target.UserInput)}
	}
	e.Asset.OS = os
	return g.b.place(e)
}
