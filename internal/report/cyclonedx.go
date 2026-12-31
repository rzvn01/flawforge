package report

import (
	"cmp"
	"encoding/json"
	"net/url"
	"strings"
	"time"
)

const mostParts = 200_000 // components

// cyclone reads a CycloneDX document with vulnerabilities, as scanners write it and as a VEX statement.
type cyclone struct {
	b       *builder
	e       *entry
	judged  []cycloneJudged // what somebody has settled, with references as well
	late    *entry          // findings whose component comes later in the file: the package is a reference
	parts   map[string]cyclonePart
	main    cyclonePart
	os      string
	scanned time.Time
	tool    string
	listed  bool // the document has a list of vulnerabilities
	count   int
}

type cyclonePart struct {
	kind, name, version, purl, where string
	image                            *trivyMetadata // when Trivy wrote the document
}

type cycloneVulnerability struct {
	ID     string
	Source struct{ Name, URL string }

	References few[struct {
		ID     string
		Source struct{ URL string }
	}]
	Ratings    few[cycloneRating]
	Advisories few[struct{ URL string }]
	Analysis   struct{ State string }
	Affects    solid[struct {
		Ref      string
		Versions few[struct{ Version, Range, Status string }]
	}]
	Description, Recommendation, Published string
}

type cycloneRating struct {
	Source                   struct{ Name string }
	Score                    float64
	Severity, Method, Vector string
}

func (c *cyclone) field(x *jsonIn, name string) error {
	switch name {
	case "metadata":
		return x.object(func(name string) error {
			switch name {
			case "timestamp":
				var s string
				err := x.into(&s)
				c.scanned = when(s)
				return err
			case "tools":
				return c.tools(x)
			case "component":
				p, err := c.component(x, 0)
				c.main = p
				return err
			}
			return x.skip()
		})
	case "components":
		return x.array(func() error {
			_, err := c.component(x, 0)
			return err
		})
	case "vulnerabilities":
		c.listed = true
		if err := c.start(); err != nil {
			return err
		}
		return x.array(func() error { return c.vulnerability(x) })
	}
	return x.skip()
}

func (c *cyclone) start() (err error) {
	if c.e == nil {
		c.e, err = c.b.start("cyclonedx")
		c.late = &entry{}
	}
	return err
}

func (c *cyclone) tools(x *jsonIn) error {
	type tool struct{ Name, Version string }
	var raw json.RawMessage
	if err := x.into(&raw); err != nil {
		return err
	}
	var list []tool // before version 1.5
	if raw[0] == '[' {
		json.Unmarshal(raw, &list)
	} else {
		var v struct{ Components []tool }
		json.Unmarshal(raw, &v)
		list = v.Components
	}
	if len(list) > 0 {
		c.tool = strings.TrimSpace(list[0].Name + " " + list[0].Version)
	}
	return nil
}

func (c *cyclone) component(x *jsonIn, depth int) (cyclonePart, error) {
	var p cyclonePart
	var ref, group string
	if depth > mostDepth {
		return p, errDeep
	}
	if c.count++; c.count > mostParts {
		return p, fail("The document lists more than %d components. Split it.", mostParts)
	}
	err := x.object(func(name string) error {
		switch name { // the texts count as open until the component ends, and with it all that are inside
		case "type":
			return x.into(&p.kind)
		case "name":
			return x.into(&p.name)
		case "group":
			return x.into(&group)
		case "version":
			return x.into(&p.version)
		case "purl":
			return x.into(&p.purl)
		case "bom-ref":
			return x.into(&ref)
		case "properties":
			var list few[struct{ Name, Value string }]
			err := x.into(&list)
			for _, v := range list {
				switch v.Name {
				case "syft:location:0:path", "aquasecurity:trivy:FilePath":
					p.where = cmp.Or(p.where, c.b.short(v.Value))
				case "aquasecurity:trivy:ImageID", "aquasecurity:trivy:RepoTag", "aquasecurity:trivy:RepoDigest":
					if p.image == nil {
						p.image = &trivyMetadata{}
					}
					switch {
					case strings.HasSuffix(v.Name, "ID"):
						p.image.ImageID = c.b.short(v.Value)
					case strings.HasSuffix(v.Name, "Tag"):
						p.image.RepoTags = append(p.image.RepoTags, c.b.short(v.Value))
					default:
						p.image.RepoDigests = append(p.image.RepoDigests, c.b.short(v.Value))
					}
				}
			}
			return err
		case "components":
			return x.array(func() error {
				_, err := c.component(x, depth+1)
				return err
			})
		}
		return x.skip()
	})
	if systemPackage(p.purl) {
		p.where = "" // the database of the package manager
	} else if group != "" {
		p.name = grouped(p.purl, group, p.name)
	}
	if p.kind == "operating-system" && c.os == "" {
		c.os = osName(p.name, p.version)
	}
	p = cyclonePart{c.b.short(p.kind), c.b.short(p.name), c.b.short(p.version), c.b.short(p.purl), c.b.short(p.where), p.image}
	kept := p
	kept.image = nil // only that of the document counts
	for _, key := range []string{ref, p.purl} {
		if key = c.b.short(key); key != "" {
			if c.parts == nil {
				c.parts = map[string]cyclonePart{}
			}
			if _, known := c.parts[key]; !known {
				c.parts[key] = kept
				c.b.kept += 200
			}
		}
	}
	return p, cmp.Or(err, c.b.full())
}

// purlKind is the kind of a package in its address: "deb" in "pkg:deb/debian/curl@7".
func purlKind(purl string) string {
	kind, _, _ := strings.Cut(strings.TrimPrefix(purl, "pkg:"), "/")
	return kind
}

func systemPackage(purl string) bool {
	return strings.HasPrefix(purl, "pkg:deb/") || strings.HasPrefix(purl, "pkg:rpm/") || strings.HasPrefix(purl, "pkg:apk/")
}

func grouped(purl, group, name string) string {
	if strings.HasPrefix(purl, "pkg:maven/") {
		return group + ":" + name
	}
	return group + "/" + name
}

func (c *cyclone) vulnerability(x *jsonIn) error {
	var v cycloneVulnerability
	if err := x.only(map[string]any{ // a proof of concept can have pictures and whole files in it
		"id": &v.ID, "source": &v.Source, "references": &v.References, "ratings": &v.Ratings, "advisories": &v.Advisories, "analysis": &v.Analysis,
		"affects": &v.Affects, "description": &v.Description, "recommendation": &v.Recommendation, "published": &v.Published,
	}); err != nil {
		return err
	}
	names, links := []string{v.ID}, []string{v.Source.URL}
	for _, r := range v.References {
		names = append(names, r.ID)
		links = append(links, r.Source.URL)
	}
	for _, a := range v.Advisories {
		links = append(links, a.URL)
	}
	ids, also := flawIDs(names)
	switch v.Analysis.State {
	case "not_affected", "false_positive", "resolved", "resolved_with_pedigree":
		// Somebody has judged it there, for the packages that it names.
		if len(v.Affects) == 0 {
			c.b.ignored(c.e, ids, "")
		}
		for _, a := range v.Affects {
			if len(c.judged) < mostListed {
				c.judged = append(c.judged, cycloneJudged{ids, c.b.short(a.Ref)})
				c.b.kept += 100
			} else {
				c.e.cutOut = true
			}
		}
		return nil
	}
	if len(ids) == 0 {
		c.e.skip(names...)
		return nil
	}
	f := Finding{Also: also, Description: v.Description, Published: when(v.Published)}
	f.Links, f.Cut = c.b.links(links)
	recommendation := clip(v.Recommendation, 4*longText)
	if len(v.Affects) > 1 && recommendation != "" {
		recommendation += severalSteps // the one step can be for another package
	}
	fixes := readFixes(recommendation)
	f.Severity, f.Score = rated(v.Ratings, v.Source.Name)
	if len(v.Affects) == 0 {
		v.Affects = append(v.Affects, struct {
			Ref      string
			Versions few[struct{ Version, Range, Status string }]
		}{})
	}
	for _, a := range v.Affects {
		installed, safe := "", 0
		for _, r := range a.Versions {
			if r.Status == "unaffected" {
				safe++
			} else {
				installed = cmp.Or(installed, r.Version)
			}
		}
		if safe > 0 && safe == len(a.Versions) {
			continue
		}
		for _, id := range ids {
			f := f
			f.CVE, f.Installed = id, installed
			ref := c.b.short(a.Ref)
			p, known := c.part(ref)
			if !known && ref != "" {
				f.Package, f.Fixed = ref, recommendation
				if err := c.b.add(c.late, f); err != nil {
					return err
				}
				continue
			}
			if err := c.b.add(c.e, p.finding(f, fixes)); err != nil {
				return err
			}
		}
	}
	return nil
}

type cycloneJudged struct {
	ids []string
	ref string
}

// cycloneFixes are the versions that fix a vulnerability, by package.
type cycloneFixes struct {
	only string // when there is one step, whatever its package is called
	by   map[string]string
}

// severalSteps at the end says that a step is only for the package that it names.
const severalSteps = "; -"

// readFixes reads what Trivy writes: "Upgrade a to version 1; Upgrade b to version 2".
func readFixes(recommendation string) (out cycloneFixes) {
	for r := range strings.SplitSeq(recommendation, "; ") {
		if name, version, ok := strings.Cut(strings.TrimPrefix(r, "Upgrade "), " to version "); ok {
			if out.by == nil {
				out.by = map[string]string{}
			}
			out.by[name], out.only = version, version
		}
	}
	if strings.Contains(recommendation, "; ") {
		out.only = ""
	}
	return out
}

func (p cyclonePart) finding(f Finding, fixes cycloneFixes) Finding {
	f.Package, f.Installed, f.Where = p.name, cmp.Or(f.Installed, p.version), p.where
	f.Fixed = cmp.Or(fixes.only, clip(fixes.by[p.name], 4*longText))
	return f
}

// part finds the component of a reference, which can also point into another document or be a package URL.
func (c *cyclone) part(ref string) (cyclonePart, bool) {
	if p, ok := c.parts[ref]; ok {
		return p, true
	}
	if strings.HasPrefix(ref, "urn:cdx:") {
		_, inner, _ := strings.Cut(ref, "#")
		if plain, err := url.PathUnescape(inner); err == nil {
			inner = plain
		}
		if p, ok := c.parts[inner]; ok {
			return p, true
		}
		ref = inner
	}
	if !strings.HasPrefix(ref, "pkg:") {
		return cyclonePart{}, false
	}
	path, _, _ := strings.Cut(strings.TrimPrefix(ref, "pkg:"), "?")
	path, _, _ = strings.Cut(path, "#")
	version := ""
	if i := strings.LastIndexByte(path, '@'); i > strings.LastIndexByte(path, '/')+1 {
		path, version = path[:i], path[i+1:]
	}
	pieces := strings.Split(path, "/")
	for i, p := range pieces {
		if plain, err := url.PathUnescape(p); err == nil {
			pieces[i] = plain
		}
	}
	if plain, err := url.PathUnescape(version); err == nil {
		version = plain
	}
	p := cyclonePart{name: pieces[len(pieces)-1], version: version}
	if kind := pieces[0]; len(pieces) > 2 && kind != "deb" && kind != "rpm" && kind != "apk" {
		p.name = grouped(ref, strings.Join(pieces[1:len(pieces)-1], "/"), p.name)
	}
	return p, true
}

// rated picks the severity of the scanner itself, and else in the order of Trivy: the source of the vulnerability, the NVD,
// Red Hat, the highest of the others.
func rated(all []cycloneRating, source string) (severity string, best *float64) {
	place, by, version := 0, 0, 0
	for _, r := range all {
		v := 0
		switch {
		case r.Method == "CVSSv4" || strings.HasPrefix(r.Vector, "CVSS:4"):
			v = 4
		case r.Method == "CVSSv3" || r.Method == "CVSSv31" || strings.HasPrefix(r.Vector, "CVSS:3"):
			v = 3
		case r.Method == "CVSSv2":
			v = 2
		}
		if s := level(r.Severity); s != "" {
			here := 1
			switch name := strings.ToLower(r.Source.Name); name {
			case "":
				here = 5
			case strings.ToLower(source):
				here = 4
			case "nvd":
				here = 3
			case "redhat":
				here = 2
			}
			if here > place || here == place && (v > by || v == by && rank(s) > rank(severity)) {
				place, by, severity = here, v, s
			}
		}
		if s := score(r.Score); s != nil && (v > version || v == version && v > 0 && strings.EqualFold(r.Source.Name, "nvd")) {
			version, best = v, s
		}
	}
	return severity, best
}

func (c *cyclone) finish() error {
	if !c.listed {
		return fail("This CycloneDX file lists packages only. Create one with vulnerabilities (trivy --format cyclonedx --scanners vuln), or upload the JSON report of the scanner.")
	}
	e := c.e
	c.b.drop(len(c.late.Findings))
	for _, f := range c.late.Findings {
		p, _ := c.part(f.Package)
		if err := c.b.add(e, p.finding(f, readFixes(f.Fixed))); err != nil {
			return err
		}
	}
	for _, x := range c.judged {
		p, _ := c.part(x.ref)
		c.b.ignored(e, x.ids, cmp.Or(p.name, x.ref)) // of a part that is not known it is about no package here
	}
	tool := strings.ToLower(c.tool)
	for _, p := range c.parts {
		if p.kind != "operating-system" && p.kind != "file" && p != c.main {
			place := purlKind(p.purl)
			if !systemPackage(p.purl) && p.where != "" && strings.HasPrefix(tool, "trivy") { // others name the first of several
				place += " " + folderOf(p.where)
			} else if !systemPackage(p.purl) {
				place = strings.TrimSpace(place + " " + NoPlace) // the document does not say which folders were looked at
			}
			c.b.installed(e, place, p.name, p.version)
			c.b.copy(e, place, p.name, p.where)
		}
	}
	// Other tools can write only the packages with a finding, and the file does not say so. OSV-Scanner does.
	// Grype has a list of all, but leaves out without a word those whose version it cannot read.
	if strings.HasPrefix(tool, "trivy") {
		e.worth(Complete)
	} else {
		e.worth(Unknown)
	}
	e.Scanned, e.Version = c.scanned, c.tool
	e.Method, _, _ = strings.Cut(strings.ToLower(c.tool), " ") // several tools write this format, and each finds other things
	// Trivy writes an empty list also when it did not look for vulnerabilities.
	if len(e.Findings)+e.Skipped == 0 && !strings.HasPrefix(c.tool, "grype") {
		e.Partial = "The document does not say whether vulnerabilities were looked for"
	}
	m := c.main
	switch m.kind {
	case "container":
		name := m.name
		if m.version != "" && !strings.Contains(name[strings.LastIndexByte(name, '/')+1:], ":") && !strings.Contains(name, "@") {
			if !strings.HasPrefix(m.version, "sha256:") {
				name += ":" + m.version
			}
		}
		e.Asset = Asset{Kind: "image", Name: imageName(name)}
		if m.image != nil {
			e.Asset, e.Inside = image(name, m.image.ImageID, m.image.RepoTags, m.image.RepoDigests)
		}
		if _, digest, ok := strings.Cut(m.purl, "@"); ok && e.Asset.ID == "" {
			digest, _, _ = strings.Cut(digest, "?")
			if plain, err := url.PathUnescape(digest); err == nil && strings.HasPrefix(plain, "sha256:") {
				e.Asset.ID = plain
			}
		}
		if e.Asset.ID == "" && strings.HasPrefix(m.version, "sha256:") {
			e.Asset.ID = m.version
		}
	case "operating-system", "device":
		e.Asset = Asset{Kind: "host", Name: m.name}
	default:
		e.Asset = Asset{Kind: "app", Name: m.name}
	}
	e.Asset.OS = c.os
	return c.b.place(e)
}
