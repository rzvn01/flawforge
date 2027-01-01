package report

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// sarif reads SARIF 2.1.0 as Trivy, Grype and Snyk write it: results whose rule names a CVE. The format has no list of
// packages and does not say what was looked for, so nothing that is missing in it proves a repair.
type sarif struct {
	b    *builder
	runs int
}

type sarifRun struct {
	tool, version string
	rules         map[string]*sarifRule
	list          []*sarifRule // by ruleIndex
	results       []sarifFound
	image         sarifImage
	failed        bool
}

type sarifRule struct {
	cves []string
	f    Finding           // severity, score, title, description and links
	help map[string]string // "Name: value" lines
	full string            // the start of the long text, which Snyk begins with the CVEs and the package
}

type sarifFound struct {
	rule  string
	index int // of the rule, when the result names none
	pkg   string
	// The version of the package, the fixed one, and the place. Empty when not known.
	installed, fixed, where, logical string
	left                             bool // suppressed, or said to be gone
	// What the result itself says. A rule stands for every package with the CVE, and their severities can differ.
	severity string
}

type sarifText struct{ Text string }

type sarifImage struct {
	ImageName, ImageID    string
	RepoTags, RepoDigests few[string]
}

func (s *sarif) field(x *jsonIn, name string) error {
	if name != "runs" {
		return x.skip()
	}
	return x.array(func() error { return s.run(x) })
}

func (s *sarif) run(x *jsonIn) error {
	r := &sarifRun{rules: map[string]*sarifRule{}}
	s.runs++
	err := x.object(func(name string) error {
		switch name {
		case "tool":
			return x.object(func(name string) error {
				if name != "driver" {
					return x.skip()
				}
				return x.object(func(name string) error {
					switch name {
					case "name":
						return x.into(&r.tool)
					case "version", "semanticVersion":
						return x.into(&r.version)
					case "rules":
						return x.array(func() error { return s.rule(x, r) })
					}
					return x.skip()
				})
			})
		case "results":
			return x.array(func() error { return s.result(x, r) })
		case "properties":
			return x.into(&r.image)
		case "invocations":
			var list few[struct{ ExecutionSuccessful *bool }]
			err := x.into(&list)
			for _, i := range list {
				r.failed = r.failed || i.ExecutionSuccessful != nil && !*i.ExecutionSuccessful
			}
			return err
		}
		return x.skip()
	})
	if err != nil {
		return err
	}
	return s.add(r)
}

var (
	sarifCVE     = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)
	grypeVersion = regexp.MustCompile(`package: \S+, version (\S+) was found`)
	snykHead     = regexp.MustCompile(`^\(([^)]*)\)\s+(\S+)@(\S+)`)
)

var sarifNames = []string{"Package", "Installed Version", "Fixed Version", "Fix Version", "Severity"}

// keyed reads the lines "Name: value". The first one of a name counts.
func keyed(text string) map[string]string {
	out := map[string]string{}
	for line := range strings.SplitSeq(clip(text, 4*longText), "\n") {
		name, value, ok := strings.Cut(line, ":")
		if i := slices.Index(sarifNames, strings.TrimSpace(name)); i >= 0 {
			name = sarifNames[i] // a piece of a long text would keep all of it in memory
			if _, known := out[name]; ok && !known {
				if value = strings.TrimSpace(value); value != "none" && value != "(none)" && value != "-" {
					out[name] = value
				}
			}
		}
	}
	return out
}

func (s *sarif) rule(x *jsonIn, r *sarifRun) error {
	var v struct {
		ID, Name, HelpURI                       string
		ShortDescription, FullDescription, Help sarifText
		Properties                              struct {
			Tags     few[string]
			Severity string  `json:"security-severity"`
			CVSS     float64 `json:"cvssv3_baseScore"`
		}
	}
	if err := x.only(map[string]any{
		"id": &v.ID, "name": &v.Name, "helpUri": &v.HelpURI, "shortDescription": &v.ShortDescription, "fullDescription": &v.FullDescription,
		"help": &v.Help, "properties": &v.Properties,
	}); err != nil {
		return err
	}
	if len(r.list) >= mostFindings {
		return errFindings
	}
	b := s.b
	out := &sarifRule{help: keyed(v.Help.Text), full: b.short(v.FullDescription.Text)}
	for name, value := range out.help {
		out.help[name] = b.exact(value) // a piece of a long text would keep all of it in memory
	}
	names := append(sarifCVE.FindAllString(clip(v.ID+" "+v.Name, 2000), 100), "")
	if head := snykHead.FindStringSubmatch(out.full); head != nil && strings.HasPrefix(v.ID, "SNYK-") {
		names = append(sarifCVE.FindAllString(head[1], 100), names...)
	}
	for _, n := range names {
		if id := cveID(n); id != "" && len(out.cves) < 100 {
			out.cves = append(out.cves, b.short(id))
		}
	}
	words := append([]string{out.help["Severity"]}, v.Properties.Tags...)
	if first, _, ok := strings.Cut(v.ShortDescription.Text, " severity"); ok {
		words = append(words, first)
	}
	for _, w := range words {
		if out.f.Severity = level(w); out.f.Severity != "" {
			break
		}
	}
	// Trivy and Grype make up a number from the severity when there is none, so that one is no CVSS score.
	out.f.Score = score(v.Properties.CVSS)
	if out.f.Severity == "" {
		if n, err := strconv.ParseFloat(v.Properties.Severity, 64); err == nil && score(n) != nil {
			out.f.Severity = fromScore(&n)
		}
	}
	out.f.Title = b.short(v.ShortDescription.Text)
	out.f.Description = b.text(strings.TrimSpace(clip(v.FullDescription.Text, longText)), longText)
	out.f.Links, out.f.Cut = b.links([]string{v.HelpURI})
	b.kept += 150
	r.list = append(r.list, out)
	if id := b.short(v.ID); id != "" && r.rules[id] == nil {
		r.rules[id] = out
	}
	return b.full()
}

func (s *sarif) result(x *jsonIn, r *sarifRun) error {
	var v struct {
		RuleID    string
		RuleIndex *int
		Rule      struct {
			ID    string
			Index *int
		}
		Kind, BaselineState string
		Message             sarifText
		Suppressions        few[struct{ Kind string }]
		Locations           few[struct {
			PhysicalLocation struct {
				ArtifactLocation struct{ URI string }
			}
			LogicalLocations few[struct{ FullyQualifiedName string }]
		}]
		Fixes few[struct{ Description sarifText }]
	}
	if err := x.only(map[string]any{ // the way through the code to a result can be long
		"ruleId": &v.RuleID, "ruleIndex": &v.RuleIndex, "rule": &v.Rule, "kind": &v.Kind, "baselineState": &v.BaselineState, "message": &v.Message,
		"suppressions": &v.Suppressions, "locations": &v.Locations, "fixes": &v.Fixes,
	}); err != nil {
		return err
	}
	if len(r.results) >= mostFindings {
		return errFindings
	}
	b := s.b
	out := sarifFound{rule: b.short(cmp.Or(v.RuleID, v.Rule.ID)), index: -1}
	if i := cmp.Or(v.RuleIndex, v.Rule.Index); i != nil {
		out.index = *i
	}
	out.left = len(v.Suppressions) > 0 || v.Kind == "pass" || v.Kind == "notApplicable" || v.BaselineState == "absent"
	said := keyed(v.Message.Text)
	out.severity = level(said["Severity"])
	out.pkg, out.installed, out.fixed = b.exact(said["Package"]), b.exact(said["Installed Version"]), b.exact(said["Fixed Version"])
	if m := grypeVersion.FindStringSubmatch(clip(v.Message.Text, 4*longText)); m != nil && out.installed == "" {
		out.installed = b.exact(m[1])
	}
	if len(v.Locations) > 0 {
		out.where = b.short(v.Locations[0].PhysicalLocation.ArtifactLocation.URI)
		if l := v.Locations[0].LogicalLocations; len(l) > 0 {
			out.logical = b.exact(l[0].FullyQualifiedName)
		}
	}
	if len(v.Fixes) > 0 {
		if what, ok := strings.CutPrefix(v.Fixes[0].Description.Text, "Upgrade to "); ok && out.fixed == "" {
			out.fixed = b.exact(what) // "name@version", compared with the package later
		}
	}
	b.kept += 120
	r.results = append(r.results, out)
	return nil
}

func (s *sarif) add(r *sarifRun) error {
	b := s.b
	e, err := b.start("sarif")
	if err != nil {
		return err
	}
	tool, _, _ := strings.Cut(strings.ToLower(r.tool), " ")
	scanned, named := "", false
	for _, x := range r.results {
		rule := r.rules[x.rule]
		if rule == nil && x.rule == "" && x.index >= 0 && x.index < len(r.list) {
			rule = r.list[x.index]
		}
		var ids []string
		if rule != nil {
			ids = rule.cves
		} else if id := cveID(sarifCVE.FindString(x.rule)); id != "" {
			ids = []string{id}
		}
		f := Finding{}
		if rule != nil {
			f = rule.f
		}
		f.Package, f.Installed, f.Fixed, f.Where = x.pkg, x.installed, x.fixed, x.where
		if x.severity != "" {
			f.Severity = x.severity
		}
		switch {
		case tool == "grype" && rule != nil:
			// The rule of Grype is about one package, but can stand for several versions of it.
			f.Package = cmp.Or(f.Package, rule.help["Package"])
			f.Fixed = cmp.Or(f.Fixed, rule.help["Fix Version"], rule.help["Fixed Version"])
			if name, _, ok := strings.Cut(x.logical, "@sha256:"); ok && scanned == "" {
				scanned = name
			}
		case tool == "snyk":
			if i := strings.LastIndexByte(x.logical, '@'); i > 0 {
				f.Package, f.Installed = x.logical[:i], x.logical[i+1:]
			} else if rule != nil {
				if m := snykHead.FindStringSubmatch(rule.full); m != nil {
					f.Package, f.Installed = m[2], strings.TrimRight(m[3], ".,")
				}
			}
			if name, version, ok := cutLast(f.Fixed, "@"); ok {
				if f.Fixed = version; name != f.Package {
					f.Fixed = "" // it is about the package that brings this one in
				}
			}
		}
		named = named || len(ids) > 0
		if x.left {
			b.ignored(e, ids, f.Package)
			continue
		}
		if len(ids) == 0 {
			e.skip(x.rule)
			b.other(e, Other{x.rule, f.Title, f.Severity, x.where})
			continue
		}
		for _, id := range ids {
			f.CVE = id
			if err := b.add(e, f); err != nil {
				return err
			}
		}
	}
	e.Version = strings.TrimSpace(r.tool + " " + r.version)
	e.Method = tool
	switch {
	case r.failed:
		e.Partial = "The scanner says that it did not finish"
	case !named:
		// The scanners write the same file when they looked for something else only, such as wrong settings.
		e.Partial = "The file does not say whether vulnerabilities were looked for"
	}
	m := r.image
	switch {
	case m.ImageName != "" || len(m.RepoTags) > 0:
		e.Asset, e.Inside = image(cmp.Or(m.ImageName, first(m.RepoTags)), m.ImageID, m.RepoTags, m.RepoDigests)
	case scanned != "":
		e.Asset = Asset{Kind: "image", Name: imageName(scanned)}
	default:
		e.Asset = Asset{Kind: "app"}
	}
	return b.place(e)
}

func cutLast(s, sep string) (before, after string, found bool) {
	if i := strings.LastIndex(s, sep); i > 0 {
		return s[:i], s[i+len(sep):], true
	}
	return s, "", false
}

func (s *sarif) finish() error { return nil } // each run is finished where it ends
