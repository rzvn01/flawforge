package report

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// trivy reads the JSON report of an image, a file system, a repository, a virtual machine, a package list or a cluster.
type trivy struct {
	b                          *builder
	e                          *entry
	version, name, kind        string
	scanned                    time.Time
	about                      trivyMetadata
	seen                       trivySeen
	cluster                    string
	resources, inCluster, none bool
}

type trivyMetadata struct {
	OS          struct{ Family, Name string }
	ImageID     string
	RepoTags    []string
	RepoDigests []string
	RepoURL     string
	ImageConfig struct{ Architecture, Created string }
}

// trivySeen tells what was scanned for.
type trivySeen struct {
	packages, other bool
	unlisted        bool // a result without the list of its packages
	target          string
}

// judge says what the list of packages is worth. It is complete by default; an option leaves it out.
func (s *trivySeen) judge(e *entry) {
	if e != nil && s.unlisted {
		e.worth(Unknown)
	} else if e != nil {
		e.worth(Complete)
	}
}

type trivyVulnerability struct {
	VulnerabilityID, PkgName, PkgPath, InstalledVersion, FixedVersion, Status string
	VendorIDs                                                                 few[string]
	Layer                                                                     struct{ Digest, DiffID string }
	SeveritySource, PrimaryURL, Title, Description, Severity, PublishedDate   string
	CVSS                                                                      map[string]trivyScore
	References                                                                few[string]
}

type trivyPackage struct {
	Name, Version, Release string
	Epoch                  int
	FilePath               string // of a package that was found by itself, and not in a list of packages
}

// read takes only what is needed: the rest of an entry, such as a list of its files, can be larger than a value may be.
func (p *trivyPackage) read(x *jsonIn) error {
	return x.object(func(name string) error {
		switch name {
		case "Name":
			return x.into(&p.Name)
		case "Version":
			return x.into(&p.Version)
		case "Release":
			return x.into(&p.Release)
		case "Epoch":
			return x.into(&p.Epoch)
		case "FilePath":
			return x.into(&p.FilePath)
		}
		return x.skip()
	})
}

// installed is the version as it is in the findings.
func (p *trivyPackage) installed() string {
	v := p.Version
	if p.Release != "" {
		v += "-" + p.Release
	}
	if p.Epoch != 0 {
		v = strconv.Itoa(p.Epoch) + ":" + v
	}
	return v
}

type trivyScore struct{ V2Score, V3Score, V40Score float64 }

func (t *trivy) field(x *jsonIn, name string) (err error) {
	switch name {
	case "Trivy":
		var v struct{ Version string }
		err = x.into(&v)
		t.version = v.Version
	case "CreatedAt":
		var s string
		err = x.into(&s)
		t.scanned = when(s)
	case "ArtifactName":
		return x.into(&t.name)
	case "ArtifactType":
		return x.into(&t.kind)
	case "Metadata":
		return x.into(&t.about)
	case "ClusterName":
		t.inCluster = true
		return x.into(&t.cluster)
	case "Results":
		if t.e == nil {
			if t.e, err = t.b.start("trivy"); err != nil {
				return err
			}
		}
		return t.results(x, t.e, &t.seen)
	case "Resources", "Vulnerabilities": // the second in old versions
		t.resources = true
		return x.array(func() error { return t.resource(x) })
	case "Findings":
		return fail("This is the summary of a cluster scan, which mixes the images of a workload. Create the report with --report all.")
	default:
		return x.skip()
	}
	return err
}

func (t *trivy) results(x *jsonIn, e *entry, seen *trivySeen) error {
	return x.array(func() error {
		var target, class, kind string
		packages, listed := false, false
		err := x.object(func(name string) error {
			switch name {
			case "Target":
				return x.into(&target)
			case "Class":
				return x.into(&class)
			case "Type":
				return x.into(&kind)
			case "Vulnerabilities":
				packages = true
				where := ""
				if class == "lang-pkgs" { // the file that lists the packages
					where = target
				}
				return x.array(func() error { return t.vulnerability(x, e, where) })
			case "Packages":
				listed = true
				return x.array(func() error {
					var p trivyPackage
					if err := p.read(x); err != nil {
						return err
					}
					place := cmp.Or(kind, class)
					switch {
					case class != "lang-pkgs": // the system has one list
					case p.FilePath != "":
						place += " " + folderOf(p.FilePath)
					case target == "":
						place += " " + NoPlace // nobody can tell whether its folder was looked at
					default:
						place += " " + target
					}
					t.b.installed(e, place, p.Name, p.installed())
					t.b.copy(e, place, p.Name, p.FilePath)
					return nil
				})
			case "ExperimentalModifiedFindings": // with --show-suppressed: what an ignore file or a VEX document took away
				return x.array(func() error {
					var m struct {
						Type    string
						Finding struct {
							VulnerabilityID string
							VendorIDs       []string
							PkgName         string
						}
					}
					if err := x.into(&m); err != nil {
						return err
					}
					ids, _ := flawIDs(append([]string{m.Finding.VulnerabilityID}, m.Finding.VendorIDs...))
					t.b.ignored(e, ids, m.Finding.PkgName)
					return nil
				})
			}
			return x.skip()
		})
		if class == "os-pkgs" || class == "lang-pkgs" || packages {
			seen.unlisted = seen.unlisted || !listed
			seen.packages = true
			if class != "lang-pkgs" {
				seen.target = cmp.Or(seen.target, target)
			}
		} else if class != "" {
			seen.other = true
		}
		return err
	})
}

func (t *trivy) vulnerability(x *jsonIn, e *entry, where string) error {
	var v trivyVulnerability
	if err := x.into(&v); err != nil {
		return err
	}
	ids, also := flawIDs(append([]string{v.VulnerabilityID}, v.VendorIDs...))
	if v.Status == "not_affected" {
		t.b.ignored(e, ids, v.PkgName)
		return nil
	}
	if len(ids) == 0 {
		e.skip(slices.Concat([]string{v.VulnerabilityID}, v.VendorIDs)...)
		return nil
	}
	f := Finding{
		Also: also, Package: v.PkgName, Installed: v.InstalledVersion, Fixed: v.FixedVersion, NoFix: reason(v.Status),
		Severity: level(v.Severity), Score: trivyCVSS(v.CVSS, v.SeveritySource),
		Title: v.Title, Description: v.Description, Published: when(v.PublishedDate), Where: cmp.Or(v.PkgPath, where, layer(cmp.Or(v.Layer.Digest, v.Layer.DiffID))),
	}
	f.Links, f.Cut = t.b.links([]string{v.PrimaryURL}, v.References)
	for _, id := range ids {
		f.CVE = id
		if err := t.b.add(e, f); err != nil {
			return err
		}
	}
	return nil
}

// flawIDs are the CVEs of a flaw. One that has none yet goes by the first of its other names. With a CVE, also has these
// names: an earlier report can have used one of them.
func flawIDs(names []string) (ids, also []string) {
	for _, n := range names[:min(len(names), 100)] {
		if n = otherID(n); n != "" && !slices.Contains(also, n) && len(also) < 10 {
			also = append(also, n)
		}
	}
	if ids = cveIDs(names); len(ids) == 0 && len(also) > 0 {
		return also[:1:1], nil
	}
	return ids, also
}

var otherName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{1,15}(-[A-Za-z0-9.:_]{1,40}){1,6}$`)

// otherID is a name of a flaw that is no CVE, such as GHSA-xxxx-xxxx-xxxx, or nothing when it does not look like one.
func otherID(s string) string {
	if s = strings.TrimSpace(s); len(s) > 64 || !otherName.MatchString(s) {
		return ""
	}
	kind, rest, _ := strings.Cut(s, "-")
	// Debian gives a TEMP to what waits for its CVE, and changes it again and again.
	if kind = strings.ToUpper(kind); kind == "CVE" || kind == "TEMP" {
		return ""
	}
	return kind + "-" + rest
}

// cveIDs keeps the first identifier when it is a CVE, and otherwise all of its other names that are one.
func cveIDs(names []string) []string {
	if id := cveID(names[0]); id != "" {
		return []string{id}
	}
	var out []string
	for _, n := range names[1:] {
		if id := cveID(n); id != "" && !slices.Contains(out, id) && len(out) < 100 {
			out = append(out, id)
		}
	}
	return out
}

// trivyCVSS takes the newest version of CVSS any source has, from the source of the severity if possible.
func trivyCVSS(all map[string]trivyScore, source string) *float64 {
	order := []string{source, "nvd", "ghsa", "redhat"}
	rest := make([]string, 0, len(all))
	for name := range all {
		rest = append(rest, name)
	}
	slices.Sort(rest)
	order = append(order, rest...)
	for _, of := range []func(trivyScore) float64{
		func(s trivyScore) float64 { return s.V40Score },
		func(s trivyScore) float64 { return s.V3Score },
		func(s trivyScore) float64 { return s.V2Score },
	} {
		for _, name := range order {
			if s := score(of(all[name])); s != nil {
				return s
			}
		}
	}
	return nil
}

// resource is one image of a workload, a node or a part of the control plane.
func (t *trivy) resource(x *jsonIn) error {
	e, err := t.b.start("trivy")
	if err != nil {
		return err
	}
	var r struct{ Namespace, Kind, Name, Error string }
	var about []trivyMetadata
	var seen trivySeen
	err = x.object(func(name string) error {
		switch name {
		case "Namespace":
			return x.into(&r.Namespace)
		case "Kind":
			return x.into(&r.Kind)
		case "Name":
			return x.into(&r.Name)
		case "Error":
			return x.into(&r.Error)
		case "Metadata":
			return x.into(&about)
		case "Results":
			return t.results(x, e, &seen)
		}
		return x.skip()
	})
	if err != nil {
		return err
	}
	seen.judge(e)
	if !seen.packages {
		t.none = t.none || seen.other
		return nil // a configuration check, or a scan that failed: nothing is known about packages
	}
	if len(about) == 0 {
		about = make([]trivyMetadata, 1)
	}
	m := about[0]
	named, _, _ := strings.Cut(seen.target, " (")
	workload := strings.TrimPrefix(r.Namespace+"/"+r.Kind+"/"+r.Name, "/")
	switch {
	case strings.HasPrefix(r.Kind, "Node"):
		e.Asset = Asset{Kind: "host", Name: r.Name}
	case m.ImageID != "" || len(m.RepoTags)+len(m.RepoDigests) > 0 || named != "":
		if named == "" && len(m.RepoTags) == 0 && len(m.RepoDigests) > 0 {
			named = m.RepoDigests[0]
		}
		e.Asset, _ = image(cmp.Or(named, first(m.RepoTags), m.ImageID), m.ImageID, m.RepoTags, m.RepoDigests)
		e.Asset.Used, e.Asset.Built = []string{workload}, when(m.ImageConfig.Created)
	default:
		e.Asset = Asset{Kind: "app", Name: workload}
	}
	e.Asset.OS = osName(m.OS.Family, m.OS.Name)
	if r.Error != "" {
		e.Partial = "Trivy reported an error: " + r.Error
	}
	return t.b.place(e)
}

func first(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return list[0]
}

func (t *trivy) finish() error {
	if t.inCluster || t.resources {
		if t.none {
			t.b.nothing = fail("This is a Trivy report of a configuration check. Create one with --scanners vuln --report all.")
		}
		if !t.resources {
			t.b.nothing = fail("This Trivy report covers nothing of the cluster. Create one with --scanners vuln --report all.")
		}
		return nil
	}
	t.seen.judge(t.e)
	if t.seen.other && !t.seen.packages {
		return fail("This is a Trivy report of a configuration, secret or license check. Create one with --scanners vuln.")
	}
	e := t.e
	if e == nil {
		var err error
		if e, err = t.b.start("trivy"); err != nil {
			return err
		}
	}
	e.Version, e.Scanned = t.version, t.scanned
	if !t.seen.packages {
		e.Partial = "Trivy found no packages at all"
	}
	m := t.about
	isImage := m.ImageID != "" || len(m.RepoTags)+len(m.RepoDigests) > 0
	switch {
	case t.kind == "container_image" || t.kind != "vm" && isImage:
		name := t.name
		if t.kind != "container_image" { // the name is the file of the package list
			name = cmp.Or(first(m.RepoTags), first(m.RepoDigests), t.name)
		}
		if e.Asset, e.Inside = image(name, m.ImageID, m.RepoTags, m.RepoDigests); name != t.name {
			e.Inside = t.name
		}
		e.Asset.Built = when(m.ImageConfig.Created)
		e.Asset.Platform = m.ImageConfig.Architecture
	case t.kind == "vm" || t.kind == "filesystem" && m.OS.Family != "":
		e.Asset = Asset{Kind: "host", Name: t.name}
	case t.kind == "repository":
		// The address of the repository comes from the files that were scanned.
		if e.Asset = (Asset{Kind: "app", Name: cmp.Or(m.RepoURL, t.name)}); m.RepoURL != "" && m.RepoURL != t.name {
			e.Inside = t.name
		}
	default:
		e.Asset = Asset{Kind: "app", Name: t.name}
	}
	e.Asset.OS = osName(m.OS.Family, m.OS.Name)
	return t.b.place(e)
}
