package vex

// Which open findings a statement of a maker is about. "Not affected" hides a flaw, so a finding fits only when nothing
// is left to guess: every package of it on that host is one that the statement names, of the same system, and with the
// named version where one is named. FlawForge knows the packages of a finding by name and installed version, not by
// their format. So only packages of a system (deb, rpm, apk) can be matched.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Package is an installed package behind a finding.
type Package struct {
	Name, Version string
	Wazuh         bool // Wazuh says so
}

// Versions says for one vulnerability which packages are installed on each host. Complete is false when a part is
// left out.
type Versions func(cve string) (on map[string][]Package, complete bool, err error)

const (
	mostAsked = 200  // vulnerabilities of one file whose versions are asked for
	mostHosts = 5000 // as many as one decision takes
)

// Limits of the whole answer. Statements can name the same vulnerability or product again and again, so a small file could
// ask for a large answer.
var (
	mostNamed = 50_000  // hosts
	mostNames = 2 << 20 // bytes of the names of products
)

// VEXFile is what a file says and what it fits here. The file itself is not kept.
type VEXFile struct {
	Format     string         `json:"format"`
	Author     string         `json:"author"`
	File       string         `json:"file"`
	Checksum   string         `json:"checksum"`
	Statements []VEXStatement `json:"statements"`
}

// VEXStatement is one statement of a file.
type VEXStatement struct {
	CVE           string         `json:"cve"`
	Status        string         `json:"status"`
	Justification string         `json:"justification"`
	Note          string         `json:"note"`
	Products      []string       `json:"products" about:"The first ten. Fewer when the file names very many or long ones."`
	More          int            `json:"moreProducts"`
	Hosts         []VEXHost      `json:"hosts" about:"Hosts whose open finding it fits."`
	Left          []VEXUnmatched `json:"left" about:"Why open findings of this vulnerability cannot be matched."`
	Fixed         []string       `json:"fixed" about:"Versions that the maker says are fixed. A hint only."`
	Reason        string         `json:"reason" about:"The note for a decision. Only with hosts of a statement \"not_affected\"."`
}

// VEXHost is a host whose finding fits.
type VEXHost struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// VEXUnmatched counts open findings that cannot be matched, for one reason.
type VEXUnmatched struct {
	Why   string `json:"why"`
	Count int    `json:"count"`
}

type pack struct {
	kind, space, name, version, epoch, distro, why string
}

func purlOf(p Product) (out pack) {
	rest, ok := strings.CutPrefix(p.Purl, "pkg:")
	if !ok {
		return pack{why: "The product is not named as a package (purl)"}
	}
	rest, sub, _ := strings.Cut(rest, "#")
	rest, query, _ := strings.Cut(rest, "?")
	rest, version, _ := strings.Cut(rest, "@")
	parts := strings.Split(strings.TrimLeft(rest, "/"), "/")
	q, err := url.ParseQuery(strings.ReplaceAll(query, "+", "%2B"))
	out.version, _ = url.PathUnescape(version)
	if len(parts) == 3 || len(parts) == 2 {
		out.kind, out.name = strings.ToLower(parts[0]), parts[len(parts)-1]
		out.name, _ = url.PathUnescape(out.name)
		if len(parts) == 3 {
			out.space = strings.ToLower(parts[1])
		}
	}
	out.epoch, out.distro = q.Get("epoch"), strings.ToLower(q.Get("distro"))
	delete(q, "epoch")
	delete(q, "distro")
	switch {
	case p.Why != "":
		out.why = p.Why
	case out.kind != "deb" && out.kind != "rpm" && out.kind != "apk":
		out.why = "Only packages of a system (deb, rpm, apk) can be matched"
	case out.space == "" || out.name == "":
		out.why = "The package name has no system or no name"
	case err != nil || len(q) > 0 || sub != "":
		out.why = "The product is narrowed by something that FlawForge does not know, such as an architecture"
	}
	return out
}

var systems = map[string][]string{"debian": {"debian"}, "ubuntu": {"ubuntu"}, "redhat": {"red hat", "redhat", "rhel"}, "alpine": {"alpine"},
	"rocky": {"rocky"}, "rocky-linux": {"rocky"}, "alma": {"alma"}, "almalinux": {"alma"}, "centos": {"centos"}, "oracle": {"oracle"},
	"fedora": {"fedora"}, "amazon": {"amazon"}, "amzn": {"amazon"}, "suse": {"suse linux", "sles"}, "opensuse": {"opensuse"}, "wolfi": {"wolfi"}, "chainguard": {"chainguard"}}

var (
	release = regexp.MustCompile(`\d+(\.\d+)*`)
	distro  = regexp.MustCompile(`^(?:[a-z]+-?)?(\d+(?:\.\d+)*)$`)
	// How the versions of the packages of a system look. A library of a programming language has no such end.
	ofSystem = map[string]*regexp.Regexp{
		"deb": regexp.MustCompile(`ubuntu|deb\d|-\d[A-Za-z0-9.+~]*$`),
		"rpm": regexp.MustCompile(`-\d[\w.~^+]*\.(el|fc|amzn|oe|azl|cm|ph)\d`),
		"apk": regexp.MustCompile(`-r\d+$`),
	}
)

// onSystem tells whether a package can be one of this operating system.
func (p *pack) onSystem(os string) bool {
	os = strings.ToLower(os)
	order := map[string]triage.Order{"deb": triage.Dpkg, "rpm": triage.Rpm, "apk": triage.Apk}[p.kind]
	if triage.OrderOf(os) != order || !slices.ContainsFunc(systems[p.space], func(name string) bool { return strings.Contains(os, name) }) {
		return false
	}
	if p.distro == "" {
		return true
	}
	m, has := distro.FindStringSubmatch(p.distro), release.FindString(os)
	return m != nil && (has == m[1] || strings.HasPrefix(has, m[1]+"."))
}

func (p *pack) is(version string) bool {
	if p.version == "" {
		return ofSystem[p.kind].MatchString(version)
	}
	if p.epoch != "" && p.epoch != "0" {
		return version == p.epoch+":"+p.version
	}
	return version == p.version
}

// same tells whether two products are the same package, whatever the version.
func (p *pack) same(o *pack) bool {
	return p.kind == o.kind && p.space == o.space && p.name == o.name
}

// unfit says why a finding does not fit the products, or nothing when it does.
func unfit(products []pack, os string, names []string, installed []Package) string {
	var on []pack
	for _, p := range products {
		if p.why == "" && p.onSystem(os) {
			on = append(on, p)
		}
	}
	switch {
	case len(on) == 0:
		return "No product of the statement is a package of the system of this host"
	case len(installed) == 0:
		return "No scanner says which version is installed"
	}
	for _, name := range names {
		if !slices.ContainsFunc(installed, func(x Package) bool { return x.Name == name }) {
			return "No scanner says which version is installed"
		}
	}
	for _, x := range installed {
		if !slices.ContainsFunc(on, func(p pack) bool { return p.name == x.Name }) {
			return "The vulnerability is also reported in a package that the statement does not name"
		}
		if !slices.ContainsFunc(on, func(p pack) bool { return p.name == x.Name && p.is(x.Version) }) {
			return "The installed version is not the named one, or does not look like a package of the system"
		}
	}
	return ""
}

// cut shortens a text to a length as browsers count it.
func cut(s string, most int) string {
	units := 0
	for i, r := range s {
		if units += utf16.RuneLen(r); units > most {
			return s[:i]
		}
	}
	return s
}

// Fit tells for each statement of a file which open findings it fits.
func Fit(w *app.World, data []byte, file string, versions Versions) (*VEXFile, error) {
	doc, err := Parse(data)
	if err != nil {
		return nil, &app.Error{Status: 400, Text: err.Error()}
	}
	sum := sha256.Sum256(data)
	out := &VEXFile{Format: doc.Format, Author: doc.Author, File: cut(text(file), 200), Checksum: hex.EncodeToString(sum[:]), Statements: []VEXStatement{}}
	products := make([][]pack, len(doc.Statements))
	// What the file also says otherwise about a package counts against "not affected".
	otherwise := map[string][]pack{}
	for n, c := range doc.Statements {
		for _, p := range c.Products {
			products[n] = append(products[n], purlOf(p))
		}
		if c.Status != NotAffected {
			otherwise[c.CVE] = append(otherwise[c.CVE], products[n]...)
		}
	}
	type versionsOf struct {
		on       map[string][]Package
		complete bool
	}
	asked := map[string]versionsOf{}
	named, names := 0, 0
	fits := func(name string, list []string) bool {
		if len(list) >= 10 || names+len(name) > mostNames {
			return false
		}
		names += len(name)
		return true
	}
	for n, c := range doc.Statements {
		s := VEXStatement{CVE: c.CVE, Status: c.Status, Justification: c.Justification, Note: c.Note, Products: []string{}, Hosts: []VEXHost{}, Left: []VEXUnmatched{}, Fixed: []string{}}
		for k, p := range c.Products {
			if fits(p.Purl, s.Products) {
				s.Products = append(s.Products, p.Purl)
			} else {
				s.More++
			}
			if v := products[n][k]; c.Status == Fixed && v.why == "" && v.version != "" {
				if text := v.name + " " + v.version + " (" + v.space + ")"; fits(text, s.Fixed) {
					s.Fixed = append(s.Fixed, text)
				}
			}
		}
		left := map[string]int{}
		if i := w.Inv.CVE(c.CVE); i >= 0 {
			var open []int
			for p := int(w.Inv.First[i]); p < int(w.Inv.First[i+1]); p++ {
				if applied := w.Sum.Applied[i]; applied == nil || applied[p-int(w.Inv.First[i])] == nil {
					open = append(open, p)
				}
			}
			has, ok := asked[c.CVE]
			if !ok && len(open) > 0 && len(asked) < mostAsked {
				has.on, has.complete, err = versions(c.CVE)
				if err != nil {
					return nil, err
				}
				asked[c.CVE], ok = has, true
			}
			for _, p := range open {
				h := &w.Inv.Hosts[w.Inv.On[p]]
				why := ""
				switch usable := slices.DeleteFunc(slices.Clone(products[n]), func(p pack) bool { return p.why != "" }); {
				case c.Status != NotAffected && c.Status != Fixed:
					continue // nothing is done with it
				case len(usable) == 0 && len(products[n]) > 0:
					why = products[n][0].why
				case len(usable) == 0:
					why = "The statement names no product"
				case !ok:
					why = fmt.Sprintf("The file has more than %d vulnerabilities that are open here: upload it in parts", mostAsked)
				case !has.complete:
					why = "The installed versions are not known completely now"
				case c.Status == Fixed:
					// A hint: it is shown where the package is, whatever version is there.
					if slices.ContainsFunc(has.on[h.ID], func(x Package) bool {
						return slices.ContainsFunc(usable, func(p pack) bool { return p.name == x.Name && p.onSystem(h.OS) })
					}) {
						why = ""
					} else {
						continue
					}
				case slices.ContainsFunc(otherwise[c.CVE], func(o pack) bool {
					return slices.ContainsFunc(usable, func(p pack) bool { return p.same(&o) })
				}):
					why = "The file says something else about this package too"
				default:
					why = unfit(usable, h.OS, w.Inv.NamesAt(i, p), has.on[h.ID])
					if why == "" && w.Inv.Of(p)&triage.ByWazuh != 0 && !slices.ContainsFunc(has.on[h.ID], func(x Package) bool { return x.Wazuh }) {
						why = "No scanner says which version is installed"
					}
				}
				switch {
				case why != "":
					left[why]++
				case len(s.Hosts) >= mostHosts:
					left[fmt.Sprintf("One decision takes up to %d hosts: upload the file again after it", mostHosts)]++
				case named >= mostNamed:
					left[fmt.Sprintf("One answer names up to %d hosts: upload the file in parts", mostNamed)]++
				default:
					named++
					s.Hosts = append(s.Hosts, VEXHost{h.ID, h.Name})
				}
			}
		}
		for _, why := range slices.Sorted(maps.Keys(left)) {
			s.Left = append(s.Left, VEXUnmatched{why, left[why]})
		}
		if c.Status == NotAffected && len(s.Hosts) > 0 {
			author := out.Author
			if author == "" {
				author = "an author that the file does not name"
			}
			s.Reason = fmt.Sprintf("Not affected according to %s. VEX file %s, SHA-256 %s.", cut(author, 200), out.File, out.Checksum)
			if c.Note != "" {
				s.Reason = cut(s.Reason+" The maker says: "+c.Note, 1000)
			}
		}
		out.Statements = append(out.Statements, s)
	}
	return out, nil
}
