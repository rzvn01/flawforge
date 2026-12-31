package report

import (
	"cmp"
	"encoding/json"
	"maps"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	osvFixed = 200
)

type osv struct {
	b            *builder
	e            *entry
	known, image bool
	sources      int // that were read before this one
	os           string
	layers       []string

	cut map[int]bool
}

type osvPackage struct {
	Name, Version, Ecosystem, Commit string
	System                           string               `json:"os_package_name"`
	Origin                           *struct{ Index int } `json:"image_origin_details"`
}
type osvGroup struct {
	IDs, Aliases []string
	Severity     string `json:"max_severity"`
	Analysis     map[string]struct {
		Called      *bool
		Unimportant bool
	} `json:"experimental_analysis"`
}

type osvRecord struct {
	f        Finding
	cves     []string
	priority string
	word     string
	rated    bool
	score    *float64

	cut, unimportant, elsewhere bool
}

func (o *osv) field(x *jsonIn, name string) (err error) {
	switch name {
	case "results":
		if o.e == nil {
			if o.e, err = o.b.start("osv-scanner"); err != nil {
				return err
			}
		}
		if t, err := x.token(); err != nil {
			return err
		} else if t != json.Delim('[') {
			return errUnknown
		}
		for x.d.More() {
			if x.src.items++; x.src.items > mostWork {
				return errWork
			}
			if err := o.source(x); err != nil {
				return err
			}
		}
		_, err = x.token()
		return err
	case "experimental_config":
		o.known = true
	case "image_metadata":
		return x.object(func(name string) error {
			o.image = true
			switch name {
			case "os":
				return x.into(&o.os)
			case "layer_metadata":
				o.layers = nil
				return x.array(func() error {
					var l struct {
						ID string `json:"diff_id"`
					}
					if err := x.into(&l); err != nil {
						return err
					}
					o.layers = append(o.layers, o.b.short(layer(l.ID)))
					if o.b.kept += 16; o.b.kept > mostKept {
						return errKept
					}
					return nil
				})
			}
			return x.skip()
		})
	}
	return x.skip()
}

func (o *osv) source(x *jsonIn) error {
	var source struct{ Path, Type string }
	packages, before := false, 0 // places of the sources before this one
	if o.e != nil && o.e.Packages != nil {
		before = len(o.e.Packages.Kinds)
	}
	err := x.object(func(name string) error {
		switch name {
		case "source":
			return x.into(&source)
		case "packages":
			packages = true
			return x.array(func() error { return o.pack(x, source.Path) })
		}
		return x.skip()
	})
	o.known = o.known || packages && source.Type != ""
	if err != nil {
		return err
	}
	// The path can stand behind the packages.
	if where := o.b.exact(oneLine(source.Path)); where != "" && !WasCut(where) && o.e != nil && o.e.Packages != nil {
		kinds, unnamed := o.e.Packages.Kinds[before:], o.unnamed()
		for i, place := range kinds {
			if kind, ok := strings.CutSuffix(place, unnamed); ok {
				kinds[i] = kind + " " + where // a file that comes twice has two entries
			}
		}
	}
	o.sources++
	return nil
}

// unnamed is the end of a place while the file has not said its path yet. It ends like one that nobody knows.
func (o *osv) unnamed() string { return " " + strconv.Itoa(o.sources) + " " + NoPlace }

func (o *osv) pack(x *jsonIn, where string) error {
	var p osvPackage
	var groups []osvGroup
	records, held := map[string]*osvRecord{}, 0
	hold := func(size int) error {
		held += size
		if o.b.kept += size; o.b.kept > mostKept {
			return errKept
		}
		return nil
	}
	err := x.object(func(name string) error {
		switch name {
		case "package":
			return x.into(&p)
		case "groups":
			return x.array(func() error {
				var g osvGroup
				if err := x.into(&g); err != nil {
					return err
				}
				groups = append(groups, o.keep(&g))
				return hold(200 + 48*(len(g.IDs)+len(g.Aliases)) + 100*len(g.Analysis))
			})
		case "vulnerabilities":
			return x.array(func() error {
				id, r, err := o.record(x, &p)
				if err != nil {
					return err
				}
				records[o.b.short(id)] = r
				return hold(2*findingSize + 48*len(r.cves))
			})
		}
		return x.skip()
	})
	if err != nil {
		return err
	}
	base := Finding{Package: cmp.Or(p.System, p.Name), Installed: cmp.Or(p.Version, p.Commit), Where: where}
	if p.System != "" {
		if base.Where = ""; p.Origin != nil {
			base.Where = "layer " + strconv.Itoa(p.Origin.Index)
		}
	} else if folder, ok := strings.CutSuffix(where, "/.git"); ok && folder != "" {
		base.Package = cmp.Or(base.Package, path.Base(folder))
	}
	// The place says of which kind it is, such as "npm", so that nothing is compared with a package of the same name of
	// another kind. Those of the system are in one list, all others in the file where they were found.
	place, _, _ := strings.Cut(strings.ToLower(p.Ecosystem), ":")
	if place = strings.ReplaceAll(place, " ", "-"); p.System == "" {
		place += o.unnamed()
	}
	o.b.installed(o.e, place, base.Package, base.Installed)
	for i := range groups {
		if err := o.group(&groups[i], records, base); err != nil {
			return err
		}
	}
	for _, id := range slices.Sorted(maps.Keys(records)) {
		if err := o.group(&osvGroup{IDs: []string{id}}, records, base); err != nil {
			return err
		}
	}
	o.b.kept -= held
	return nil
}

// keep makes the texts of a group short, because it is needed until the package ends.
func (o *osv) keep(g *osvGroup) osvGroup {
	out := osvGroup{Severity: o.b.short(g.Severity), Analysis: maps.Clone(g.Analysis)}
	clear(out.Analysis)
	for id, a := range g.Analysis {
		out.Analysis[o.b.short(id)] = a
	}
	for _, id := range g.IDs {
		out.IDs = append(out.IDs, o.b.short(id))
	}
	for _, id := range g.Aliases {
		out.Aliases = append(out.Aliases, o.b.short(id))
	}
	return out
}

func (o *osv) record(x *jsonIn, p *osvPackage) (id string, r *osvRecord, err error) {
	r = &osvRecord{}
	var others, upstream, related, links []string
	details, published := "", ""
	err = x.object(func(name string) error {
		switch name {
		case "id":
			return x.into(&id)
		case "aliases":
			return x.into(&others)
		case "upstream":
			return x.into(&upstream)
		case "related":
			return x.into(&related)
		case "summary":
			return x.into(&r.f.Title)
		case "details":
			return x.into(&details)
		case "published":
			return x.into(&published)
		case "references":
			return x.array(func() error {
				var l struct{ URL string }
				err := x.into(&l)
				if len(links) < 100 && len(l.URL) <= 1000 { // see builder.links
					links = append(links, l.URL)
				}
				return err
			})
		case "severity":
			return x.array(func() error {
				var s struct{ Type, Score string }
				err := x.into(&s)
				if s.Type == "Ubuntu" {
					r.priority = level(s.Score)
				} else if strings.HasPrefix(s.Type, "CVSS_") {
					r.rated = true
					if v := cvss3(s.Score); v != nil && (r.score == nil || *v > *r.score) {
						r.score = v
					}
				}
				return err
			})
		case "database_specific":
			return x.object(func(name string) error {
				if name != "severity" {
					return x.skip()
				}
				var s string
				err := x.into(&s)
				r.word = level(s)
				return err
			})
		case "affected":
			return x.array(func() error { return o.affected(x, p, r) })
		}
		return x.skip()
	})
	if err != nil {
		return id, r, err
	}
	if strings.HasPrefix(id, "USN-") {
		upstream = append(upstream, related...)
	}
	r.cves = osvCVEs(append(append([]string{id}, others...), upstream...))
	r.f.Title, r.f.Published = o.b.short(r.f.Title), when(published)
	r.f.Links, r.f.Cut = o.b.links([]string{"https://osv.dev/" + id}, links)
	r.f.describe(o.b, details)
	return id, r, nil
}
func osvCVEs(names []string) (out []string) {
	if id := cveID(names[0]); id != "" {
		return []string{id}
	}
	seen := map[string]bool{}
	for _, n := range names {
		if id := cveID(n); id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}
func (o *osv) affected(x *jsonIn, p *osvPackage, r *osvRecord) error {
	var of struct{ Name, Ecosystem string }
	other, unimportant, cut := false, false, false
	var fixes []string
	err := x.object(func(name string) error {
		switch {
		case name == "package":
			err := x.into(&of)
			other = of.Name != p.Name || osvRelease(of.Ecosystem) != osvRelease(p.Ecosystem)
			return err
		case name == "ecosystem_specific":
			return x.object(func(name string) error {
				if name != "urgency" && name != "ubuntu_priority" {
					return x.skip()
				}
				var word string
				err := x.into(&word)
				unimportant = unimportant || word == "unimportant" || word == "negligible"
				return err
			})
		case name == "ranges" && !other:
			return x.array(func() error {
				kind, more := "", false
				var list []string
				err := x.object(func(name string) error {
					switch name {
					case "type":
						return x.into(&kind)
					case "events":
						return x.array(func() error {
							var event struct{ Fixed string }
							err := x.into(&event)
							if event.Fixed == "" {
								return err
							}
							if more = more || len(list) == 100; !more {
								// One that is too long cannot be compared, so the finding has none.
								if fixed := oneLine(event.Fixed); len(fixed) > shortText {
									more = true
								} else {
									list = append(list, o.b.short(fixed))
								}
							}
							return err
						})
					}
					return x.skip()
				})
				if kind == "GIT" || len(list) == 0 && !more {
					return err
				}
				if cut = cut || more || len(fixes) >= 100; !cut {
					fixes = append(fixes, list...)
				}
				return err
			})
		}
		return x.skip()
	})
	if other || of.Name == "" {
		r.elsewhere = r.elsewhere || unimportant
		return err
	}
	r.unimportant, r.cut = r.unimportant || unimportant, r.cut || cut
	for _, v := range fixes {
		v = oneLine(v)
		r.f.Fixed = o.b.join(r.f.Fixed, clip(v, shortText))
		r.cut = r.cut || !osvHas(r.f.Fixed, v)
	}
	return err
}

func osvHas(list, item string) bool {
	return item == "" || strings.Contains(", "+list+", ", ", "+item+", ")
}

func osvRelease(ecosystem string) string {
	if strings.HasPrefix(ecosystem, "Ubuntu") {
		return strings.ReplaceAll(strings.ReplaceAll(ecosystem, ":Pro", ""), ":LTS", "")
	}
	return ecosystem
}
func (o *osv) group(g *osvGroup, records map[string]*osvRecord, base Finding) error {
	called := len(g.Analysis) == 0
	for _, a := range g.Analysis {
		called = called || a.Called == nil || *a.Called
	}
	var list []*osvRecord
	var cves []string
	priority := ""
	for _, id := range g.IDs {
		r := records[id]
		if r == nil {
			continue
		}
		delete(records, id)
		if g.Analysis[id].Unimportant && (r.unimportant || !r.elsewhere) {
			r.priority = "Low"
		}
		if rank(r.priority) > rank(priority) {
			priority = r.priority
		}
		list = append(list, r)
		cves = append(cves, r.cves...)
	}
	if !called {
		return nil
	}
	if len(cves) == 0 {
		cves = append(cves, g.IDs...)
		cves = append(cves, g.Aliases...)
	}
	names := slices.Concat(g.IDs, g.Aliases)
	// Several databases can describe the same flaw. The name of GitHub is the one that other scanners use too.
	slices.SortStableFunc(names, func(a, b string) int {
		return cmp.Compare(strings.Count(b, "GHSA-"), strings.Count(a, "GHSA-"))
	})
	ids, also := []string(nil), []string(nil)
	if len(names) > 0 {
		ids, also = flawIDs(names)
	}
	if cves = osvCVEs(append([]string{""}, cves...)); len(cves) == 0 {
		cves, also = ids, nil
	}
	if len(cves) == 0 {
		o.e.skip(slices.Concat(g.IDs, g.Aliases)...)
		return nil
	}
	if len(list) == 0 {
		list = append(list, &osvRecord{})
	}
	most, _ := strconv.ParseFloat(g.Severity, 64)
	slices.SortStableFunc(list, func(a, b *osvRecord) int { return cmp.Compare(len(a.cves), len(b.cves)) })
	for _, r := range list {
		f := r.f
		f.Also = also
		f.Package, f.Installed, f.Where = base.Package, base.Installed, base.Where
		f.Score, f.Severity = score(most), r.priority
		if len(cves) == 1 {
			f.Severity = priority
		} else if len(list) > 1 && r.score != nil {
			f.Score = r.score
		} else if len(list) > 1 && !r.rated {
			f.Score = nil
		}
		if f.Severity == "" && f.Score == nil {
			f.Severity = r.word
		}
		if len(r.cves) == 0 {
			r.cves = cves
		}
		for _, id := range r.cves {
			f.CVE = id
			if err := o.b.add(o.e, f); err != nil {
				return err
			}
			at := o.e.index[key(o.b.short(id), o.b.exact(f.Package), o.b.exact(f.Installed))]
			if r.cut || !osvHas(o.e.Findings[at].Fixed, f.Fixed) {
				if o.cut == nil {
					o.cut = map[int]bool{}
				}
				o.cut[at] = true
			}
		}
	}
	return nil
}

var cvss3Weights = map[string]float64{
	"AV:N": 0.85, "AV:A": 0.62, "AV:L": 0.55, "AV:P": 0.2, "AC:L": 0.77, "AC:H": 0.44, "PR:N": 0.85, "PR:L": 0.62, "PR:H": 0.27,
	"UI:N": 0.85, "UI:R": 0.62, "S:U": 1, "S:C": 1, "C:H": 0.56, "C:L": 0.22, "C:N": 0, "I:H": 0.56, "I:L": 0.22, "I:N": 0, "A:H": 0.56, "A:L": 0.22, "A:N": 0,
}

func cvss3(vector string) *float64 {
	rest, ok := strings.CutPrefix(vector, "CVSS:3.")
	if !ok || len(rest) > 200 {
		return nil
	}
	has, elsewhere := map[string]float64{}, strings.Contains(rest, "/S:C")
	for _, m := range strings.Split(rest, "/")[1:] {
		if w, ok := cvss3Weights[m]; ok {
			if elsewhere && m == "PR:L" {
				w = 0.68
			} else if elsewhere && m == "PR:H" {
				w = 0.5
			}
			name, _, _ := strings.Cut(m, ":")
			has[name] = w
		}
	}
	if len(has) != 8 {
		return nil
	}
	lost := 1 - (1-has["C"])*(1-has["I"])*(1-has["A"])
	impact, all := 6.42*lost, 1.0
	if elsewhere {
		impact, all = 7.52*(lost-0.029)-3.25*math.Pow(lost-0.02, 15), 1.08
	}
	if lost == 0 {
		return nil
	}
	total := min(all*(impact+8.22*has["AV"]*has["AC"]*has["PR"]*has["UI"]), 10)
	return score(math.Ceil(math.Round(total*100_000)/10_000) / 10)
}

var osvSystems = strings.NewReplacer("Debian GNU/Linux", "Debian", "Alpine Linux v", "Alpine ")

func (o *osv) finish() error {
	if o.e == nil || !o.known {
		return errUnknown
	}
	e := o.e
	e.Asset.Kind = "app"
	if o.image {
		e.Asset.Kind, e.Asset.OS = "image", osvSystems.Replace(o.os)
	}
	for i := range e.Findings {
		f := &e.Findings[i]
		if o.cut[i] || utf8.RuneCountInString(f.Fixed) > osvFixed {
			f.Fixed = ""
		}
		if number, ok := strings.CutPrefix(f.Where, "layer "); ok {
			f.Where = ""
			for n := range strings.SplitSeq(number, ", layer ") {
				if at, err := strconv.Atoi(n); err == nil && at >= 0 && at < len(o.layers) {
					f.Where = o.b.join(f.Where, o.layers[at])
				}
			}
		}
	}
	e.worth(Unknown)
	return o.b.place(e)
}
