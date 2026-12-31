package report

import (
	"cmp"
	"encoding/json"
	"maps"
	"net/netip"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	vulsSure     = 80
	vulsPackages = 2000
	vulsServers  = 5000
	vulsKinds    = 90
	vulsUnsure   = "Uncertain: the confidence of Vuls is "
	vulsPatterns = 1 << 18
	vulsSteps    = 1 << 28
)

type vuls struct {
	b *builder
	e *entry

	uuid, name, family, release string
	mode, via                   string
	scanned, reported           string
	scanner, reporter           string
	container                   struct{ ContainerID, Name string }
	addresses                   [2][]string
	image                       struct {
		Name string `json:"TRIVY_IMAGE_NAME"`
		Tag  string `json:"TRIVY_IMAGE_TAG"`
	}
	kernel struct {
		Release        string
		RebootRequired bool
	}
	trouble, warning string
	windowsKB, maven bool
	foreign, hidden  bool
	unused           bool // see vulsIgnored
	libraries        int
	servers          map[string]vulsServer

	versions, plugins map[string]string
	flaws             []vulsFlaw
	listed, compared  bool
	seen              vulsSeen
	filter            struct {
		score                float64
		confidence           int
		onlyFixed, onlyKnown bool
	}
	ignored map[string]*vulsIgnored
	cves    map[string]vulsTimes
	cwes    map[string]bool
	dict    []string
}

type vulsTimes struct{ confidence, entries int32 }

type vulsServer struct {
	address, left, site, method string
	hidden                      bool
}

type vulsIgnored struct {
	cves     map[string]bool
	patterns []string
	unused   bool // some of the patterns are too long or too much work, so what they leave out is listed
}

type vulsPattern struct {
	*regexp.Regexp
	size int
}

type vulsFlaw struct{ first, system, plugins, end int32 }

type vulsSeen struct {
	any        bool
	score      float64
	confidence int
	unfixed    bool
}

func (v *vuls) field(x *jsonIn, name string) (err error) {
	if v.e == nil {
		if v.e, err = v.b.start("vuls"); err != nil {
			return err
		}
	}
	switch name {
	case "serverUUID":
		return x.into(&v.uuid)
	case "serverName":
		return x.into(&v.name)
	case "family":
		return x.into(&v.family)
	case "release":
		return x.into(&v.release)
	case "scanMode":
		return x.into(&v.mode)
	case "scannedVia":
		return x.into(&v.via)
	case "scannedAt":
		return x.into(&v.scanned)
	case "reportedAt":
		return x.into(&v.reported)
	case "scannedVersion":
		return x.into(&v.scanner)
	case "reportedVersion":
		return x.into(&v.reporter)
	case "container":
		return x.into(&v.container)
	case "ipv4Addrs":
		return x.into(&v.addresses[0])
	case "ipv6Addrs":
		return x.into(&v.addresses[1])
	case "Optional":
		return x.into(&v.image)
	case "runningKernel":
		return x.into(&v.kernel)
	case "windowsKB":
		v.windowsKB = true
		return x.skip()
	case "errors":
		return v.texts(x, func(s string) error {
			v.trouble = cmp.Or(v.trouble, vulsLine(s), "no description")
			return nil
		})
	case "warnings":
		return v.texts(x, func(s string) error {
			if s = vulsLine(s); !slices.ContainsFunc(vulsHarmless, func(start string) bool { return strings.HasPrefix(s, start) }) {
				v.warning = cmp.Or(v.warning, s)
			}
			return nil
		})
	case "packages":
		return x.object(func(name string) error {
			var version, release string
			if err := x.only(map[string]any{"version": &version, "release": &release}); err != nil { // the changelog can be long
				return err
			}
			if release != "" {
				version += "-" + release
			}
			v.b.installed(v.e, vulsSystem, name, version)
			return v.put(&v.versions, name, version)
		})
	case "WordPressPackages":
		return x.array(func() error {
			var p struct{ Name, Version string }
			if err := x.into(&p); err != nil {
				return err
			}
			v.b.installed(v.e, vulsPlugins, p.Name, p.Version)
			return v.put(&v.plugins, p.Name, p.Version)
		})
	case "libraries":
		return x.array(func() error {
			var file, kind string
			v.libraries++
			place := "library " + strconv.Itoa(v.libraries)
			v.b.looked(v.e, place)
			err := x.object(func(name string) error {
				switch name {
				case "path":
					return x.into(&file)
				case "Type":
					return x.into(&kind)
				case "Libs":
					return x.array(func() error {
						var p struct{ Name, Version string }
						err := x.into(&p)
						v.b.installed(v.e, place, p.Name, p.Version)
						return err
					})
				}
				return x.skip()
			})
			v.maven = v.maven || strings.HasSuffix(file, "pom.xml")
			v.foreign = v.foreign || kind == "pom" || kind == "jar"
			return cmp.Or(err, v.found(place, kind+" "+file))
		})
	case "scannedCves":
		return v.all(x)
	case "cweDict":
		return x.object(func(name string) error {
			v.dict = append(v.dict, v.b.short(name))
			return cmp.Or(x.skip(), v.room())
		})
	case "config":
		return x.object(func(name string) error {
			switch name {
			case "scan":
				return x.object(func(name string) error {
					if name != "servers" {
						return x.skip()
					}
					return x.object(func(name string) error { return v.settings(x, name) })
				})
			case "report":
				return x.object(func(name string) error { return v.filters(x, name) })
			}
			return x.skip()
		})
	}
	return x.skip()
}

func (v *vuls) all(x *jsonIn) error {
	t, err := x.token()
	if d, nested := t.(json.Delim); err != nil || !nested {
		return err
	} else if d != '{' {
		return x.leave()
	}
	v.listed = true
	for x.d.More() {
		t, err := x.token()
		if err != nil {
			return err
		}
		if err := v.flaw(x, t.(string)); err != nil {
			return err
		}
	}
	_, err = x.token()
	return err
}

// These stand for a place while the file has not said yet which one it is.
const vulsSystem, vulsPlugins = "system ?", "wordpress ?"

// found gives a place its name, which stands behind its packages in the file. One without a name proves nothing.
func (v *vuls) found(place, name string) error {
	kinds := v.e.Packages.Kinds
	i := slices.Index(kinds, place)
	if len(name) > shortText || strings.HasSuffix(name, " ") || len(kinds) > vulsKinds || i < 0 {
		v.foreign = true
		name, _, _ = strings.Cut(name, " ")
		name += " " + NoPlace
	}
	if i >= 0 {
		kinds[i] = name
	}
	v.b.kept += len(name)
	return v.room()
}

func (v *vuls) texts(x *jsonIn, each func(s string) error) error {
	return x.array(func() error {
		var s string
		if err := x.into(&s); err != nil {
			return err
		}
		return each(s)
	})
}

func (v *vuls) put(to *map[string]string, name, value string) error {
	if *to == nil {
		*to = map[string]string{}
	}
	(*to)[v.b.short(name)] = v.b.short(value)
	return v.room()
}

func (v *vuls) room() error {
	v.b.kept += 100
	return v.b.full()
}

type vulsPackage struct{ name, version, fixed, where, noFix string }

type vulsFound struct {
	confidence                          int
	system, plugins, libraries, product []vulsPackage
	updates                             []string
	open                                bool
	scores                              [3]float64
	word                                float64
	title, text                         string
	published                           time.Time
	titleRank, textRank, dateRank       int
	vendor, general, more               []string
}

func (v *vuls) flaw(x *jsonIn, id string) error {
	f := vulsFound{confidence: -1}
	add := func(list *[]vulsPackage, p vulsPackage) {
		if len(*list) == vulsPackages {
			v.trouble = cmp.Or(v.trouble, "it names more than "+strconv.Itoa(vulsPackages)+" packages for one CVE")
			return
		}
		*list = append(*list, vulsPackage{v.b.exact(p.name), v.b.exact(p.version), v.b.exact(p.fixed), v.b.short(p.where), p.noFix})
	}
	err := x.object(func(name string) error {
		switch name {
		case "confidences":
			return x.array(func() error {
				var c struct{ Score json.Number }
				if err := x.into(&c); err != nil {
					return err
				}
				n, err := strconv.Atoi(c.Score.String())
				if err != nil || n < 0 || n > 100 {
					n = 100
				}
				f.confidence = max(f.confidence, n)
				return nil
			})
		case "affectedPackages":
			return x.array(func() error {
				var p struct {
					Name, FixedIn, FixState string
					NotFixedYet             bool
				}
				if err := x.into(&p); err != nil {
					return err
				}
				noFix := reason(p.FixState)
				if p.NotFixedYet {
					p.FixedIn, noFix = "", cmp.Or(noFix, "not-yet")
				} else {
					f.open = true
				}
				add(&f.system, vulsPackage{name: p.Name, fixed: strings.TrimPrefix(p.FixedIn, "0:"), noFix: noFix})
				return nil
			})
		case "wpPackageFixStats":
			return x.array(func() error {
				var p struct{ Name, FixedIn string }
				err := x.into(&p)
				add(&f.plugins, vulsPackage{name: p.Name, fixed: p.FixedIn})
				return err
			})
		case "libraryFixedIns":
			return x.array(func() error {
				var p struct{ Name, Version, FixedIn, Path string }
				err := x.into(&p)
				add(&f.libraries, vulsPackage{name: p.Name, version: p.Version, fixed: p.FixedIn, where: p.Path})
				return err
			})
		case "cpeURIs":
			return v.texts(x, func(s string) error {
				f.open = true
				add(&f.product, vulsPackage{where: s})
				return nil
			})
		case "windowsKBFixedIns":
			return v.texts(x, func(s string) error {
				if len(f.updates) < 10 {
					f.updates = append(f.updates, v.b.short(clip(s, 40)))
				}
				return nil
			})
		case "distroAdvisories":
			return x.array(func() error {
				var word string
				err := x.only(map[string]any{"severity": &word})
				f.word = max(f.word, vulsLevel(word))
				return err
			})
		case "cveContents":
			return x.object(func(source string) error {
				return x.array(func() error { return v.content(x, &f, source) })
			})
		case "diffStatus":
			var s string
			err := x.into(&s)
			v.compared = v.compared || s != ""
			return err
		}
		return x.skip()
	})
	if err != nil {
		return err
	}
	return v.add(id, &f)
}

var (
	vulsScores = [3][]string{
		{"redhat_api", "redhat", "solaris", "nvd", "vulncheck", "mitre", "jvn", "euvd", "trivy"},
		{"redhat_api", "redhat", "rocky", "suse", "microsoft", "paloalto", "fortinet", "solaris", "nvd", "vulncheck", "mitre", "jvn", "euvd", "trivy"},
		{"paloalto", "mitre", "nvd", "vulncheck", "euvd"},
	}
	vulsWords = []string{"debian", "debian_security_tracker", "ubuntu", "ubuntu_api", "amazon", "github", "wpscan", "trivy"}
)

func (v *vuls) content(x *jsonIn, f *vulsFound, source string) error {
	var scores [3]float64
	var title, text, link, word, published string
	source, _, _ = strings.Cut(source, ":")
	err := x.object(func(name string) error {
		switch name {
		case "title":
			return x.into(&title)
		case "summary":
			return x.into(&text)
		case "sourceLink":
			return x.into(&link)
		case "published":
			return x.into(&published)
		case "cvss2Score":
			return x.into(&scores[0])
		case "cvss3Score":
			return x.into(&scores[1])
		case "cvss40Score":
			return x.into(&scores[2])
		case "cvss3Severity":
			return x.into(&word)
		case "cweIDs":
			return v.texts(x, func(s string) error {
				if s = v.b.short(strings.TrimPrefix(s, "CWE-")); v.cwes[s] {
					return nil
				}
				if v.cwes == nil {
					v.cwes = map[string]bool{}
				}
				v.cwes[s] = true
				return v.room()
			})
		case "references":
			return x.array(func() error {
				var r struct{ Link string }
				err := x.into(&r)
				f.more = vulsLink(f.more, r.Link)
				return err
			})
		}
		return x.skip()
	})
	if err != nil {
		return err
	}
	for i, s := range scores {
		if score(s) != nil && slices.Contains(vulsScores[i], source) {
			f.scores[i] = max(f.scores[i], s)
		}
	}
	if slices.Contains(vulsWords, source) {
		if source == "debian_security_tracker" {
			word = word[strings.LastIndexByte(word, '|')+1:]
		}
		f.word = max(f.word, vulsLevel(word))
	}
	better := func(rank int, old *int, there bool) bool {
		if rank <= 0 || !there || *old != 0 && *old <= rank {
			return false
		}
		*old = rank
		return true
	}
	if better(slices.Index([]string{"", "redhat_api", "trivy", "mitre", "github", "wpscan"}, source), &f.titleRank, title != "") {
		f.title = strings.Clone(clip(title, 8*shortText))
	}
	rank := 3
	switch source {
	case "nvd", "mitre", "trivy", "euvd", "vulncheck":
		rank = 1
	case "github", "redhat_api", "debian_security_tracker", "ubuntu_api", "wpscan":
		rank = 2
	case "jvn":
		rank = 0
	}
	if better(rank, &f.textRank, text != "") {
		f.text = strings.Clone(clip(text, 4*longText))
	}
	if day := when(published); better(slices.Index([]string{"", "nvd", "trivy", "vulncheck", "mitre", "euvd"}, source), &f.dateRank, !day.IsZero()) {
		f.published = day
	}
	switch source {
	case "nvd", "mitre":
		f.general = vulsLink(f.general, link)
	case "euvd", "vulncheck", "jvn":
	default:
		f.vendor = vulsLink(f.vendor, link)
	}
	return nil
}

func vulsLink(list []string, link string) []string {
	if len(list) == mostLinks || link == "" || len(link) > 1000 || slices.Contains(list, link) {
		return list
	}
	return append(list, link)
}

func vulsLevel(word string) float64 {
	switch strings.ToLower(strings.TrimSpace(word)) {
	case "critical":
		return 10
	case "high", "important":
		return 8.9
	case "medium", "moderate":
		return 6.9
	case "low", "negligible":
		return 3.9
	}
	return 0
}

func (v *vuls) add(id string, f *vulsFound) error {
	highest := cmp.Or(f.scores[2], max(f.scores[1], f.word), f.scores[0])
	s := &v.seen
	if !s.any {
		s.any, s.score, s.confidence = true, highest, f.confidence
	}
	s.score, s.confidence, s.unfixed = min(s.score, highest), min(s.confidence, f.confidence), s.unfixed || !f.open
	name := id
	if id = cveID(id); id == "" {
		v.e.skip(name)
		return nil
	}
	if v.cves == nil {
		v.cves = map[string]vulsTimes{}
	}
	sure := int32(f.confidence)
	if sure < 0 {
		sure = 100
	}
	id = v.b.short(id)
	v.cves[id] = vulsTimes{max(v.cves[id].confidence, sure), v.cves[id].entries + 1}
	if err := v.room(); err != nil {
		return err
	}
	one := Finding{CVE: id, Severity: fromScore(score(highest)), Score: score(cmp.Or(f.scores[2], f.scores[1], f.scores[0])),
		Title: f.title, Description: f.text, Published: f.published}
	if f.confidence >= 0 && f.confidence < vulsSure {
		one.Description = vulsUnsure + strconv.Itoa(f.confidence) + " %.\n\n" + one.Description
	}
	one.Links, one.Cut = v.b.links(f.vendor[:min(len(f.vendor), mostLinks/2)], f.general, f.more)
	for i := range f.system {
		f.system[i].fixed = cmp.Or(f.system[i].fixed, strings.Join(f.updates, ", "))
	}
	if len(f.system)+len(f.plugins)+len(f.libraries)+len(f.product) == 0 {
		f.libraries = []vulsPackage{{fixed: strings.Join(f.updates, ", ")}}
	}
	at := func() int32 { return int32(len(v.e.Findings)) }
	flaw := vulsFlaw{first: at()}
	for i, list := range [][]vulsPackage{f.system, f.plugins, f.libraries, f.product} {
		for _, p := range list {
			one.Package, one.Installed, one.Fixed, one.Where, one.NoFix = p.name, p.version, p.fixed, p.where, p.noFix
			if err := v.b.add(v.e, one); err != nil {
				return err
			}
		}
		switch i {
		case 0:
			flaw.system = at()
		case 1:
			flaw.plugins = at()
		}
	}
	if flaw.end = at(); flaw.end > flaw.first {
		v.flaws = append(v.flaws, flaw)
	}
	return nil
}

func (v *vuls) settings(x *jsonIn, name string) error {
	if v.name != "" && name != v.name || len(v.servers) >= vulsServers {
		return x.skip()
	}
	var host, owasp string
	var modules, files, folders, products, without []string
	var find bool
	var wordpress struct{ DocRoot string }
	var containers []string
	err := x.object(func(name string) error {
		switch name {
		case "host":
			return x.into(&host)
		case "scanModules":
			return x.into(&modules)
		case "lockfiles":
			return x.into(&files)
		case "findLock":
			return x.into(&find)
		case "findLockDirs":
			return x.into(&folders)
		case "cpeNames":
			return x.into(&products)
		case "owaspDCXMLPath":
			return x.into(&owasp)
		case "ignoredJSONKeys":
			return x.into(&without)
		case "wordpress":
			return x.into(&wordpress)
		case "containers":
			return x.object(func(name string) error {
				var c struct {
					Cpes           []string
					OwaspDCXMLPath string
				}
				err := x.into(&c)
				if len(containers) < vulsServers && (len(c.Cpes) > 0 || c.OwaspDCXMLPath != "") {
					containers = append(containers, methodOf(name, vulsList(c.Cpes), c.OwaspDCXMLPath))
				}
				return err
			})
		}
		return x.skip()
	})
	s := vulsServer{address: v.b.short(host), site: v.b.short(wordpress.DocRoot)}
	if len(modules)+len(files)+len(folders)+len(products)+len(containers) > 0 || find || owasp != "" || wordpress.DocRoot != "" {
		s.method = methodOf(vulsList(modules), vulsList(files), vulsList(folders), vulsList(products), vulsList(containers), strconv.FormatBool(find), owasp, wordpress.DocRoot)
	}
	if off := func(module string) bool {
		return len(modules) > 0 && !slices.ContainsFunc(modules, func(m string) bool { return strings.EqualFold(m, module) })
	}; off("ospkg") {
		s.left = "the packages of the system"
	} else if off("lockfile") && (find || len(files) > 0) {
		s.left = "the lock files"
	} else if off("wordpress") && wordpress.DocRoot != "" {
		s.left = "WordPress"
	}
	s.hidden = len(without) > 0
	if v.servers == nil {
		v.servers = map[string]vulsServer{}
	}
	v.servers[strings.Clone(name)] = s
	v.b.kept += len(name)
	return cmp.Or(err, v.room())
}

func (v *vuls) filters(x *jsonIn, name string) error {
	switch name {
	case "cvssScoreOver":
		return x.into(&v.filter.score)
	case "confidenceScoreOver":
		return x.into(&v.filter.confidence)
	case "ignoreUnfixed":
		return x.into(&v.filter.onlyFixed)
	case "ignoreUnscoredCves":
		return x.into(&v.filter.onlyKnown)
	case "servers":
		return x.object(func(string) error {
			return x.object(func(name string) error {
				if name != "containers" {
					return v.ignore(x, "", name)
				}
				return x.object(func(container string) error {
					return x.object(func(name string) error { return v.ignore(x, container, name) })
				})
			})
		})
	}
	return x.skip()
}

func (v *vuls) ignore(x *jsonIn, container, name string) error {
	if name == "ignoredJSONKeys" {
		return v.texts(x, func(string) error {
			v.hidden = true
			return nil
		})
	}
	if name != "ignoreCves" && name != "ignorePkgsRegexp" {
		return x.skip()
	}
	container = v.b.short(container)
	i := v.ignored[container]
	if i == nil {
		if i = (&vulsIgnored{cves: map[string]bool{}}); v.ignored == nil {
			v.ignored = map[string]*vulsIgnored{}
		}
		v.ignored[container] = i
		if err := v.room(); err != nil {
			return err
		}
	}
	return v.texts(x, func(s string) error {
		if name == "ignoreCves" {
			if s = cveID(s); s == "" {
				return nil
			}
			i.cves[v.b.short(s)] = true
		} else if len(s) <= shortText {
			i.patterns = append(i.patterns, v.b.short(s))
		} else {
			i.unused = true
		}
		return v.room()
	})
}

var foldsLetters = regexp.MustCompile(`\(\?[a-zA-Z]*i`)

// workOf is about how much work it is to read a pattern, before anybody reads it. A class of Unicode has hundreds of ranges. A
// range that goes on behind ASCII has up to 125,000 letters, and all are gone through when capitals make no difference.
func workOf(pattern string) int {
	work := len(pattern) + 1000*(strings.Count(pattern, `\p`)+strings.Count(pattern, `\P`))
	if (strings.Contains(pattern, `\x`) || strings.ContainsFunc(pattern, func(r rune) bool { return r > 127 })) && foldsLetters.MatchString(pattern) {
		work += 50_000 * strings.Count(pattern, "-")
	}
	return work
}

// pattern reads one, once for all documents of a file. It returns false when that is more work than is left.
func (b *builder) pattern(s string) (*vulsPattern, bool) {
	if p, known := b.patterns[s]; known {
		return p, true
	}
	if b.parts+workOf(s) > vulsPatterns {
		return nil, false
	}
	b.parts += workOf(s)
	var p *vulsPattern
	if tree, err := syntax.Parse(s, syntax.Perl); err == nil {
		if steps, err := syntax.Compile(tree.Simplify()); err == nil {
			if b.parts += len(steps.Inst); b.parts > vulsPatterns {
				return nil, false
			}
			if one, err := regexp.Compile(s); err == nil {
				p = &vulsPattern{one, len(steps.Inst)}
			}
		}
	}
	if b.patterns == nil {
		b.patterns = map[string]*vulsPattern{}
	}
	b.patterns[s] = p
	return p, true
}

// matcher tells which packages the settings leave out. All documents of a file share the work.
func (i *vulsIgnored) matcher(b *builder) func(name string) bool {
	var list []*vulsPattern
	for _, s := range i.patterns[:min(len(i.patterns), 1000)] {
		if p, ok := b.pattern(s); !ok {
			i.unused = true
		} else if p != nil {
			list = append(list, p)
		}
	}
	i.unused = i.unused || len(i.patterns) > 1000
	known := map[string]bool{}
	return func(name string) bool {
		found, ok := known[name]
		if !ok {
			for _, p := range list {
				if b.steps <= vulsSteps {
					b.steps += p.size * (len(name) + 1)
				}
				if b.steps > vulsSteps {
					i.unused = true
					break
				}
				if found = p.MatchString(name); found {
					break
				}
			}
			known[name] = found
		}
		return found
	}
}

func (v *vuls) choose() {
	sure := vulsSure
	if c := v.filter.confidence; c > 0 {
		sure = min(sure, c)
	}
	ignored := cmp.Or(v.ignored[v.b.short(v.container.Name)], &vulsIgnored{})
	matches := ignored.matcher(v.b)
	all, kept := v.e.Findings, 0
	var left []string
	for _, f := range v.flaws {
		list, system := all[f.first:f.end], f.system-f.first
		times := v.cves[list[0].CVE]
		if ignored.cves[list[0].CVE] || times.entries == 1 && system > 0 && !slices.ContainsFunc(list[:system], func(one Finding) bool { return !matches(one.Package) }) {
			left = append(left, list[0].CVE)
			continue
		}
		if int(times.confidence) < sure {
			continue
		}
		for i := range list {
			one := list[i]
			if rest, ok := strings.CutPrefix(one.Description, vulsUnsure); ok && int(times.confidence) >= vulsSure {
				_, one.Description, _ = strings.Cut(rest, "\n\n")
			}
			if i := int32(i); i < system {
				one.Installed = v.b.join(v.versions[one.Package], one.Installed)
			} else if i < f.plugins-f.first {
				one.Installed = v.b.join(v.plugins[one.Package], one.Installed)
			}
			all[kept] = one
			kept++
		}
	}
	if len(left) == 0 {
		left = slices.Sorted(maps.Keys(ignored.cves))
	}
	slices.Sort(left)
	v.b.ignored(v.e, slices.Compact(left), "") // whatever package has it
	v.unused = ignored.unused
	v.b.drop(len(all) - kept)
	clear(all[kept:])
	v.e.Findings, v.e.index = all[:kept], nil
}

var vulsHarmless = []string{
	"Standard OS support", "Extended support", "Failed to check EOL",
	"Failed to detect IP address", "Failed to detect the kernel reboot required", "Failed to check reboot required", "Failed to detect the last installed kernel",
	"Failed to execute yum-ps", "Failed to execute zypper-ps", "Failed to execute need-restarting", "Failed to dpkg-ps", "Failed to scan need-restarting processes", "skip checkrestart",
	"Failed to scan updatable packages", "Fail to retrieve deepsecurity fingerprint", "Duplicate OS package detected",
	"vuls2 evaluated a CPE with a wildcard version",
}

func vulsLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	return clip(oneLine(strings.TrimSuffix(strings.TrimSpace(s), ":")), 200)
}

func (v *vuls) filtered() string {
	switch f, seen := &v.filter, &v.seen; {
	case f.score > 0 && !(seen.any && seen.score < f.score):
		return "Vuls left out CVEs with a low score (-cvss-over=" + strconv.FormatFloat(f.score, 'g', 4, 64) + ")"
	case f.onlyFixed && !seen.unfixed:
		return "Vuls left out what has no fix (-ignore-unfixed)"
	case f.onlyKnown && !(seen.any && seen.score == 0):
		return "Vuls left out CVEs without a score (-ignore-unscored-cves)"
	case f.confidence > vulsSure && !(seen.any && seen.confidence < f.confidence):
		return "Vuls left out less certain CVEs (-confidence-over=" + strconv.Itoa(f.confidence) + ")"
	}
	return ""
}

func (v *vuls) partial() string {
	offline, server, filtered := strings.Contains(v.mode, "offline"), v.servers[v.name], v.filtered()
	switch {
	case v.trouble != "":
		return "Vuls had a problem with this: " + v.trouble
	case filtered != "":
		return filtered
	case slices.ContainsFunc(v.dict, func(id string) bool { return !v.cwes[id] }):
		return "Vuls found more CVEs than this file has. It was written again with -format-json, maybe with a filter such as -cvss-over. Upload the file that vuls report leaves without -format-json"
	case v.oldKernel():
		return "The kernel " + clip(oneLine(v.kernel.Release), 100) + " still runs, but its package is gone. Vuls knows its CVEs only after a reboot"
	case v.unused:
		return "Some patterns in ignorePkgsRegexp are too long or too much work, so FlawForge did not use them and lists what they leave out"
	case server.left != "" && v.family != "pseudo":
		return "Vuls did not look at " + server.left + " (scanModules)"
	case offline && v.family == "windows":
		return "Vuls did not ask for missing updates, because it scanned offline"
	case offline && v.family == "raspbian":
		return "Vuls did not look at the packages of Raspbian, because it scanned offline"
	case offline && v.maven:
		return "Vuls could not follow what a pom.xml needs, because it scanned offline"
	case v.warning != "":
		return "Vuls warns: " + v.warning
	}
	return ""
}

func (v *vuls) oldKernel() bool {
	running := v.kernel.Release
	if !v.kernel.RebootRequired || running == "" || v.container.ContainerID != "" {
		return false
	}
	switch v.family {
	case "debian", "ubuntu", "raspbian":
		for name := range v.versions {
			if strings.HasPrefix(name, "linux-") && strings.Contains(name, "image") && strings.HasSuffix(name, "-"+running) {
				return false
			}
		}
		return true
	case "redhat", "centos", "alma", "rocky", "fedora", "oracle", "amazon", "opensuse", "opensuse.leap", "suse.linux.enterprise.server", "suse.linux.enterprise.desktop":
		for name, version := range v.versions {
			if !strings.HasPrefix(name, "kernel") || version == "" {
				continue
			}
			if strings.HasPrefix(running, version) || strings.HasPrefix(running, version[:max(strings.LastIndexByte(version, '.'), 0)]+"-default") {
				return false
			}
		}
		return true
	}
	return false
}

func (v *vuls) packages() error {
	var except []string
	switch v.family {
	case "debian", "ubuntu", "raspbian":
		except = []string{"linux-", "bpftool", "hyperv-daemons", "intel-sdsi", "libcpupower", "rtla", "usbip"}
	case "redhat", "centos", "alma", "rocky", "fedora", "oracle", "amazon", "opensuse", "opensuse.leap", "suse.linux.enterprise.server", "suse.linux.enterprise.desktop":
		except = []string{"kernel"}
	case "alpine":
	default:
		v.foreign = true
	}
	server := v.servers[v.name]
	if len(v.versions) > 0 {
		if err := v.found(vulsSystem, cmp.Or(v.family, NoPlace)); err != nil {
			return err
		}
	}
	if len(v.plugins) > 0 {
		if err := v.found(vulsPlugins, "wordpress "+cmp.Or(server.site, NoPlace)); err != nil {
			return err
		}
	}
	worth := Complete
	if v.foreign || v.hidden || server.hidden || len(v.servers) >= vulsServers || len(v.versions) == 0 || v.via == "trivy" || v.reporter == "" || v.trouble != "" || v.warning != "" || server.left != "" {
		worth = Unknown
	}
	v.e.worth(worth)
	if v.e.Packages != nil {
		v.e.Packages.Except = except
	}
	return nil
}

func (v *vuls) method() string {
	ignored := cmp.Or(v.ignored[v.b.short(v.container.Name)], &vulsIgnored{})
	server, filtered := v.servers[v.name].method, v.filtered()
	if v.mode == "" && server == "" && v.filter.confidence == 0 && len(ignored.cves)+len(ignored.patterns) == 0 && filtered == "" {
		return ""
	}
	sure := min(cmp.Or(v.filter.confidence, vulsSure), vulsSure)
	return methodOf(v.mode, server, strconv.Itoa(sure), filtered, vulsList(slices.Collect(maps.Keys(ignored.cves))), vulsList(ignored.patterns))
}

func vulsList(list []string) string {
	list = slices.Clone(list)
	slices.Sort(list)
	return methodOf(list...)
}

func (v *vuls) finish() error {
	trivy := v.via == "trivy"
	name := v.name
	if v.container.ContainerID != "" {
		name = v.container.Name + "@" + v.name
	}
	switch {
	case v.name == "" && !v.listed:
		return errUnknown
	case !trivy && when(v.reported).IsZero() && v.trouble != "":
		return &Error{"Vuls could not scan this server", clip(oneLine(name), 100) + ": " + v.trouble}
	case !trivy && when(v.reported).IsZero():
		return &Error{`"vuls scan" alone does not look for CVEs. Run "vuls report" and upload the same file again. It is about`, clip(oneLine(name), 100)}
	case !v.listed:
		return fail("This result of Vuls has no list of CVEs. Do not leave out scannedCves with ignoredJSONKeys.")
	case v.compared:
		return fail("This file compares two scans. Upload the one without _diff in its name.")
	case !trivy && !v.seen.any && len(v.versions) == 0 && v.trouble == "" && !v.windowsKB && v.family != "pseudo":
		return fail("This result of Vuls names no CVEs and no packages. If it compares two scans, upload the file without _diff in its name.")
	}
	v.choose()
	e := v.e
	if err := v.packages(); err != nil {
		return err
	}
	e.Method = v.method()
	e.Version, e.Scanned, e.Partial = strings.TrimPrefix(cmp.Or(v.reporter, v.scanner), "v"), when(v.scanned), v.partial()
	a := &e.Asset
	switch {
	case v.image.Name != "" && trivy:
		*a, _ = image(v.image.Name+":"+cmp.Or(v.image.Tag, "latest"), "", nil, nil)
	case v.container.ContainerID != "":
		*a = Asset{Kind: "app", Name: name}
		if vulsNoName(v.name) {
			a.Name = ""
		}
	case trivy && v.family == "pseudo":
		*a = Asset{Kind: "app", Name: v.name}
	default:
		*a = Asset{Kind: "host", Name: v.name, ID: v.uuid, Address: v.address()}
		if vulsNoName(v.name) {
			a.Name = ""
		}
	}
	switch v.family {
	case "pseudo":
	case "windows":
		a.OS = cmp.Or(v.release, "Windows")
	case "suse.linux.enterprise.desktop":
		a.OS = strings.TrimSpace("SUSE Linux Enterprise Desktop " + v.release)
	default:
		a.OS = osName(strings.TrimSuffix(strings.ReplaceAll(v.family, "suse.linux.enterprise.server", "sles"), "_server"), v.release)
	}
	return v.b.place(e)
}

func vulsNoName(server string) bool {
	at, err := netip.ParseAddr(server)
	first, _, _ := strings.Cut(server, ".")
	return strings.EqualFold(first, "localhost") || err == nil && at.IsLoopback()
}

func (v *vuls) address() string {
	all := slices.Concat(v.addresses[0], v.addresses[1])
	if host := v.servers[v.name].address; slices.Contains(all, host) {
		return host
	}
	for _, list := range v.addresses {
		if len(list) == 1 {
			if _, err := netip.ParseAddr(list[0]); err == nil {
				return list[0]
			}
		}
		if len(list) > 0 {
			break
		}
	}
	return ""
}
