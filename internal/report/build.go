package report

import (
	"cmp"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
	"unsafe"
)

const (
	shortText = 300
	longText  = 4000
	mostLinks = 10
	mostUsed  = 200

	mostListed   = 50_000 // packages of all assets in a file
	mostVersions = 100    // of one package

	findingSize = 200 // bytes of a finding without its texts, and of its place in the index
)

// builder collects the reports of one file. Texts repeat a lot, so each is kept once.
//
// Every text that is kept goes through short, exact or text: they make it short, copy it, because a piece of a long text
// keeps all of it in memory, and count it. What a reader still needs in full while it reads an object or a tag is counted
// by jsonIn and xmlIn until that ends. Both compare with the limit after each item, see full.
type builder struct {
	list   []*entry
	placed map[assetKey]*entry
	texts  map[string]string
	listed int                 // packages
	lists  map[string][]string // of links
	kept   int                 // bytes, see mostKept
	long   int                 // of them, for descriptions and links
	open   int                 // bytes of the objects and tags that are being read
	steps  int                 // of the patterns of Vuls, see matcher
	parts  int                 // the size of these patterns
	// The patterns by their text: thousands of documents can have the same ones. Nil is for one that nobody can read.
	patterns map[string]*vulsPattern
	work     int // calls of add
	count    int // findings
	assets   int
	part     int // the document inside the file

	nothing error // why there is no report, unless another document has one
}

func newBuilder() *builder { return &builder{texts: map[string]string{}, lists: map[string][]string{}} }

type assetKey struct{ kind, name, address, id string }

type entry struct {
	Report
	part  int
	index map[findingKey]int
	// One item of a list that many can write to. Another item can name the same image, so none replaces another.
	item    bool
	cutList bool                // some of the packages did not fit
	cutOut  bool                // more was left out than Ignored keeps, see ignored
	files   map[string][]string // see copy
}

// findingKey names a finding by the places of its texts, because each text is kept once. That is half as large as the texts.
type findingKey struct{ cve, pkg, version *byte }

// key needs texts that went through short, exact or text.
func key(cve, pkg, version string) findingKey {
	at := func(s string) *byte {
		if s == "" {
			return nil
		}
		return unsafe.StringData(s)
	}
	return findingKey{at(cve), at(pkg), at(version)}
}

// start begins a report. What it is about can still be unknown: see place.
func (b *builder) start(scanner string) (*entry, error) {
	if b.assets++; b.assets > mostAssets {
		return nil, errAssets
	}
	b.kept += 400
	return &entry{Report: Report{Scanner: scanner}, part: b.part}, nil
}

// add keeps a finding. The same CVE in the same version of a package is one finding. Two versions can be there side by side,
// and one of them can have no fix.
func (b *builder) add(e *entry, f Finding) error {
	if b.work++; b.work > mostWork {
		return errWork
	}
	f.CVE, f.Package = b.short(f.CVE), b.exact(f.Package)
	f.Installed, f.Fixed, f.Where = b.exact(f.Installed), b.exact(f.Fixed), b.short(f.Where)
	f.Title = b.short(f.Title)
	f.describe(b, f.Description)
	if err := b.full(); err != nil {
		return err
	}
	if f.Severity == "" || f.Severity == "Unknown" {
		f.Severity = fromScore(f.Score)
	}
	if e.index == nil {
		e.index = make(map[findingKey]int, len(e.Findings))
		for i, old := range e.Findings {
			e.index[key(b.text(old.CVE, len(old.CVE)), b.text(old.Package, len(old.Package)), b.text(old.Installed, len(old.Installed)))] = i
		}
	}
	name := key(f.CVE, f.Package, f.Installed)
	i, ok := e.index[name]
	if !ok {
		if b.count++; b.count > mostFindings {
			return errFindings
		}
		if len(e.Findings) == mostOfOne {
			return errOfOne
		}
		b.kept += findingSize
		e.index[name] = len(e.Findings)
		e.Findings = append(e.Findings, f)
		return nil
	}
	old := &e.Findings[i]
	if rank(f.Severity) > rank(old.Severity) {
		old.Severity = f.Severity
	}
	if f.Score != nil && (old.Score == nil || *f.Score > *old.Score) {
		old.Score = f.Score
	}
	old.NoFix = worse(old.NoFix, f.NoFix)
	old.Fixed, old.Where = b.join(old.Fixed, f.Fixed), b.join(old.Where, f.Where)
	old.Check = b.join(old.Check, f.Check)
	old.Title, old.Description, old.Cut = cmp.Or(old.Title, f.Title), cmp.Or(old.Description, f.Description), old.Cut || f.Cut
	if old.Published.IsZero() {
		old.Published = f.Published
	}
	if len(old.Links) == 0 {
		old.Links = f.Links
	}
	return nil
}

// full tells whether what the file has takes too much memory.
func (b *builder) full() error {
	if b.kept+b.open > mostKept {
		return errKept
	}
	return nil
}

// looked notes a place where the scanner has looked, also when it found no package there.
func (b *builder) looked(e *entry, place string) {
	if e.Packages == nil {
		e.Packages = &Packages{}
	}
	if place = b.exact(place); place != "" && !WasCut(place) && len(e.Packages.Kinds) < mostPlaces && !slices.Contains(e.Packages.Kinds, place) {
		e.Packages.Kinds = append(e.Packages.Kinds, place)
		b.kept += 16
	}
}

// installed notes a package that is there, whether it has a finding or not. The place is its kind, and for one from a file
// of its own a space and that file. The parser says in the end what the list is worth. One that is too long for the memory
// is not complete.
func (b *builder) installed(e *entry, place, name, version string) {
	if e.Packages == nil {
		e.Packages = &Packages{}
	}
	p := e.Packages
	if place = b.exact(place); place == "" || WasCut(place) {
		place = NoPlace
	}
	if b.listed++; b.listed > mostListed {
		e.cutList = true
		return
	}
	name, version = b.exact(name), b.exact(version)
	if name == "" || len(p.Of(name)) == mostVersions || WasCut(name) || WasCut(version) {
		e.cutList = true
		return
	}
	p.Put(place, name, version)
	b.kept += 90
}

// copy notes the file that holds a package. Of two equal ones in a folder, Trivy can lose one without a word, and then the
// other one proves nothing about it.
func (b *builder) copy(e *entry, place, name, file string) {
	if place, name, file = b.exact(place), b.exact(name), b.exact(file); file == "" || e.cutList || !slices.Contains(silent, KindOf(place)) || WasCut(place) {
		return
	}
	if e.files == nil {
		e.files = map[string][]string{}
	}
	key := copied(name, place)
	if len(e.files[key]) == mostCopies || slices.Contains(e.files[key], file) {
		return
	}
	e.files[key] = append(e.files[key], file)
	b.kept += 60
	if n := len(e.files[key]); n > 1 {
		if e.Packages.Copies == nil {
			e.Packages.Copies = map[string]int{}
		}
		e.Packages.Copies[key] = n
	}
}

// mostCopies is how many files of a folder with the same package are counted.
const mostCopies = 20

// worth says what the list of packages can prove.
func (e *entry) worth(w Worth) {
	if e.Packages == nil {
		return
	}
	if e.Packages.Worth = w; e.cutList {
		e.Packages.Worth = Unknown
	}
}

// ignored notes what the scanner was told to leave out, for one package or for all when it does not say which. What
// does not fit into the list any more would look repaired, so the report is not complete then.
func (b *builder) ignored(e *entry, ids []string, pkg string) {
	for _, id := range ids {
		if len(e.Ignored) < mostListed {
			e.Ignored = append(e.Ignored, b.text(strings.TrimSpace(b.short(id)+" "+b.exact(pkg)), 2*shortText+1))
			b.kept += 16
		} else {
			e.cutOut = true
		}
	}
}

// tooManyOut is what such a report says. The number is mostListed.
const tooManyOut = "The report names more than 50,000 findings that its scanner was told to leave out. The others are not known, so what it does not have is kept"

// describe sets the description, unless there is no room for another one.
func (f *Finding) describe(b *builder, text string) {
	text = clip(strings.TrimSpace(clip(text, 4*longText)), longText)
	if _, known := b.texts[text]; known || text == "" || b.room(len(text)) {
		f.Description = b.text(text, longText)
		return
	}
	f.Description, f.Cut = "", true
}

// room takes some bytes for a long text, if there are any left.
func (b *builder) room(size int) bool {
	if b.long+size > mostLong {
		return false
	}
	b.long += size
	return true
}

// place puts a finished report into the list. A second one about the same asset adds to the first when both come from
// the same scan, and otherwise the newer one counts.
func (b *builder) place(e *entry) error {
	if e.cutOut {
		e.Partial = cmp.Or(e.Partial, tooManyOut)
	}
	b.keep(reflect.ValueOf(&e.Report).Elem())
	if e.index = nil; cap(e.Findings) > len(e.Findings)+len(e.Findings)/16 {
		e.Findings = slices.Clone(e.Findings)[:len(e.Findings):len(e.Findings)] // without the room for more
	}
	if err := b.full(); err != nil {
		return err
	}
	a := &e.Asset
	key := assetKey{a.Kind, a.Name, a.Address, a.ID}
	old := b.placed[key]
	if old == nil || old.Scanner != e.Scanner || a.Name == "" {
		if b.placed == nil {
			b.placed = map[assetKey]*entry{}
		}
		b.placed[key] = e
		b.list = append(b.list, e)
		return nil
	}
	used := old.Asset.Used
	for _, u := range a.Used {
		if len(used) < mostUsed && !slices.Contains(used, u) {
			used = append(used, u)
		}
	}
	if old.part == e.part || old.Scanned.Equal(e.Scanned) {
		if err := b.move(e, old); err != nil {
			return err
		}
		old.unite(&e.Report)
		if old.joined.steps > mostSteps {
			return errWork
		}
		old.skipped(&e.Report)
		old.Partial, old.NoSignIn = cmp.Or(old.Partial, e.Partial), cmp.Or(old.NoSignIn, e.NoSignIn)
		old.Asset.Used = used
		return nil
	}
	// The entry in the list becomes the newer one.
	if old.Scanned.Before(e.Scanned) {
		*old, *e = *e, *old
	}
	if old.item && e.item {
		if err := b.move(e, old); err != nil {
			return err
		}
		old.unite(&e.Report)
		if old.joined.steps > mostSteps {
			return errWork
		}
		old.Partial = cmp.Or(old.Partial, e.Partial)
	} else if old.Partial != "" || old.NoSignIn != "" && e.NoSignIn == "" {
		// What it does not have may still be there. The one before knows more.
		if err := b.move(e, old); err != nil {
			return err
		}
		old.unite(&e.Report)
		if old.joined.steps > mostSteps {
			return errWork
		}
		old.NoSignIn, old.Partial = e.NoSignIn, cmp.Or(old.Partial, e.Partial)
	} else {
		b.drop(len(e.Findings))
	}
	old.Asset.Used = used
	return nil
}

// keep makes every text of a report short, also one in a field that comes later. The findings and packages went through
// add and installed.
func (b *builder) keep(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		v.SetString(b.short(v.String()))
	case reflect.Slice:
		for i := range v.Len() {
			b.keep(v.Index(i))
		}
	case reflect.Struct:
		if v.Type() == reflect.TypeFor[time.Time]() {
			return
		}
		for i := range v.NumField() {
			switch v.Type().Field(i).Name {
			case "Findings", "Packages", "Ignored":
			default:
				b.keep(v.Field(i))
			}
		}
	}
}

// move puts the findings of one entry into another.
func (b *builder) move(from, to *entry) error {
	b.drop(len(from.Findings))
	for _, f := range from.Findings {
		if err := b.add(to, f); err != nil {
			return err
		}
	}
	return nil
}

// drop forgets findings that are not kept, or that are added again.
func (b *builder) drop(findings int) {
	b.count -= findings
	b.kept -= findingSize * findings
}

func (b *builder) reports() []Report {
	b.placed = nil // with the indexes
	list := make([]Report, len(b.list))
	for i, e := range b.list {
		list[i] = e.Report
		list[i].Gathered()
		list[i].Size = b.kept
		if len(b.list) > 1 {
			list[i].Size = e.size()
		}
	}
	return list
}

// size is about what a report takes with its own texts, each counted once. The average of a file says nothing about the
// one host in it that has nearly everything.
func (e *entry) size() int {
	size, seen := 400+16*len(e.Ignored), map[*byte]bool{}
	add := func(texts ...string) {
		for _, s := range texts {
			if s == "" {
				continue
			}
			if p := unsafe.StringData(s); !seen[p] {
				seen[p] = true
				size += len(s) + 64
			}
		}
	}
	a := &e.Asset
	add(a.Name, a.Address, a.OS, a.ID, a.Platform, a.Or, e.Partial, e.NoSignIn, e.Inside, e.Method)
	add(a.Used...)
	add(a.Builds...)
	add(e.Ignored...)
	for i := range e.Findings {
		f := &e.Findings[i]
		size += findingSize
		add(f.CVE, f.Package, f.Installed, f.Fixed, f.Title, f.Description, f.Where, f.Check)
		add(f.Links...)
		add(f.Also...)
	}
	if e.Packages != nil {
		for name, versions := range e.Packages.Versions {
			size += 80
			add(name)
			add(versions...)
		}
	}
	return size
}

// short keeps a text of one line.
func (b *builder) short(s string) string {
	return b.text(strings.TrimSpace(clip(oneLine(strings.ToValidUTF8(clip(s, 8*shortText), "?")), shortText)), shortText)
}

// exact keeps a name or version, or says that it was cut.
func (b *builder) exact(s string) string {
	return b.text(Fit(oneLine(strings.ToValidUTF8(clip(s, 64<<10), "?")), shortText), shortText)
}

func (b *builder) text(s string, most int) string {
	s = clip(s, most)
	if s == "" {
		return ""
	}
	if known, ok := b.texts[s]; ok {
		return known
	}
	s = strings.Clone(strings.ReplaceAll(s, "\x00", " "))
	b.texts[s] = s
	b.kept += len(s) + 64
	return s
}

// join adds an item to a list in a text.
func (b *builder) join(list, item string) string {
	if list == "" || item == "" {
		return list + item
	}
	if list == item || strings.Contains(", "+list+", ", ", "+item+", ") || WasCut(list) {
		return list
	}
	if len(list)+len(item)+2 > shortText-len(Cut)-2 {
		return list + ", " + Cut
	}
	// Not one of the known texts: with each item it is another one, and only the last counts.
	b.kept += 2 * (len(item) + 2)
	return list + ", " + item
}

// links keeps the first web addresses. Findings with the same ones share the list. Cut tells that there was no room for them.
func (b *builder) links(lists ...[]string) (out []string, cut bool) {
	size := 0
	for _, list := range lists {
		for _, l := range list[:min(len(list), 1000)] {
			l = strings.TrimSpace(l)
			if len(out) == mostLinks {
				break
			}
			if len(l) > 1000 || !strings.HasPrefix(l, "https://") && !strings.HasPrefix(l, "http://") {
				continue
			}
			if u, err := url.Parse(l); err != nil || u.Host == "" {
				continue
			}
			if l = oneLine(l); !slices.Contains(out, l) {
				out = append(out, l)
				size += 2*len(l) + 16
			}
		}
	}
	key := strings.Clone(strings.Join(out, "\n")) // that of one link is the link itself
	if known, ok := b.lists[key]; ok || out == nil {
		return known, false
	}
	if !b.room(size) {
		return nil, true
	}
	for i, l := range out {
		out[i] = b.text(l, 1000)
	}
	out = slices.Clip(out)
	b.lists[key] = out
	b.kept += size + 64
	return out, false
}

func clip(s string, most int) string {
	if len(s) <= most {
		return s
	}
	for most > 0 && !utf8.RuneStart(s[most]) {
		most--
	}
	return s[:most]
}

func oneLine(s string) string {
	if !strings.ContainsFunc(s, unicode.IsControl) && !strings.Contains(s, "  ") {
		return strings.TrimSpace(s)
	}
	// Control characters are space: two names that look the same have to be the same everywhere.
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }), " ")
}

// cveID returns the CVE in its usual spelling, or nothing when it is another kind of identifier.
func cveID(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	if len(s) < len("CVE-2000-0000") || len(s) > 24 || !strings.HasPrefix(s, "CVE-") || s[8] != '-' {
		return ""
	}
	for i, c := range s[4:] {
		if i != 4 && (c < '0' || c > '9') {
			return ""
		}
	}
	return strings.Clone(s) // it can be a piece of a long text
}

var ranks = []string{"Unknown", "Low", "Medium", "High", "Critical"}

func rank(severity string) int { return slices.Index(ranks, severity) }

// level brings the words of all scanners together. An unknown one is empty.
func level(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "Critical"
	case "high", "important":
		return "High"
	case "medium", "moderate":
		return "Medium"
	case "low", "negligible", "info", "informational", "none":
		return "Low"
	}
	return ""
}

func fromScore(s *float64) string {
	switch {
	case s == nil:
		return "Unknown"
	case *s >= 9:
		return "Critical"
	case *s >= 7:
		return "High"
	case *s >= 4:
		return "Medium"
	}
	return "Low"
}

// score keeps a CVSS score that can be true. Scanners write 0 when they have none.
func score(s float64) *float64 {
	if s > 0 && s <= 10 {
		return &s
	}
	return nil
}

// SaneTime is a time from outside in UTC, or none when it cannot be true. JSON has no years before 0 and after 9999, which
// another time zone can reach, so such a time could not be stored.
func SaneTime(t time.Time) time.Time {
	if t = t.UTC(); t.Year() <= 1980 || t.Year() >= 2200 {
		return time.Time{}
	}
	return t
}

func when(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05Z0700", "2006-01-02T15:04Z07:00", "2006-01-02T15:04:05", "2006-01-02 15:04:05", time.DateOnly, "2006/01/02"} {
		if t, err := time.Parse(layout, s); err == nil {
			if t = SaneTime(t); !t.IsZero() {
				return t
			}
		}
	}
	return time.Time{}
}

var systems = map[string]string{
	"alma": "AlmaLinux", "almalinux": "AlmaLinux", "amazon": "Amazon Linux", "amazonlinux": "Amazon Linux", "azurelinux": "Azure Linux", "bottlerocket": "Bottlerocket",
	"cbl-mariner": "CBL-Mariner", "mariner": "CBL-Mariner", "centos": "CentOS", "opensuse": "openSUSE", "opensuse-leap": "openSUSE Leap", "opensuse-tumbleweed": "openSUSE Tumbleweed",
	"opensuse.leap": "openSUSE Leap", "opensuse.tumbleweed": "openSUSE Tumbleweed", "oracle": "Oracle Linux", "oraclelinux": "Oracle Linux", "redhat": "Red Hat Enterprise Linux", "rhel": "Red Hat Enterprise Linux",
	"rocky": "Rocky Linux", "rockylinux": "Rocky Linux", "sles": "SUSE Linux Enterprise Server", "suse linux enterprise server": "SUSE Linux Enterprise Server",
}

func osName(family, version string) string {
	family = strings.TrimSpace(family)
	if family == "" || family == "none" {
		return ""
	}
	name, ok := systems[strings.ToLower(family)]
	if !ok {
		first, size := utf8.DecodeRuneInString(family)
		name = string(unicode.ToUpper(first)) + family[size:]
	}
	return strings.TrimSpace(name + " " + version)
}

// imageName writes an image the way people do, so that all scanners call it the same: nginx:1.20 for docker.io/library/nginx:1.20.
func imageName(ref string) string {
	ref = strings.TrimSpace(ref)
	for _, start := range []string{"docker://", "index.docker.io/", "docker.io/", "library/"} {
		ref = strings.TrimPrefix(ref, start)
	}
	if ref == "" || ref[0] == '/' || ref[0] == '.' || strings.Contains(ref, `\`) || strings.HasSuffix(ref, ".tar") {
		return ref // a file
	}
	name, digest, _ := strings.Cut(ref, "@")
	if strings.Contains(name[strings.LastIndexByte(name, '/')+1:], ":") {
		return name
	}
	if digest != "" {
		return ref
	}
	return name + ":latest"
}

// image names an image after what was asked for, or after its tag when that was a file, and finds its digest.
// Inside is that file, when its own content gave the image its name.
func image(asked, config string, tags, digests []string) (a Asset, inside string) {
	a = Asset{Kind: "image", Name: imageName(asked)}
	for i, t := range tags {
		tags[i] = imageName(t)
	}
	if len(tags) > 0 && !slices.Contains(tags, a.Name) && !strings.Contains(asked, "@") {
		a.Name, inside = tags[0], asked
	}
	for _, d := range digests {
		_, digest, _ := strings.Cut(d, "@")
		if repository(d) == repository(a.Name) {
			a.ID = digest
			break
		}
		a.ID = cmp.Or(a.ID, digest)
	}
	for _, d := range digests[:min(len(digests), 20)] {
		if _, digest, ok := strings.Cut(d, "@"); ok {
			a.Builds = append(a.Builds, "@"+digest)
		}
	}
	if config != "" {
		a.Builds = append(a.Builds, config)
	}
	a.ID = cmp.Or(a.ID, config)
	if short := strings.TrimPrefix(asked, "sha256:"); len(short) >= 12 && strings.HasPrefix(strings.TrimPrefix(config, "sha256:"), short) {
		inside = "" // asked for by its ID
	}
	return a, inside
}

// repository is the name of an image without tag and digest.
func repository(ref string) string {
	name, _, _ := strings.Cut(imageName(ref), "@")
	if i := strings.LastIndexByte(name, ':'); i > strings.LastIndexByte(name, '/') {
		name = name[:i]
	}
	return name
}

// Repository is the name of an image without its tag or digest, which all of its versions share, and what follows it. A name
// that is a file or an ID has no versions: all of it is the name.
func Repository(ref string) (name, tag string) {
	if ref == "" || ref[0] == '/' || ref[0] == '.' || strings.Contains(ref, `\`) || strings.HasPrefix(ref, "sha256:") {
		return ref, ""
	}
	name, digest, _ := strings.Cut(ref, "@")
	if i := strings.LastIndexByte(name, ':'); i > strings.LastIndexByte(name, '/') {
		name, tag = name[:i], name[i+1:]
	}
	if name == "" {
		return ref, ""
	}
	if tag == "" && digest != "" {
		tag = "@" + digest
	}
	return name, tag
}

// layer shortens the digest of an image layer.
func layer(digest string) string {
	digest = strings.TrimPrefix(digest, "sha256:")
	if digest == "" {
		return ""
	}
	return "layer " + clip(digest, 12)
}
