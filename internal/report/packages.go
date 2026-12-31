package report

import (
	"cmp"
	"iter"
	"maps"
	"path"
	"slices"
	"strings"
)

// Worth is what a list of packages can prove.
type Worth string

const (
	Complete Worth = "complete" // all packages of the kinds in Kinds: one that is missing is not there
	Affected Worth = "affected" // only those with a finding
	Unknown  Worth = ""         // the file does not say whether all are there
)

// Packages are those that a scan saw, with or without a finding. A package that is named with a version proves that this
// version is there, whatever the list is worth. That a package is gone, only a complete list proves.
type Packages struct {
	Versions map[string][]string // by name, written as in Finding.Package and Finding.Installed
	Worth    Worth
	// The kinds that were looked for, such as "deb" or "npm". A scan can be told to leave out a whole kind, so a package is
	// only gone when no kind of the list before is missing.
	Kinds []string
	In    map[string][]uint16 `json:",omitempty"` // where each package was found, as positions in Kinds
	// How many files of one folder hold the same package, when there are several, see copied.
	Copies map[string]int `json:",omitempty"`
	All    bool           `json:",omitempty"` // the list has everything and is not divided into kinds
	// Beginnings of names that a complete list can lack although they are there, such as "kernel".
	Except []string
}

// NoPlace is at the end of a place that is not known exactly: "npm ?".
const NoPlace = "?"

const mostPlaces = 2000

// folderOf is the folder that holds a package with all its neighbours: app/node_modules for
// app/node_modules/left/package.json, and lib/site-packages for lib/site-packages/right-1.0.dist-info/METADATA. A scan
// that has found anything there has looked there, and an update leaves the package in it.
func folderOf(file string) string {
	file = path.Clean(strings.ReplaceAll(file, `\`, "/"))
	if i := strings.LastIndex("/"+file, "/node_modules/"); i >= 0 {
		return ("/" + file)[1 : i+len("/node_modules")]
	}
	dir := path.Dir(file)
	if strings.HasSuffix(dir, ".dist-info") || strings.HasSuffix(dir, ".egg-info") {
		dir = path.Dir(dir)
	}
	return dir
}

// NoVersion stands for a version that the list does not say. The package is there all the same.
const NoVersion = "?"

// Add notes a package.
func (p *Packages) Add(name, version string) {
	if p.Versions == nil {
		p.Versions = map[string][]string{}
	}
	version = cmp.Or(version, NoVersion)
	if name != "" && !slices.Contains(p.Versions[name], version) {
		p.Versions[name] = append(p.Versions[name], version)
	}
}

// AddAll notes many packages, given by name and version. A report can name one package in thousands of versions.
func (p *Packages) AddAll(all iter.Seq2[string, string]) {
	known := map[string]map[string]bool{}
	for name, version := range all {
		if p.Versions == nil {
			p.Versions = map[string][]string{}
		}
		in := known[name]
		if in == nil {
			in = map[string]bool{}
			for _, v := range p.Versions[name] {
				in[v] = true
			}
			known[name], p.Versions[name] = in, slices.Clip(p.Versions[name]) // somebody else can have the same list
		}
		if !in[version] {
			in[version] = true
			p.Versions[name] = append(p.Versions[name], version)
		}
	}
}

// Has tells whether a package is there in a version. A finding can name several, with ", " between them.
func (p *Packages) Has(name, versions string) bool {
	return p != nil && slices.ContainsFunc(strings.Split(versions, ", "), func(v string) bool { return v != "" && v != NoVersion && slices.Contains(p.Versions[name], v) })
}

// Of returns the versions of a package that are there.
func (p *Packages) Of(name string) []string {
	if p == nil {
		return nil
	}
	return p.Versions[name]
}

// Put notes a package with the place where it was found.
func (p *Packages) Put(place, name, version string) {
	p.Add(name, version)
	if name == "" {
		return
	}
	i := slices.Index(p.Kinds, place)
	if i < 0 {
		if len(p.Kinds) == mostPlaces {
			place = NoPlace
			i = slices.Index(p.Kinds, place)
		}
		if i < 0 {
			i, p.Kinds = len(p.Kinds), append(p.Kinds, place)
		}
	}
	if p.In == nil {
		p.In = map[string][]uint16{}
	}
	if !slices.Contains(p.In[name], uint16(i)) {
		p.In[name] = append(p.In[name], uint16(i))
	}
}

// Places returns where a package was found, or nothing when nobody knows.
func (p *Packages) Places(name string) (out []string) {
	if p == nil {
		return nil
	}
	for _, i := range p.In[name] {
		if int(i) < len(p.Kinds) {
			out = append(out, p.Kinds[i])
		}
	}
	return out
}

// PlacesLike returns the places in the list that fit to what a finding says about its file: a lock file, the file of the
// package itself, or a layer of the image for the packages of the system.
func (p *Packages) PlacesLike(file string) (out []string) {
	if p == nil || WasCut(file) {
		return nil
	}
	for _, place := range p.Kinds {
		_, at, inFile := strings.Cut(place, " ")
		if strings.HasPrefix(file, "layer ") && !inFile && place != NoPlace || inFile && at != NoPlace && (at == file || at == folderOf(file)) {
			out = append(out, place)
		}
	}
	return out
}

// Covers tells whether the list surely has everything from the places where something was before. A folder can be left
// out while others of the same kind are there, so it has to be known which ones these were.
func (p *Packages) Covers(before []string) bool {
	if p == nil || p.Worth != Complete {
		return false
	}
	return p.All || len(before) > 0 && !slices.ContainsFunc(before, func(place string) bool { return strings.HasSuffix(place, NoPlace) || !slices.Contains(p.Kinds, place) })
}

// OtherKind tells whether a package is there only as one of another kind than before: curl of Red Hat instead of curl of
// Debian. Their versions cannot be compared.
func (p *Packages) OtherKind(name string, before []string) bool {
	now := p.Places(name)
	return len(now) > 0 && len(before) > 0 && !slices.ContainsFunc(now, func(a string) bool {
		return slices.ContainsFunc(before, func(b string) bool { return KindOf(a) == KindOf(b) || KindOf(a) == "" || KindOf(b) == "" })
	})
}

// Elsewhere tells whether a package is there now, but in none of the places where it was: in the lock file of another
// folder, while nobody has looked at the first one.
func (p *Packages) Elsewhere(name string, before []string) bool {
	now := p.Places(name)
	return len(now) > 0 && len(before) > 0 && !slices.ContainsFunc(now, func(place string) bool { return slices.Contains(before, place) })
}

// OfSystem tells whether a place is the list of packages of a system. Those of libraries name a file or folder.
func OfSystem(place string) bool {
	return place != "" && place != NoPlace && !strings.Contains(place, " ")
}

// KindOf is the kind in a place, or nothing.
func KindOf(place string) string {
	kind, _, _ := strings.Cut(place, " ")
	return strings.TrimSuffix(kind, NoPlace)
}

// Lacks tells whether a package is surely not there. Before are the places where it was. Beside are versions
// that may be there, because they are not the one that is asked about.
func (p *Packages) Lacks(name string, before []string, beside ...string) bool {
	return p.Covers(before) && name != "" && !slices.ContainsFunc(p.Versions[name], func(v string) bool { return !slices.Contains(beside, v) }) && !slices.ContainsFunc(p.Except, func(start string) bool { return strings.HasPrefix(name, start) })
}

// Trivy leaves out without a word the packages of these kinds whose version it cannot read: a jar that was renamed or packed
// anew, a line of requirements.txt without an exact version. Its CycloneDX files call them maven and pypi.
var silent = []string{"jar", "pom", "maven", "python-pkg", "pip", "pypi"}

// Unseen tells whether a package can still be there although the list lacks it, because its kind is one of the silent ones.
// It has to be seen in each place where it was. When it was there in several versions, that proves nothing either: the list
// does not say which version is in which place, so nobody knows which one is missing.
func (p *Packages) Unseen(name string, before []string, versions int) bool {
	if !p.CanHide(before) {
		return false
	}
	now, files := p.Places(name), map[string]int{}
	for _, place := range before {
		files[place]++
	}
	return versions > 1 || slices.ContainsFunc(before, func(place string) bool {
		return slices.Contains(silent, KindOf(place)) && (!slices.Contains(now, place) || files[place] > p.CopiesIn(name, place))
	})
}

// CanHide tells whether the list can be silent about a package that was in one of the places before: a copy of it, or all.
func (p *Packages) CanHide(before []string) bool {
	return p != nil && !p.All && slices.ContainsFunc(before, func(place string) bool { return slices.Contains(silent, KindOf(place)) })
}

// Remember returns p with what an earlier list knew about the files of these packages and p does not show any more: how
// many of a folder held one, and in which of the folders that were looked at. The one that is not seen can be there with a
// version that the scanner cannot read. p itself is not changed.
func (p *Packages) Remember(before *Packages, names iter.Seq[string]) *Packages {
	if p == nil || p.All || before == nil {
		return p
	}
	out, own := p, false
	for name := range names {
		for _, place := range before.Places(name) {
			i := slices.Index(out.Kinds, place)
			if i < 0 || len(out.Versions[name]) == 0 || !slices.Contains(silent, KindOf(place)) {
				continue // a folder in which nothing is seen at all may not be there any more
			}
			there, n := slices.Contains(out.In[name], uint16(i)), before.CopiesIn(name, place)
			if there && n <= out.CopiesIn(name, place) {
				continue
			}
			if !own {
				one := *out
				one.In, one.Copies = maps.Clone(one.In), maps.Clone(one.Copies)
				if one.Copies == nil {
					one.Copies = map[string]int{}
				}
				if one.In == nil {
					one.In = map[string][]uint16{}
				}
				out, own = &one, true
			}
			if !there {
				out.In[name] = append(slices.Clip(out.In[name]), uint16(i))
			}
			if n > 1 {
				out.Copies[copied(name, place)] = max(n, out.Copies[copied(name, place)])
			}
		}
	}
	return out
}

// CopiesIn returns how many files of a place hold a package that is there.
func (p *Packages) CopiesIn(name, place string) int { return max(1, p.Copies[copied(name, place)]) }

func copied(name, place string) string { return name + "\x00" + place }

// with puts the lists of two reports together. The result is worth as much as the weaker one. J says what the first one
// knows about its lists, see joined. Without that, they can belong to somebody else.
func (p *Packages) with(o *Packages, j *joined) *Packages {
	if p == nil && o == nil {
		return nil
	}
	none := &Packages{}
	p, o = cmp.Or(p, none), cmp.Or(o, none)
	out := &Packages{Worth: p.Worth, All: p.All && o.All}
	if p.Worth != o.Worth {
		out.Worth = Unknown
	}
	if j.versions == nil {
		j.places, j.versions = map[string]int{}, map[[2]string]bool{}
		out.Except = slices.Clip(p.Except)
		out.join(p, j)
	} else {
		out.Except, out.Kinds, out.Versions, out.In, out.Copies = p.Except, p.Kinds, p.Versions, p.In, p.Copies
	}
	out.Except = append(out.Except, o.Except...)
	out.join(o, j)
	j.steps += len(o.Except) / 16
	return out
}

// join adds a list to one that belongs to j.
func (p *Packages) join(list *Packages, j *joined) {
	place := func(name string) int {
		j.places[name] = len(p.Kinds)
		p.Kinds = append(p.Kinds, name)
		return len(p.Kinds) - 1
	}
	for _, kind := range list.Kinds {
		if _, known := j.places[kind]; !known && len(p.Kinds) < mostPlaces {
			place(kind)
		}
	}
	j.steps += len(list.Kinds) + len(list.Copies)
	for what, n := range list.Copies {
		if p.Copies == nil {
			p.Copies = map[string]int{}
		}
		p.Copies[what] = max(p.Copies[what], n)
	}
	for name, versions := range list.Versions {
		j.steps += 8 * len(versions) // to look one up takes longer than to compare
		if p.Versions == nil {
			p.Versions = map[string][]string{}
		}
		for _, v := range versions {
			v = cmp.Or(v, NoVersion)
			if x := [2]string{name, v}; name != "" && !j.versions[x] {
				j.versions[x] = true
				p.Versions[name] = append(p.Versions[name], v)
			}
		}
		if name == "" {
			continue
		}
		for _, was := range list.Places(name) {
			i, known := j.places[was]
			if !known {
				if len(p.Kinds) == mostPlaces {
					was = NoPlace
				}
				if i, known = j.places[was]; !known {
					i = place(was)
				}
			}
			if p.In == nil {
				p.In = map[string][]uint16{}
			}
			if !slices.Contains(p.In[name], uint16(i)) {
				p.In[name] = append(p.In[name], uint16(i))
			}
		}
	}
}
