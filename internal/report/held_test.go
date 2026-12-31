package report

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
)

const (
	many = 100
	long = 10 << 10 // bytes of a text
)

// noisy is another text each time, so that nothing is kept only once.
type noisy struct {
	n     int
	usual string // with it, what the sample has stands between spaces
}

func (x *noisy) text() string {
	x.n++
	if x.usual != "" {
		return strings.Repeat(" ", long+x.n) + x.usual
	}
	return fmt.Sprintf("n%d", x.n) + strings.Repeat("x", long)
}

// measured looks at the memory in use shortly before the end of a file.
type measured struct {
	r          io.Reader
	left       int
	base, held uint64
}

func (m *measured) Read(p []byte) (int, error) {
	n, err := m.r.Read(p)
	if before := m.left; before > 0 {
		if m.left -= n; m.left <= 0 {
			now := live()
			m.held = now - min(now, m.base)
		}
	}
	return n, err
}

func live() uint64 {
	runtime.GC()
	runtime.GC() // pools let go of their buffers in the second one only
	var s runtime.MemStats
	runtime.ReadMemStats(&s)
	return s.HeapAlloc
}

// place is a text in a sample, and the list around it whose item is written many times.
type jsonPlace struct {
	path []any // names and positions
	list int   // length of the path to the list or object
	key  bool  // the name of a field is the text
}

func placesOf(v any, path []any, lists []int, each func(jsonPlace)) {
	switch v := v.(type) {
	case map[string]any:
		for i, name := range slices.Sorted(maps.Keys(v)) {
			here := append(slices.Clone(path), name)
			if i == 0 && len(path) > 1 {
				each(jsonPlace{here, len(path), true})
			}
			placesOf(v[name], here, lists, each)
		}
	case []any:
		if len(v) > 0 { // pruned: the items are alike
			placesOf(v[0], append(slices.Clone(path), 0), append(slices.Clone(lists), len(path)), each)
		}
	case string:
		if padded && !strings.Contains(v, "CVE-") {
			return // spaces matter where the start of a text is looked at
		}
		for _, list := range lists {
			each(jsonPlace{path, list, false})
		}
	}
}

// pruned leaves one item of each list, because they are alike, and nothing long.
func pruned(v any) any {
	switch v := v.(type) {
	case map[string]any:
		shapes := map[string]bool{}
		for _, name := range slices.Sorted(maps.Keys(v)) {
			v[name] = pruned(v[name])
			// Of an object with names of its own, such as packages, one is enough.
			if inner, ok := v[name].(map[string]any); ok && len(inner) > 0 {
				shape := strings.Join(slices.Sorted(maps.Keys(inner)), " ")
				if shapes[shape] {
					delete(v, name)
				}
				shapes[shape] = true
			}
		}
	case []any:
		for i := range v[:min(1, len(v))] {
			v[i] = pruned(v[i])
		}
		return v[:min(1, len(v))]
	case string:
		return v[:min(len(v), 200)]
	}
	return v
}

// grown writes the sample with the text at the place many times.
func grown(sample any, p jsonPlace, x *noisy) any {
	var change func(v any, path []any, at int) any
	one := func(v any, path []any) any { return change(v, path, -1) }
	change = func(v any, path []any, at int) any {
		if at == 0 {
			if p.key {
				all := maps.Clone(v.(map[string]any))
				for range many {
					all[x.text()] = v.(map[string]any)[path[0].(string)]
				}
				return all
			}
			var all []any
			for range many {
				all = append(all, one(v.([]any)[path[0].(int)], path[1:]))
			}
			return all
		}
		if len(path) == 0 {
			x.usual, _ = v.(string)
			if x.n >= 0 && !padded {
				x.usual = ""
			}
			return x.text()
		}
		if m, ok := v.(map[string]any); ok {
			m = maps.Clone(m)
			m[path[0].(string)] = change(m[path[0].(string)], path[1:], at-1)
			return m
		}
		l := slices.Clone(v.([]any))
		l[path[0].(int)] = change(l[path[0].(int)], path[1:], at-1)
		return l
	}
	return change(sample, p.path, p.list)
}

var padded bool

// Whatever is long and often in a file, a reader keeps no more of it than the limit for all, or refuses the file. A test for
// each reader, because each takes up to a minute.
func TestEverythingCountsCycloneDX(t *testing.T)  { everythingCounts(t, "cyclonedx", 60) }
func TestEverythingCountsGreenbone(t *testing.T)  { everythingCounts(t, "greenbone", 100) }
func TestEverythingCountsGrype(t *testing.T)      { everythingCounts(t, "grype", 60) }
func TestEverythingCountsHarbor(t *testing.T)     { everythingCounts(t, "harbor", 30) }
func TestEverythingCountsNessus(t *testing.T)     { everythingCounts(t, "nessus", 100) }
func TestEverythingCountsOperator(t *testing.T)   { everythingCounts(t, "operator", 50) }
func TestEverythingCountsOSV(t *testing.T)        { everythingCounts(t, "osv", 60) }
func TestEverythingCountsTrivy(t *testing.T)      { everythingCounts(t, "trivy", 60) }
func TestEverythingCountsVuls(t *testing.T)       { everythingCounts(t, "vuls-container", 100) }
func TestEverythingCountsVulsServer(t *testing.T) { everythingCounts(t, "vuls-server", 200) }
func TestEverythingCountsInside(t *testing.T)     { everythingCounts(t, "inside", 4) }

// everythingCounts tries the samples whose names begin like this, at least so many files made from them.
func everythingCounts(t *testing.T, reader string, least int) {
	defer debug.SetGCPercent(debug.SetGCPercent(-1)) // live asks for it
	defer func(kept, longest int, entry, value int64) {
		mostKept, mostLong, mostEntry, mostValue = kept, longest, entry, value
	}(mostKept, mostLong, mostEntry, mostValue)
	mostKept, mostLong, mostEntry, mostValue = 96<<10, 32<<10, 96<<10, 96<<10
	const most = 400 << 10 // the files have 1 MB
	parse := Parse
	check := func(name string, data []byte) {
		t.Helper()
		m := &measured{r: bytes.NewReader(data), left: len(data) * 95 / 100, base: live()}
		list, err := parse(m, 256<<20)
		if m.held > most {
			t.Errorf("%s: %d KB in use near the end of %d KB, %v", name, m.held>>10, len(data)>>10, err)
		}
		if held := live(); err == nil && held > m.base+most {
			t.Errorf("%s: %d KB in the reports", name, (held-m.base)>>10)
		}
		runtime.KeepAlive(list)
	}
	files, err := filepath.Glob("testdata/*")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		name := strings.NewReplacer("scan.nessus", "nessus.xml", ".sarif", ".sarif.json").Replace(filepath.Base(file))
		if !strings.HasPrefix(name, reader) {
			continue
		}
		if parse = Parse; name == "harbor.json" {
			parse = func(r io.Reader, limit int64) ([]Report, error) {
				one, err := Harbor(r, limit)
				if err != nil {
					return nil, err
				}
				return []Report{*one}, nil
			}
		}
		for _, padded = range []bool{false, true} {
			if strings.HasSuffix(name, ".json") {
				var sample any
				if err := json.Unmarshal(data, &sample); err != nil {
					t.Fatal(name, err)
				}
				sample = pruned(sample)
				// Also many reports in one file.
				known := map[string]bool{}
				placesOf([]any{sample}, nil, nil, func(p jsonPlace) {
					// The same field of the same kind of object is read in one way.
					same := fmt.Sprint(p.path[max(0, len(p.path)-3):], len(p.path)-p.list, p.key)
					if known[same] {
						return
					}
					known[same] = true
					if p.key && padded {
						return
					}
					all := grown([]any{sample}, p, &noisy{}).([]any)
					var file any = all
					if len(all) == 1 {
						file = all[0]
					}
					text, err := json.Marshal(file)
					if err != nil {
						t.Fatal(err)
					}
					n++
					check(fmt.Sprint(name, " ", p.path, " at ", p.list, " key ", p.key, " padded ", padded), text)
				})
				continue
			}
			root := &node{}
			if err := xml.Unmarshal(data, root); err != nil {
				t.Fatal(name, err)
			}
			root.prune()
			root.places(nil, func(path []int, at int, what string) {
				n++
				var out bytes.Buffer
				root.write(&out, path, at, what, &noisy{})
				check(fmt.Sprint(name, " ", root.names(path), " at ", at, " ", what, " padded ", padded), out.Bytes())
			})
		}
	}
	for name, file := range oneByOne() {
		if !strings.HasPrefix(name, reader) {
			continue
		}
		parse = Parse
		check(name, []byte(file))
		n++
	}
	if n < least {
		t.Error("only", n, "files")
	}
	t.Log(n, "files")
}

// oneByOne are files whose texts have to have a certain form to be kept, or to lie inside each other.
func oneByOne() map[string]string {
	x := &noisy{}
	all := func(n int, each func(text string) string) string {
		var out strings.Builder
		for range n {
			out.WriteString(each(x.text()))
		}
		return out.String()
	}
	nessus := func(plugin, output string) string {
		return `<NessusClientData_v2><Report name="r"><ReportHost name="h">` + all(many, func(s string) string {
			return `<ReportItem port="0" severity="0" pluginID="` + plugin + `"><plugin_output>` + fmt.Sprintf(output, s) + `</plugin_output></ReportItem>`
		}) + `</ReportHost></Report></NessusClientData_v2>`
	}
	vuls := func(field, item string) string {
		return `{"jsonVersion":4,"serverName":"s","scannedCves":{"CVE-2026-0001":{"` + field + `":[` + strings.TrimSuffix(all(many, func(s string) string { return fmt.Sprintf(item, s) + "," }), ",") + `]}}}`
	}
	osv := func(inner string) string {
		return `{"results":[{"source":{"path":"/a","type":"lockfile"},"packages":[{"package":{"name":"p","version":"1","ecosystem":"npm"},"vulnerabilities":[{"id":"CVE-2026-0001",` + inner + `}]}]}]}`
	}
	return map[string]string{
		"nessus protocol": nessus("110095", "Protocol : %s"),
		"nessus failed":   nessus("104410", "Protocol : %s"),
		"greenbone sign-in": `<report><host><ip>10.0.0.1</ip>` + all(many, func(s string) string {
			return `</host><host><ip>10.0.0.` + fmt.Sprint(x.n) + `</ip><detail><name>Auth-` + s + `-Failure</name><value>x</value></detail>`
		}) + `</host></report>`,
		"inside: XML tags":  `<report>` + all(90, func(s string) string { return `<a b="` + s + `">` }),
		"inside: XML names": `<report>` + all(90, func(s string) string { return `<` + s + `>` }),
		"cyclonedx inside":  `{"bomFormat":"CycloneDX","components":[` + all(90, func(s string) string { return `{"version":"` + s + `","components":[` }),
		"cyclonedx properties": `{"bomFormat":"CycloneDX","metadata":{"component":{"name":"x",` + strings.TrimSuffix(all(many, func(s string) string {
			return `"properties":[{"name":"aquasecurity:trivy:RepoTag","value":"` + s + `"}],`
		}), ",") + `}}}`,
		"inside: JSON names":       `{` + all(19, func(s string) string { return `"` + s + s + s + s + s + `":1,` }) + `"x":1}`,
		"inside: JSON values":      `{` + all(19, func(s string) string { return `"` + s[:10] + `":"` + s + s + s + s + s + `",` }) + `"x":1}`,
		"vuls-container packages":  vuls("affectedPackages", `{"name":"%s"}`),
		"vuls-container libraries": vuls("libraryFixedIns", `{"path":"%s"}`),
		"vuls-container updates":   vuls("windowsKBFixedIns", `"%s"`),
		"vuls-container products":  vuls("cpeURIs", `"%s"`),
		"vuls-container ids":       `{"jsonVersion":4,"serverName":"s","scannedCves":{` + strings.TrimSuffix(all(many, func(s string) string { return fmt.Sprintf(`"%s CVE-2026-%04d":{},`, strings.Repeat(" ", long), x.n) }), ",") + `}}`,
		"osv fixed":                osv(`"affected":[{"package":{"name":"p","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[` + strings.TrimSuffix(all(many, func(s string) string { return `{"fixed":"` + s + `"},` }), ",") + `]}]}]`),
		"osv links":                osv(`"references":[` + strings.TrimSuffix(all(many, func(s string) string { return `{"url":"https://a/` + s + `"},` }), ",") + `]`),
		"trivy packages":           `{"SchemaVersion":2,"ArtifactName":"a","Results":[{"Class":"os-pkgs","Packages":[` + strings.TrimSuffix(all(2000, func(s string) string { return `{"Name":"` + s[:200] + fmt.Sprint(x.n) + `","Version":"1"},` }), ",") + `]}]}`,
	}
}

// node is an element of XML.
type node struct {
	XMLName  xml.Name
	Attrs    []xml.Attr `xml:",any,attr"`
	Text     string     `xml:",chardata"`
	Children []*node    `xml:",any"`
}

// places calls each for every text and attribute of the first element of each kind, with each element around it.
func (n *node) places(path []int, each func(path []int, at int, what string)) {
	for _, at := range slices.Compact([]int{min(1, len(path)), max(0, len(path)-2), max(0, len(path)-1), len(path)}) {
		if at == 0 {
			continue
		}
		if len(n.Children) == 0 && (!padded || strings.Contains(n.Text, "CVE-")) {
			each(path, at, "text")
		}
		for _, a := range n.Attrs {
			if !padded || strings.Contains(a.Value, "CVE-") {
				each(path, at, a.Name.Local)
			}
		}
		if at > 1 && len(n.Children) > 0 && !padded {
			each(path, at, "xmlns:x") // one that nobody asked for
		}
	}
	for i, c := range n.Children {
		c.places(append(slices.Clone(path), i), each)
	}
}

// prune leaves one child of each kind.
func (n *node) prune() {
	seen := map[string]bool{}
	n.Children = slices.DeleteFunc(n.Children, func(c *node) bool {
		key := c.XMLName.Local
		for _, a := range c.Attrs {
			if a.Name.Local == "type" || a.Name.Local == "name" || a.Name.Local == "pluginID" {
				key += " " + a.Value
			}
		}
		defer func() { seen[key] = true }()
		return seen[key]
	})
	for _, c := range n.Children {
		c.prune()
	}
}

func (n *node) names(path []int) string {
	out := n.XMLName.Local
	for _, i := range path {
		n = n.Children[i]
		out += "/" + n.XMLName.Local
	}
	return out
}

// write repeats the element that is at steps down the path.
func (n *node) write(out *bytes.Buffer, path []int, at int, what string, x *noisy) {
	here := path != nil && len(path) == 0
	value := func(usual string) string {
		x.usual = ""
		if padded {
			x.usual = usual
		}
		return x.text()
	}
	fmt.Fprintf(out, "<%s", n.XMLName.Local)
	for _, a := range n.Attrs {
		text := a.Value
		if here && a.Name.Local == what {
			text = value(text)
		}
		fmt.Fprintf(out, ` %s="%s"`, a.Name.Local, escaped(text))
	}
	if here && what == "xmlns:x" {
		fmt.Fprintf(out, ` xmlns:x="%s"`, value("y"))
	}
	out.WriteByte('>')
	text := n.Text
	if here && what == "text" {
		text = value(text)
	}
	out.WriteString(escaped(text))
	for i, c := range n.Children {
		if len(path) > 0 && path[0] == i {
			for range map[bool]int{true: many, false: 1}[at == 1] {
				c.write(out, path[1:], at-1, what, x)
			}
			continue
		}
		c.write(out, nil, 0, "", x)
	}
	fmt.Fprintf(out, "</%s>", n.XMLName.Local)
}

var escaped = strings.NewReplacer("&", "&amp;", "<", "&lt;", `"`, "&#34;").Replace
