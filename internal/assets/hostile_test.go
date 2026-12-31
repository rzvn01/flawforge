package assets

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
)

// node is a piece of a real report, in either language.
type node struct {
	name  string // of a field or an element
	text  string // of a leaf, as it is written
	attrs [][2]string
	list  []*node
	kind  byte // '{', '[', '<', or 0 for a leaf
}

func jsonNode(d *json.Decoder, name string) *node {
	t, err := d.Token()
	if err != nil {
		panic(err)
	}
	switch t := t.(type) {
	case json.Delim:
		n := &node{name: name, kind: byte(t)}
		for d.More() {
			field := ""
			if t == '{' {
				key, _ := d.Token()
				field = key.(string)
			}
			n.list = append(n.list, jsonNode(d, field))
		}
		d.Token()
		return n
	default:
		text, _ := json.Marshal(t)
		return &node{name: name, text: string(text)}
	}
}

func xmlNode(d *xml.Decoder, start xml.StartElement) *node {
	n := &node{name: start.Name.Local, kind: '<'}
	for _, a := range start.Attr {
		n.attrs = append(n.attrs, [2]string{a.Name.Local, a.Value})
	}
	for {
		t, err := d.Token()
		if err != nil {
			panic(err)
		}
		switch t := t.(type) {
		case xml.StartElement:
			n.list = append(n.list, xmlNode(d, t))
		case xml.CharData:
			n.text += strings.TrimSpace(string(t))
		case xml.EndElement:
			return n
		}
	}
}

// hostile writes a real report and changes it on the way: some parts come again and again with other numbers, some texts
// are long, and some lists have something else in them.
type hostile struct {
	*rand.Rand
	w      *bufio.Writer
	size   int // written
	budget int
	many   map[*node]int // how often the children of a part come
	long   map[string]string
	filled map[*node]string // instead of the children of a list
	count  int
	vary   bool // every short text is another one
	told   []string
	failed bool
}

func (h *hostile) write(s string) {
	h.size += len(s)
	if _, err := h.w.WriteString(s); err != nil {
		h.failed = true
	}
}

func (h *hostile) full() bool { return h.failed || h.size > h.budget }

// fresh changes the numbers of a text, so that it is another one each time.
func (h *hostile) fresh(name, text string) string {
	if long, ok := h.long[name]; ok {
		h.count++
		if quoted := strings.HasPrefix(text, `"`); quoted {
			return `"` + strconv.Itoa(h.count) + long + `"`
		}
		return strconv.Itoa(h.count) + long
	}
	if i := strings.Index(text, "CVE-"); i >= 0 && len(h.many) > 0 {
		h.count++
		return text[:i] + fmt.Sprintf("CVE-2026-%07d", h.count%h.cves()) + text[min(len(text), i+13):]
	}
	if h.vary && h.vital(name) {
		h.count++
		if strings.HasPrefix(text, `"`) {
			return `"` + strconv.Itoa(h.count) + text[1:]
		}
		return text + strconv.Itoa(h.count)
	}
	return text
}

// vital are the names that make another finding or another asset.
func (h *hostile) vital(name string) bool {
	switch strings.ToLower(name) {
	case "pkgname", "name", "package", "resource", "bom-ref", "ref", "installedversion", "fixedversion", "version", "host", "ip", "plugin_output", "title", "description", "repository", "digest", "value":
		return true
	}
	return false
}

func (h *hostile) cves() int { return []int{50, 5000, 9_000_000}[len(h.told)%3] }

func (h *hostile) children(n *node, each func(i int, c *node)) {
	times := max(1, h.many[n])
	for i := range times {
		for k, c := range n.list {
			if i > 0 && h.full() {
				return
			}
			each(i*len(n.list)+k, c)
		}
	}
}

func (h *hostile) json(n *node) {
	if n.kind == 0 {
		h.write(h.fresh(n.name, n.text))
		return
	}
	h.write(string(n.kind))
	if with := h.filled[n]; with != "" {
		// As much as one entry may have, and then the next one.
		h.write(with)
		for range 900_000 / (len(with) + 1) {
			h.write("," + with)
		}
	} else {
		h.children(n, func(i int, c *node) {
			if i > 0 {
				h.write(",")
			}
			if n.kind == '{' {
				h.write(strconv.Quote(c.name) + ":")
			}
			h.json(c)
		})
	}
	h.write(map[byte]string{'{': "}", '[': "]"}[n.kind])
}

func escaped(s string) string {
	var b strings.Builder
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

func (h *hostile) xml(n *node) {
	h.write("<" + n.name)
	for _, a := range n.attrs {
		h.write(" " + a[0] + `="` + escaped(h.fresh(a[0], a[1])) + `"`)
	}
	h.write(">")
	h.write(escaped(h.fresh(n.name, n.text)))
	h.children(n, func(_ int, c *node) { h.xml(c) })
	h.write("</" + n.name + ">")
}

func all(n *node, do func(*node)) {
	do(n)
	for _, c := range n.list {
		all(c, do)
	}
}

// newHostile chooses what is done to a report. The same seed does the same.
func newHostile(seed uint64, root *node) *hostile {
	h := &hostile{Rand: rand.New(rand.NewPCG(seed, 1)), many: map[*node]int{}, long: map[string]string{}, filled: map[*node]string{}}
	h.budget = 20<<20 + h.IntN(235<<20)
	var parts, lists []*node
	names := []string{}
	all(root, func(n *node) {
		if len(n.list) > 0 {
			parts = append(parts, n)
			if n.kind == '[' {
				lists = append(lists, n)
			}
		}
		if n.kind == 0 || n.kind == '<' && len(n.list) == 0 {
			names = append(names, n.name)
		}
		for _, a := range n.attrs {
			names = append(names, a[0])
		}
	})
	size := func(n *node) (bytes int) {
		all(n, func(c *node) {
			bytes += len(c.name) + len(c.text) + 4
			for _, a := range c.attrs {
				bytes += len(a[0]) + len(a[1]) + 4
			}
		})
		return bytes
	}
	// A large part without an end, and small ones as often as one entry of a report allows.
	slices.SortFunc(parts, func(a, b *node) int { return size(b) - size(a) })
	without := parts[h.IntN(min(len(parts), 6))]
	h.many[without] = 1 << 30
	h.told = append(h.told, without.name+" without an end")
	for range h.IntN(3) {
		n := parts[h.IntN(len(parts))]
		if h.many[n] == 0 {
			h.many[n] = 1 + []int{2000, 50_000, 700_000}[h.IntN(3)]/size(n)
			h.told = append(h.told, fmt.Sprintf("%s x%d", n.name, h.many[n]))
		}
	}
	h.vary = h.IntN(2) == 0
	for range h.IntN(4) {
		name := names[h.IntN(len(names))]
		size := []int{40, 280, 280, 4000, 4000, 60_000}[h.IntN(6)]
		text := []string{noise(size), strings.Repeat("&", size), strings.Repeat("\xff", size), strings.Repeat("a,", size/2), strings.Repeat("CVE-2026-1111,", size/14), strings.Repeat("https://example.org/a ", size/22)}[h.IntN(6)]
		if root.kind != '<' {
			text = strings.ReplaceAll(text, "\\", "")
		}
		h.long[name] = text
		h.told = append(h.told, fmt.Sprintf("%s of %d", name, size))
	}
	if len(lists) > 0 && h.IntN(3) == 0 {
		n := lists[h.IntN(len(lists))]
		h.filled[n] = []string{"0", "{}", `""`, "[]"}[h.IntN(4)]
		h.told = append(h.told, n.name+" of "+h.filled[n])
	}
	return h
}

// realReports are the examples of all formats, with the function that reads them.
func realReports(t *testing.T) (names []string, roots map[string]*node, read map[string]func(io.Reader) ([]report.Report, error)) {
	files, _ := filepath.Glob("../report/testdata/*.*")
	roots, read = map[string]*node{}, map[string]func(io.Reader) ([]report.Report, error){}
	parse := func(r io.Reader) ([]report.Report, error) { return report.Parse(r, 256<<20) }
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Base(file)
		names, read[name] = append(names, name), parse
		if strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".sarif") { // SARIF is JSON
			roots[name] = jsonNode(json.NewDecoder(bytes.NewReader(data)), "")
			continue
		}
		d := xml.NewDecoder(bytes.NewReader(data))
		for roots[name] == nil {
			token, err := d.Token()
			if err != nil {
				t.Fatal(name, err)
			}
			if start, ok := token.(xml.StartElement); ok {
				roots[name] = xmlNode(d, start)
			}
		}
	}
	read["harbor.json"] = func(r io.Reader) ([]report.Report, error) {
		one, err := report.Harbor(r, 256<<20)
		if err != nil {
			return nil, err
		}
		one.Asset = report.Image("shop:1", "")
		return []report.Report{*one}, nil
	}
	for _, name := range []string{"osv-image.json", "osv-source.json"} { // a report without a name is refused
		read[name] = func(r io.Reader) ([]report.Report, error) {
			list, err := parse(r)
			for i := range list {
				list[i].Asset.Name = "shop"
			}
			return list, err
		}
	}
	const track = "dependency-track.json"
	names = append(names, track)
	roots[track] = jsonNode(json.NewDecoder(strings.NewReader(`[{"component":{"name":"core","group":"org.example","version":"1.0","purl":"pkg:maven/org.example/core@1.0"},"vulnerability":{"vulnId":"GHSA-1","title":"A","description":"x","severity":"HIGH","references":"* [https://example.org/a](https://example.org/a)","aliases":[{"cveId":"CVE-2026-0001"},{"cveId":"CVE-2026-0002"}]},"analysis":{"isSuppressed":false}}]`)), "")
	read[track] = func(r io.Reader) ([]report.Report, error) {
		all := report.NewTrack(256<<20, false)
		if _, err := all.Page(r); err != nil {
			return nil, err
		}
		one, err := all.Report()
		if err != nil {
			return nil, err
		}
		one.Asset = report.Asset{Kind: "app", Name: "shop"}
		return []report.Report{*one}, nil
	}
	return names, roots, read
}

// TestHostileReport is the process of TestHostileReports. It reads, takes over, saves, loads and shows each report.
func TestHostileReport(t *testing.T) {
	from, err := strconv.ParseUint(os.Getenv("HOSTILE"), 10, 64)
	if err != nil {
		t.Skip("only for TestHostileReports")
	}
	number, _ := strconv.ParseUint(os.Getenv("HOSTILE_COUNT"), 10, 64)
	debug.SetGCPercent(25)
	debug.SetMemoryLimit(870 << 20)
	// With nothing else in memory, the collector would run every few megabytes. The server has an inventory beside it.
	ballast = make([]byte, ballastSize)
	names, roots, read := realReports(t)
	peak, what, began := uint64(0), "", time.Now()
	var watch sync.Mutex // over these three
	go func() {
		heap := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}} // to ask for it does not stop the program
		for {
			metrics.Read(heap)
			watch.Lock()
			if peak = max(peak, max(heap[0].Value.Uint64(), ballastSize)-ballastSize); peak > 1200<<20 || time.Since(began) > mostClock {
				fmt.Printf("\nhostile %s: stopped at %d MB after %.0f s\n", what, peak>>20, time.Since(began).Seconds())
				os.Exit(1)
			}
			watch.Unlock()
			time.Sleep(5 * time.Millisecond)
		}
	}()
	for seed := from; seed < from+number; seed++ {
		name := names[seed%uint64(len(names))]
		h := newHostile(seed, roots[name])
		// To make the file is no part of the work, so it is there before.
		file, err := os.Create(filepath.Join(t.TempDir(), "hostile"))
		if err != nil {
			t.Fatal(err)
		}
		h.w = bufio.NewWriterSize(file, 1<<20)
		if roots[name].kind == '<' {
			h.xml(roots[name])
		} else {
			h.json(roots[name])
		}
		h.w.Flush()
		file.Seek(0, io.SeekStart)
		runtime.GC()
		watch.Lock()
		what, began = fmt.Sprintf("%d %s %d MB (%s)", seed, name, h.budget>>20, strings.Join(h.told, ", ")), time.Now()
		peak = 0
		watch.Unlock()
		worked := cpuTime()
		list, err := read[name](file)
		parsed := cpuTime() - worked
		size, _ := file.Seek(0, io.SeekCurrent)
		file.Close()
		os.Remove(file.Name())
		result := ""
		if err != nil {
			result = err.Error()
			if errors := new(report.Error); !asError(err, &errors) {
				t.Errorf("%s: not an error of the file: %v", what, err)
			}
		} else {
			result = takeAll(t, list)
		}
		list = nil
		watch.Lock()
		peak, took, clock := peak, cpuTime()-worked, time.Since(began)
		watch.Unlock()
		fmt.Printf("\nhostile %s: %d MB, %.1f s of work, %.1f s to read %d MB, %.1f s by the clock, %s\n", what, peak>>20, took.Seconds(), parsed.Seconds(), size>>20, clock.Seconds(), result)
		if peak > mostMemory || took > mostWork {
			t.Errorf("%s takes %d MB and %v", what, peak>>20, took)
		}
	}
}

const (
	ballastSize = 64 << 20
	mostWork    = 45 * time.Second // the slowest of 260 files takes 23 s, and the slowest of the usual 27 half of that
	mostClock   = 15 * time.Minute // only against work without an end: the machine can have a lot to do beside this
)

var ballast []byte

func asError(err error, target **report.Error) bool {
	e, ok := err.(*report.Error)
	*target = e
	return ok || err == report.ErrNoReport
}

func takeAll(t *testing.T, list []report.Report) string {
	b := newBench(t)
	c, h := b.set.Change(), b.handed()
	findings, refused := 0, 0
	for _, one := range Pool(list) {
		got, err := c.Take(one, h)
		if findings += got.Findings; err != nil {
			refused++
		}
	}
	rows, err := c.Rows(b.now)
	if err != nil {
		t.Fatal(err)
	}
	marks := map[string]string{}
	for i := range rows.Save {
		rows.Save[i].Mark = "m"
		marks[rows.Save[i].ID] = "m"
	}
	b.set = c.Saved(rows)
	hits := b.set.Hits()
	if len(b.set.all) > 0 {
		texts := c.texts[b.set.all[0].ID]
		if len(b.set.all[0].hits) > 0 {
			if d, err := b.set.Detail(b.set.flaws[b.set.all[0].hits[0].Flaw].CVE, func(string) ([]byte, error) { return texts, nil }); d == nil || err != nil {
				t.Error("no details:", err)
			}
		}
	}
	b.set, c = nil, nil
	next := Empty().Load(&store.Reports{Marks: marks, Changed: rows.Save})
	if bad := next.Unreadable(); len(bad) > 0 || next.Hits() != hits {
		t.Error("it is not the same when it is read again:", bad)
		return ""
	}
	next.Inventory(nil, groupOf)
	return fmt.Sprintf("%d reports, %d findings, %d refused", len(rows.Save), findings, refused)
}

// TestHostileReports throws changed reports of every format at the reader. HOSTILE_COUNT=1000 HOSTILE_FROM=0 does more.
func TestHostileReports(t *testing.T) {
	if testing.Short() {
		t.Skip("takes a minute")
	}
	count := os.Getenv("HOSTILE_COUNT")
	if count == "" {
		count = "27"
	}
	from := os.Getenv("HOSTILE_FROM")
	if from == "" {
		from = "1"
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHostileReport$", "-test.timeout=2h")
	cmd.Env = append(os.Environ(), "HOSTILE="+from, "HOSTILE_COUNT="+count)
	out, err := cmd.CombinedOutput()
	if err != nil || testing.Verbose() {
		t.Logf("%s", out)
	}
	if err != nil {
		t.Error(err)
	}
}
