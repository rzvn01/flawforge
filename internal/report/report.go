// Package report reads the reports of other vulnerability scanners.
package report

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

// Asset is what was scanned.
type Asset struct {
	Kind    string   // "host", "image" or "app"
	Name    string   // what people call it: host name, image with tag, repository. Empty when the report does not say
	Address string   // IP, when known
	OS      string   // "Ubuntu 24.04", when known
	ID      string   // the scanner's stable identity when it has one: image digest, agent or asset UUID
	Used    []string // Kubernetes workloads that run the image: "namespace/kind/name/container"

	// When an image was built and when it was pushed, as the source says. Zero when it does not.
	Built, Pushed time.Time
	// What changes whenever the thing itself does: digests of the image ("@sha256:…" in a registry, "sha256:…" of its
	// configuration), or the import of a package list. NoBuild among them: there is one that nobody named.
	Builds   []string
	Platform string // of an image, when known: "arm64"
	Or       string // the other name that an image can have, when the report does not tell which one is right
}

const NoBuild = "?"

// Finding is one CVE in one package of an asset.
type Finding struct {
	CVE, Package, Installed, Fixed string
	NoFix                          string   // there is no fixed version: one of the words in reasons, or empty
	Severity                       string   // Critical, High, Medium, Low, Unknown
	Score                          *float64 // CVSS base, newest version. OSV-Scanner: the highest
	Title, Description             string
	Published                      time.Time
	Links                          []string // may be shared between findings: do not change it
	Where                          string   // path, port or layer, short
	Check                          string   // of a scanner from the network: the ID of the check that found it, or several with ", " between them
	Also                           []string // what it was called before it had a CVE, such as a GHSA
	Cut                            bool     // the description or the links were left out, because the report has too many
}

// ByCheck stands before the ID of a check in Report.Ignored, where others have a package.
const ByCheck = "check "

// NoCheck stands for a check without an ID.
const NoCheck = "?"

// Retest is a check that has surely looked for a CVE on the host again and not found it. A parser may only say so when it
// knows of no other way in which the scanner comes to that word.
type Retest struct {
	CVE, Check string
	At         time.Time
	Places     []string // where it has looked: "443/tcp", or "" for the host as a whole
}

// Report is what one scan says about one asset.
type Report struct {
	Scanner  string // "trivy", "grype", "greenbone", "nessus", "cyclonedx", "sarif", "dependency-track", "vuls", "osv-scanner", "defender", "insightvm", "qualys", "dependabot", "inspector", "fleet", "crowdstrike"
	Version  string
	Asset    Asset
	Scanned  time.Time // zero when the report does not say
	Findings []Finding
	Skipped  int    // entries without a CVE
	NoSignIn string // why the scan saw the host only from the network. What needs a sign-in cannot be in it then
	Partial  string // why a finding that is missing here may still exist. Empty when the scan saw everything it can see
	Inside   string // the file that was scanned, when the name of the asset is only what this file says about itself
	Size     int    // about how many bytes of memory it takes

	Packages *Packages // nil when the file does not list them
	Ignored  []string  // what the scanner found and was told to leave out: the CVE, and after a space the package when it says which
	Retested []Retest  // of a scanner that says for each finding when it looked for it again
	Method   string    // the settings of the scan that decide what it can find, when the file names them
	Look     Look      // only of scanners that look from the network
	NoCVE    []string  // what the first MostNoCVE different entries without a CVE are called instead

	Other []Other // of them, those that say something by themselves, at most MostOther

	joined *joined // while reports are put together
}

// joined is what a report has that several were put together to. Its lists belong to it alone, so they can grow where
// they are, and it knows what is in them: a file can have thousands of reports about one asset.
type joined struct {
	builds   map[string]bool
	places   map[string]int     // in Packages.Kinds
	versions map[[2]string]bool // by package
	steps    int                // of the work so far

	// What finish makes the texts of the report from. Each of them would be written again for every report otherwise.
	methods         map[string]bool // when they differ
	machines, ports map[string]bool
	limited         []byte
}

// about notes what two reports say about the way they looked. K belongs to the second one.
func (j *joined) about(r, o *Report, k *joined) {
	switch {
	case j.machines != nil:
		o.finish()
	case k.machines != nil: // the second one was put together already, and this one goes in front there
		j.machines, j.ports, j.limited, j.methods = k.machines, k.ports, []byte(r.Look.Limited), k.methods
		j.steps += len(k.limited) / 16
		if string(k.limited) != r.Look.Limited {
			j.limited = bytes.Trim(append(append(j.limited, "; "...), k.limited...), "; ")
		}
		j.sees(&r.Look)
		if j.methods == nil {
			j.method(r, o.Method)
		} else if r.Method == "" {
			j.methods = nil
		} else {
			j.uses(r.Method)
		}
		return
	default:
		j.machines, j.ports, j.limited = map[string]bool{}, map[string]bool{}, []byte(r.Look.Limited)
		j.sees(&r.Look)
	}
	j.sees(&o.Look)
	if string(j.limited) != o.Look.Limited {
		j.limited = bytes.Trim(append(append(j.limited, "; "...), o.Look.Limited...), "; ")
	}
	j.method(r, o.Method)
}

func (j *joined) sees(l *Look) {
	for _, id := range l.Machine {
		j.machines[id] = true
	}
	for _, port := range l.Ports {
		j.ports[port] = true
	}
}

// method adds the settings of another scan. When those of one of them are not known, nothing is.
func (j *joined) method(r *Report, other string) {
	switch {
	case j.methods == nil && r.Method == other:
	case r.Method == "" || other == "":
		r.Method, j.methods = "", nil
	default:
		if j.methods == nil {
			j.methods = map[string]bool{}
			j.uses(r.Method)
		}
		j.uses(other)
	}
}

func (j *joined) uses(method string) {
	for part := range strings.SplitSeq(method, andMethod) {
		j.methods[part] = true
	}
}

// finish writes down what was put together. Before it, the report is not complete.
func (r *Report) finish() {
	j := r.joined
	if j == nil || j.machines == nil {
		return
	}
	r.Look.Limited, r.Look.Machine = string(j.limited), slices.Sorted(maps.Keys(j.machines))
	r.Look.Ports = slices.Sorted(maps.Keys(j.ports))
	if j.methods != nil {
		r.Method = strings.Join(slices.Sorted(maps.Keys(j.methods)), andMethod) // in an order of their own
	}
}

// andMethod stands between the settings of several scans.
const andMethod = " + "

// unite adds what another report of the same scan says about the asset, without the findings.
func (r *Report) unite(o *Report) {
	j, k := cmp.Or(r.joined, &joined{}), cmp.Or(o.joined, &joined{})
	j.about(r, o, k)
	if r.joined == nil {
		r.Ignored = slices.Clip(r.Ignored)
	}
	r.Retested = nil // each says it for itself only
	r.Packages, r.Look = r.Packages.with(o.Packages, j), r.Look.with(o.Look)
	r.Ignored = append(r.Ignored, o.Ignored...)
	j.steps += k.steps + 1 + len(o.Ignored)/16 // these are only copied
	own, more := r.Asset.KnownBuilds(), o.Asset.KnownBuilds()
	if list := (&joinedList{own, j.builds}).with(&joinedList{more, k.builds}, &j.steps); len(list.items) > len(own) || len(own) > 0 && len(r.Asset.Builds) > 0 {
		r.Asset.Builds, j.builds = list.items, list.in
	}
	r.joined = j
	if r.Asset.Platform != o.Asset.Platform {
		r.Asset.Platform = ""
	}
}

// joinedList is a list with what is in it, or nil when nobody has looked and it can belong to somebody else.
type joinedList struct {
	items []string
	in    map[string]bool
}

// with returns the list and what the other one has more, in that order. The shorter one is gone through.
func (a *joinedList) with(b *joinedList, steps *int) *joinedList {
	if a.in == nil {
		a = &joinedList{slices.Clip(a.items), make(map[string]bool, len(a.items))}
		for _, x := range a.items {
			a.in[x] = true
		}
		*steps += len(a.items)
	}
	if len(b.in) != len(b.items) || len(b.items) <= len(a.items) { // or something is in it twice
		*steps += len(b.items)
		for _, x := range b.items {
			if !a.in[x] {
				a.items, a.in[x] = append(a.items, x), true
			}
		}
		return a
	}
	*steps += len(a.items) + len(b.items)/16 // which are only copied
	out := &joinedList{make([]string, 0, len(a.items)+len(b.items)), b.in}
	out.items = append(out.items, a.items...)
	if slices.ContainsFunc(a.items, func(x string) bool { return b.in[x] }) {
		*steps += len(b.items)
		for _, x := range b.items {
			if !a.in[x] {
				out.items = append(out.items, x)
			}
		}
	} else {
		out.items = append(out.items, b.items...)
	}
	for _, x := range a.items {
		out.in[x] = true
	}
	return out
}

// Unite puts two reports about the same asset together.
func (r *Report) Unite(o *Report) {
	r.Gather(o)
	r.finish()
}

// Gather is Unite for many reports. The report is complete after Gathered.
func (r *Report) Gather(o *Report) {
	r.Asset.Builds = r.Asset.KnownBuilds()
	next := *o
	next.joined = nil // it still belongs to somebody
	r.unite(&next)
	r.Findings, r.Size = append(r.Findings, o.Findings...), r.Size+o.Size
	r.skipped(o)
	if o.Scanned.After(r.Scanned) {
		r.Scanned = o.Scanned
	}
}

// Gathered ends what Gather has begun.
func (r *Report) Gathered() {
	r.finish()
	r.joined = nil
}

// KnownBuilds are the builds of an asset. The ID of an image is its digest in the registry, unless the scanner said more.
func (a *Asset) KnownBuilds() []string {
	switch {
	case a.Kind == "host":
		return nil
	case len(a.Builds) > 0:
		return a.Builds
	case a.Kind == "image" && a.ID != "":
		return []string{"@" + a.ID}
	}
	return []string{NoBuild}
}

// Error is a problem with the file that its sender can solve.
type Error struct {
	Text string
	// Quoted is what the file says about it. A file that comes from a server in the network can say anything.
	Quoted string
}

func (e *Error) Error() string {
	if e.Quoted == "" {
		return e.Text
	}
	return e.Text + ": " + e.Quoted
}

func fail(format string, args ...any) error { return &Error{Text: fmt.Sprintf(format, args...)} }

const (
	mostAssets   = 50_000
	mostFindings = 500_000
	mostOfOne    = 100_000 // findings of one asset
	mostDepth    = 100

	mostAttributes = 200 // of one tag

	mostWork = 4 * mostFindings // items of lists, and findings before the same ones are put together
	// The same for the builds and packages of reports about one asset. Each of these is only looked up.
	mostSteps = 100_000_000
)

// Variables, so that a test can see with small files that everything counts.
var (
	mostEntry int64 = 8 << 20 // bytes of one entry, which has to fit into memory
	mostValue int64 = 1 << 20 // bytes of an entry in JSON: a list of empty objects takes fifty times as much when it is read
	// What is kept of one file, in bytes. The long texts come out of it too, and are left out after their own share.
	mostKept = 160 << 20
	mostLong = 32 << 20
)

var (
	errUnknown   = fail("This is not a report FlawForge can read. It reads Trivy, Grype, Vuls, OSV-Scanner, CycloneDX and SARIF as JSON, and Greenbone (OpenVAS) and Nessus as XML.")
	errEmpty     = fail("The file is empty.")
	errMore      = fail("There is something after the end of the report. Upload one report per file.")
	errCut       = fail("The file ends in the middle. Upload the complete report.")
	errDeep      = fail("The file is nested too deeply for a scanner report.")
	errAssets    = fail("The report covers more than %d assets. Split it.", mostAssets)
	errFindings  = fail("The report holds more than %d findings. Split it.", mostFindings)
	errOfOne     = fail("One asset in the report has more than %d findings.", mostOfOne)
	errKept      = fail("The names and versions in the report take more than %d MB. Split it.", mostKept>>20)
	errWork      = fail("The report has too many entries, or the same ones too often. Split it.")
	errEntrySize = fail("One entry of the report is too large.")
	errGzip      = fail("The compressed file is damaged. Create it again.")
)

// Parse reads one file, plain or compressed with gzip, of at most limit bytes when unpacked. The content tells the format.
// Errors are of type *Error when the file is the reason, and those of r otherwise.
func Parse(r io.Reader, limit int64) ([]Report, error) { return parseWith(r, limit, read) }

func parseWith(r io.Reader, limit int64, read func(*bufio.Reader, *source) ([]Report, error)) ([]Report, error) {
	raw := &source{r: r, limit: limit}
	packed := bufio.NewReader(raw)
	src := &source{r: packed, limit: limit, entries: true, most: mostEntry}
	if head, _ := packed.Peek(2); bytes.Equal(head, []byte{0x1f, 0x8b}) {
		z, err := gzip.NewReader(packed)
		if err != nil {
			return nil, cmp.Or(raw.err, errGzip)
		}
		src.r = z
	}
	// PowerShell 5 writes UTF-16 when a scanner's output is redirected to a file.
	text := transform.NewReader(src, unicode.BOMOverride(unicode.UTF8.NewDecoder()))
	list, err := read(bufio.NewReaderSize(printable{text}, 32<<10), src)
	if err == nil {
		return list, nil
	}
	// What went wrong while reading comes before what a parser made of it.
	known := new(Error)
	switch {
	case raw.err != nil:
		return nil, raw.err
	case src.err != nil && !errors.As(src.err, &known):
		return nil, errGzip
	case src.err != nil:
		return nil, src.err
	case errors.As(err, &known):
		return nil, known
	case errors.Is(err, io.EOF) || strings.HasSuffix(err.Error(), "unexpected EOF"):
		return nil, errCut
	}
	return nil, &Error{"The file is damaged", clip(oneLine(err.Error()), 200)}
}

func read(in *bufio.Reader, src *source) ([]Report, error) {
	for {
		c, err := in.ReadByte()
		if err == io.EOF {
			return nil, errEmpty
		}
		if err != nil {
			return nil, err
		}
		if c != ' ' && c != '\n' && c != '\r' && c != '\t' {
			in.UnreadByte()
			break
		}
	}
	b := newBuilder()
	head, _ := in.Peek(16)
	start := strings.ToLower(string(head))
	var err error
	switch {
	case strings.HasPrefix(start, "<!doctype html") || strings.HasPrefix(start, "<html"):
		return nil, fail("This is a web page. Export the report as XML or JSON.")
	case start[0] == '<':
		err = readXML(in, src, b)
	case start[0] == '{' || start[0] == '[':
		err = readJSON(in, src, b)
	case strings.HasPrefix(start, "pk"):
		return nil, fail("This is a ZIP archive. Unpack it and upload the report inside.")
	case strings.HasPrefix(start, "%pdf"):
		return nil, fail("This is a PDF. Export the report as XML or JSON.")
	default:
		return nil, errUnknown
	}
	if err != nil {
		return nil, err
	}
	if len(b.list) == 0 {
		return nil, cmp.Or(b.nothing, fail("The report names nothing that was scanned."))
	}
	return b.reports(), nil
}

// source limits what is read in total, and since the last call of mark.
type source struct {
	r           io.Reader
	read, start int64
	limit       int64
	most        int64 // since mark
	entries     bool  // whether mark is in use
	items       int   // of lists in JSON
	err         error // other than io.EOF
}

// mark begins an entry of at most this many bytes.
func (s *source) mark(most int64) { s.start, s.most = s.read, most }

func (s *source) Read(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	n, err := s.r.Read(p)
	s.read += int64(n)
	switch {
	case s.read > s.limit:
		err = fail("The report is larger than %d MB.", max(s.limit>>20, 1))
	case s.entries && s.read-s.start > s.most:
		err = errEntrySize
	}
	if err != nil && err != io.EOF {
		s.err = err
		return 0, err
	}
	return n, err
}

// printable turns control characters, which no parser accepts, into spaces. Output of programs in a report can hold them.
type printable struct{ r io.Reader }

func (p printable) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	for i, c := range b[:n] {
		if c < ' ' && c != '\n' && c != '\r' && c != '\t' {
			b[i] = ' '
		}
	}
	return n, err
}
