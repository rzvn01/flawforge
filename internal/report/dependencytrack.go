package report

import (
	"bufio"
	"encoding/json"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
)

// settled are the words of Dependency-Track for a finding that is no problem.
var settled = []string{"NOT_AFFECTED", "FALSE_POSITIVE", "RESOLVED"}

type trackFinding struct {
	Component     struct{ Group, Name, Version, Purl string }
	Vulnerability struct {
		VulnID                                        string
		Aliases                                       few[struct{ CVEID string }]
		Title, Description, Severity, References      string
		Published                                     json.RawMessage
		CVSSV2BaseScore, CVSSV3BaseScore, CVSSV4Score float64
	}
	Analysis struct {
		State        string
		IsSuppressed bool
	}
	Attribution struct{ ReferenceURL string }
}

// Track reads the findings of a project as Dependency-Track lists them, page by page. All pages together have the
// limits of one report.
type Track struct {
	b      *builder
	e      *entry
	left   int64
	judged bool
}

// NewTrack begins a report of at most limit bytes. With judged, what somebody there suppressed or found to be no problem
// is left out.
func NewTrack(limit int64, judged bool) *Track {
	b := newBuilder()
	e, _ := b.start("dependency-track") // the first one always fits
	return &Track{b, e, limit, judged}
}

// Page adds a page and tells how many findings are on it.
func (t *Track) Page(r io.Reader) (rows int, err error) {
	_, err = parseWith(r, t.left, func(in *bufio.Reader, src *source) ([]Report, error) {
		if head, _ := in.Peek(1); len(head) == 0 || head[0] != '[' {
			return nil, errUnknown
		}
		defer func() { t.left -= src.read }()
		x := &jsonIn{json.NewDecoder(in), src, t.b}
		return nil, x.array(func() error {
			rows++
			return trackItem(x, t.b, t.e, t.judged)
		})
	})
	return rows, err
}

// Report is what all pages say. It does not say what the project is, because Dependency-Track does not either.
func (t *Track) Report() (*Report, error) {
	err := t.b.place(t.e)
	return &t.b.reports()[0], err
}

// trackTime reads a time, which is a number of milliseconds or text.
func trackTime(raw json.RawMessage) time.Time {
	if ms, err := strconv.ParseInt(string(raw), 10, 64); err == nil && ms > 0 {
		return when(time.UnixMilli(ms).UTC().Format(time.RFC3339))
	}
	return when(strings.Trim(string(raw), `"`))
}

func trackItem(x *jsonIn, b *builder, e *entry, judged bool) error {
	var t trackFinding
	if err := x.into(&t); err != nil {
		return err
	}
	v, c := &t.Vulnerability, &t.Component
	names := []string{v.VulnID}
	for _, a := range v.Aliases {
		names = append(names, a.CVEID)
	}
	ids, also := flawIDs(names)
	if judged && (t.Analysis.IsSuppressed || slices.Contains(settled, t.Analysis.State)) {
		name := c.Name
		if !systemPackage(c.Purl) && c.Group != "" {
			name = grouped(c.Purl, c.Group, c.Name)
		}
		b.ignored(e, ids, name)
		return nil
	}
	if len(ids) == 0 {
		e.skip(names...)
		return nil
	}
	f := Finding{Also: also, Package: c.Name, Installed: c.Version, Severity: level(v.Severity), Title: v.Title, Description: v.Description, Published: trackTime(v.Published)}
	if !systemPackage(c.Purl) && c.Group != "" {
		f.Package = grouped(c.Purl, c.Group, c.Name)
	}
	for _, s := range []float64{v.CVSSV4Score, v.CVSSV3BaseScore, v.CVSSV2BaseScore} {
		if f.Score == nil {
			f.Score = score(s)
		}
	}
	// The references are a list in Markdown.
	f.Links, f.Cut = b.links([]string{t.Attribution.ReferenceURL}, strings.FieldsFunc(v.References, func(r rune) bool { return strings.ContainsRune(" \n\r\t()[]<>*", r) }))
	for _, id := range ids {
		f.CVE = id
		if err := b.add(e, f); err != nil {
			return err
		}
	}
	return nil
}
