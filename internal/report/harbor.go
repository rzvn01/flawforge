package report

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// HarborTypes are the kinds of reports that Harbor has, the best first.
const HarborTypes = "application/vnd.security.vulnerability.report; version=1.1, application/vnd.scanner.adapter.vuln.report.harbor+json; version=1.0"

// ErrNoReport says that Harbor has no report about an image, which is not the same as an empty one.
var ErrNoReport = errors.New("Harbor has no report")

type harborItem struct {
	ID, Package, Version, Severity, Status, Description string
	Fix                                                 string `json:"fix_version"`
	Links                                               few[string]
	Preferred                                           struct {
		V3 float64 `json:"score_v3"`
		V2 float64 `json:"score_v2"`
	} `json:"preferred_cvss"`
	Vendor struct{ CVSS map[string]trivyScore } `json:"vendor_attributes"`
}

// Harbor reads what Harbor answers when it is asked for the vulnerabilities of an image. The answer does not say which
// image that is. Those of an image with several platforms are of all of them together.
func Harbor(r io.Reader, limit int64) (*Report, error) {
	list, err := parseWith(r, limit, func(in *bufio.Reader, src *source) ([]Report, error) {
		b := newBuilder()
		e, err := b.start("trivy")
		if err != nil {
			return nil, err
		}
		x, found, whole := &jsonIn{json.NewDecoder(in), src, b}, false, false
		err = x.object(func(name string) error {
			if found || !strings.Contains(HarborTypes, name) {
				return x.skip()
			}
			found = true
			return x.object(func(name string) error {
				switch name {
				case "generated_at":
					var s string
					err := x.into(&s)
					e.Scanned = when(s)
					return err
				case "scanner":
					var s struct{ Version string }
					err := x.into(&s)
					e.Version = s.Version
					return err
				case "vulnerabilities":
					whole = true
					return x.array(func() error { return harborFinding(x, b, e) })
				}
				return x.skip()
			})
		})
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, nil
		}
		if !whole {
			return nil, errUnknown
		}
		e.Asset.Kind = "image"
		err = b.place(e)
		return b.reports(), err
	})
	if err == nil && len(list) == 0 {
		err = ErrNoReport
	}
	if err != nil {
		return nil, err
	}
	return &list[0], nil
}

func harborFinding(x *jsonIn, b *builder, e *entry) error {
	var v harborItem
	if err := x.into(&v); err != nil {
		return err
	}
	if v.Status == "not_affected" {
		return nil
	}
	ids, _ := flawIDs([]string{v.ID})
	if len(ids) == 0 {
		e.skip(v.ID)
		return nil
	}
	f := Finding{CVE: ids[0], Package: v.Package, Installed: v.Version, Fixed: v.Fix, NoFix: reason(v.Status), Severity: level(v.Severity), Description: v.Description,
		Score: trivyCVSS(v.Vendor.CVSS, "")}
	f.Links, f.Cut = b.links(v.Links)
	for _, s := range []float64{v.Preferred.V3, v.Preferred.V2} {
		if f.Score == nil {
			f.Score = score(s)
		}
	}
	return b.add(e, f)
}

// Image makes an asset of an image that is named in some way.
func Image(name, digest string) Asset { return Asset{Kind: "image", Name: imageName(name), ID: digest} }
