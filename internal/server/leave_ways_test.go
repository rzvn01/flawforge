package server

import (
	"fmt"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/assets"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// ways hands in reports about CVE-X, one after the other, and looks whether it is still open.
type ways struct {
	*Server
	t         *testing.T
	severity  string
	exploited bool
}

func (w *ways) x() parser.Finding { return finding("CVE-X", w.severity, "3.0.1", "3.0.9") }

func (w *ways) with() []parser.Finding { return append(w.without(), w.x()) }

func (w *ways) without() (out []parser.Finding) {
	for i := range 3 {
		f := finding(fmt.Sprintf("CVE-O-%d", i), "Low", "1", "")
		f.Package = fmt.Sprint("other", i)
		out = append(out, f)
	}
	return out
}

func (w *ways) image(name, build string, found []parser.Finding) parser.Report {
	return parser.Report{Scanner: "trivy", Asset: parser.Asset{Kind: "image", Name: name, OS: "Debian 12", Builds: []string{build}}, Scanned: time.Now(), Findings: found}
}

func (w *ways) host(days int, found []parser.Finding) parser.Report {
	return parser.Report{Scanner: "vuls", Asset: parser.Asset{Kind: "host", Name: "db-1"}, Method: "m", Scanned: time.Now().AddDate(0, 0, -days), Findings: found}
}

func (w *ways) network(address string, days int, found []parser.Finding) parser.Report {
	return parser.Report{Scanner: "nessus", Asset: parser.Asset{Kind: "host", Name: "db-1", ID: "id", Address: address}, Method: "m", Scanned: time.Now().AddDate(0, 0, -days),
		Look: parser.Look{Host: "answered", Finished: "yes", Feed: "1"}, Findings: found}
}

func (w *ways) take(by handedBy, r parser.Report) {
	w.t.Helper()
	got, err := w.takeReports(w.t.Context(), []parser.Report{r}, by)
	ok(w.t, err)
	equal(w.t, "refused", got[0].Refused, "")
}

// gone tells why CVE-X is not open any more, or nothing. A version of an image that was replaced is still listed, so it
// counts only when the finding stays there.
func (w *ways) gone() string {
	w.t.Helper()
	rows, err := w.db.HistoryOfCVE(w.t.Context(), "CVE-X", 9)
	ok(w.t, err)
	for _, r := range rows {
		if r.Kind == "fixed" || r.Kind == "unreported" {
			return fmt.Sprintf("%s: %s", r.Kind, r.Why)
		}
	}
	inv := w.fresh().Inv
	if i := inv.CVE("CVE-X"); i >= 0 && inv.First[i] < inv.First[i+1] {
		return ""
	}
	return "without a word"
}

func (w *ways) why() string {
	for _, a := range w.reports.Load().All() {
		if l := a.Lost["CVE-X"]; l != nil {
			return l.Why
		}
	}
	return ""
}

func ago(r parser.Report, days int) parser.Report {
	r.Asset.Built = time.Now().AddDate(0, 0, -days)
	return r
}

func used(r parser.Report) parser.Report {
	r.Asset.Used = []string{"shop/web"}
	return r
}

// waysOut are all known ways in which something that a report found could leave without a proof of a repair. The names of
// packages that a report has with its findings are no list.
var waysOut = map[string]func(w *ways, by handedBy){
	"ignored in an image, Trivy": func(w *ways, by handedBy) {
		w.take(by, w.image("shop/web:1", "sha256:a", w.with()))
		r := w.image("shop/web:1", "sha256:a", w.without())
		r.Ignored = []string{"CVE-X"}
		w.take(by, r)
	},
	"ignored for its package, in a new build": func(w *ways, by handedBy) {
		w.take(by, w.image("shop/web:1", "sha256:a", w.with()))
		r := w.image("shop/web:1", "sha256:b", w.without())
		r.Ignored = []string{"CVE-X openssl"}
		w.take(by, r)
	},
	"ignored in a newer tag": func(w *ways, by handedBy) {
		w.take(by, ago(w.image("shop/web:1.4.1", "sha256:a", w.with()), 9))
		r := ago(w.image("shop/web:1.4.2", "sha256:b", w.without()), 0)
		r.Ignored = []string{"CVE-X"}
		w.take(by, r)
	},
	"ignored on a host": func(w *ways, by handedBy) {
		w.take(by, w.host(1, w.with()))
		r := w.host(0, w.without())
		r.Ignored = []string{"CVE-X"}
		w.take(by, r)
	},
	"called Low, then a new build": func(w *ways, by handedBy) {
		w.take(by, w.image("shop/web:1", "sha256:a", w.with()))
		w.take(by, w.image("shop/web:1", "sha256:a", append(w.without(), finding("CVE-X", "Low", "3.0.1", "3.0.9"))))
		w.take(by, w.image("shop/web:1", "sha256:b", w.without()))
	},
	"called Low, then a newer tag": func(w *ways, by handedBy) {
		w.take(by, ago(w.image("shop/web:1.4.1", "sha256:a", w.with()), 9))
		w.take(by, ago(w.image("shop/web:1.4.1", "sha256:a", append(w.without(), finding("CVE-X", "Low", "3.0.1", "3.0.9"))), 9))
		w.take(by, ago(w.image("shop/web:1.4.2", "sha256:b", w.without()), 0))
	},
	"called Low on a host, then the quiet days": func(w *ways, by handedBy) {
		w.take(by, w.host(40, w.with()))
		w.take(by, w.host(39, append(w.without(), finding("CVE-X", "Low", "3.0.1", "3.0.9"))))
		for _, days := range []int{38, 22, 1} {
			w.take(by, w.host(days, w.without()))
		}
	},
	"back at the earlier address": func(w *ways, by handedBy) {
		w.take(by, w.network("10.0.0.1", 3, w.without()))
		w.take(by, w.network("10.0.0.2", 0, w.with()))
		w.take(by, w.network("10.0.0.1", 0, w.without()))
	},
	"the right name for an image with a wrong one": func(w *ways, by handedBy) {
		w.take(by, used(w.image("nginx:nginx:1.16.1", "sha256:a", w.with())))
		w.take(by, used(w.image("nginx:1.16.1", "sha256:b", w.without())))
	},
	"a connection reads less": func(w *ways, by handedBy) {
		by = handedBy{who: "FlawForge", from: []string{"one"}}
		w.take(by, w.image("shop/web:1", "sha256:a", w.with()))
		ok(w.t, w.changeReports(w.t.Context(), by, func(c *assets.Change, h *assets.Handed) error {
			h.From, h.Quiet = by.from, true
			r := w.image("shop/web:1", "sha256:a", w.without())
			_, err := c.Take(&r, h)
			return err
		}))
	},
	"complete, a new build": func(w *ways, by handedBy) {
		w.take(by, w.image("shop/web:1", "sha256:a", w.with()))
		by.complete = true
		w.take(by, w.image("shop/web:1", "sha256:b", w.without()))
	},
	"complete, a newer tag": func(w *ways, by handedBy) {
		w.take(by, ago(w.image("shop/web:1.4.1", "sha256:a", w.with()), 9))
		by.complete = true
		w.take(by, ago(w.image("shop/web:1.4.2", "sha256:b", w.without()), 0))
	},
	"times that the file makes up": func(w *ways, by handedBy) {
		w.take(by, w.host(40, w.with()))
		for _, days := range []int{39, 25, 1} {
			w.take(by, w.host(days, w.without()))
		}
	},
}

func newWays(t *testing.T, approval, severity string, exploited bool) *ways {
	w := &ways{withoutWazuh(t, map[string]string{"APPROVAL": approval}), t, severity, exploited}
	list := "CVE-OTHER"
	if exploited {
		list = "CVE-X"
	}
	one := *w.feeds
	if one.Exploited = map[string]app.Exploit{list: {}}; severity == "no list" {
		one.Exploited, w.severity = nil, "Low"
	}
	w.feeds = &one
	return w
}

// A critical finding, one that nobody has rated, or one that is known to be exploited, stays open until its repair is proven or somebody closes it who
// may do that.
func TestNoWayOutForGraveFindings(t *testing.T) {
	for name, way := range waysOut {
		for _, x := range []struct {
			severity  string
			exploited bool
		}{{"Critical", false}, {"High", true}, {"Unknown", false}, {"no list", false}} { // without the list, each can be exploited
			if x.severity == "Unknown" && name[:6] == "called" {
				continue // somebody has rated it Low since
			}
			for who, by := range map[string]handedBy{"a token": script(""), "an analyst who needs approval": {who: "Ann", analyst: true}} {
				w := newWays(t, "analyst", x.severity, x.exploited)
				way(w, by)
				if why := w.gone(); why != "" {
					t.Errorf("%s, %s, exploited %v, by %s: it is not open any more, %s", name, x.severity, x.exploited, who, why)
				} else if name[:7] == "ignored" && who == "a token" && name != "ignored in a newer tag" {
					equal(t, name+": why it is open", w.why(), triage.WhyIgnored)
				}
			}
		}
	}
}

// Whatever its severity, nothing leaves because a file makes up the times of its scans, or without a line in the history.
func TestNoWayOutWithoutAWord(t *testing.T) {
	for _, name := range []string{"times that the file makes up", "the right name for an image with a wrong one"} {
		w := newWays(t, "analyst", "High", false)
		waysOut[name](w, script(""))
		if why := w.gone(); why != "" && (name[:5] == "times" || why == "without a word") {
			t.Errorf("%s: %s", name, why)
		}
	}
}

// What the rule for grave findings must not change: others leave as documented, ignored ones without approval too, and a
// list of packages with the repaired version is a proof.
func TestWaysOutThatStay(t *testing.T) {
	for _, name := range []string{"ignored in an image, Trivy", "ignored on a host", "a connection reads less", "complete, a new build", "complete, a newer tag"} {
		w := newWays(t, "analyst", "High", false)
		waysOut[name](w, script(""))
		if why := w.gone(); why[:min(10, len(why))] != "unreported" {
			t.Errorf("%s, High: %q", name, why)
		}
	}
	for _, name := range []string{"ignored in an image, Trivy", "ignored on a host"} {
		w := newWays(t, "off", "Critical", false)
		waysOut[name](w, handedBy{who: "Ann", analyst: true})
		equal(t, name+", no approval needed", w.gone(), "unreported: "+triage.WhyIgnored)
	}
	w := newWays(t, "analyst", "Critical", false)
	for i, version := range []string{"3.0.1", "3.0.9"} {
		r := w.image("shop/web:1", fmt.Sprint("sha256:", i), w.without())
		if i == 0 {
			r.Findings = w.with()
		}
		r.Packages = &parser.Packages{Worth: parser.Complete, Kinds: []string{"deb"}}
		r.Packages.Put("deb", "openssl", version)
		w.take(script(""), r)
	}
	equal(t, "a proof", w.gone(), "fixed: ")
}
