package connect

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// insightKind reads a Security Console of Rapid7 InsightVM or Nexpose, as version 3 of its API describes it:
// https://help.rapid7.com/insightvm/en-us/api/. It was not tried on a real one yet.
var insightKind = &Kind{
	ID: "insightvm", Title: "Rapid7 InsightVM", Scanner: "insightvm", Assets: []string{"host"}, About: "Reads the hosts and their vulnerabilities from a Security Console of InsightVM or Nexpose. What it does not list any more is never called fixed." + standIn,
	Every: 4 * time.Hour, Schemes: []string{"https"},
	Address: Field{Label: "Address of the console", Example: "https://insightvm.example.org:3780", Hint: "The console makes its certificate itself: give its fingerprint or its CA below."},
	User:    Field{Label: "User name", Needed: true, Hint: "Of a user of its own whose role has only View Site Asset Data, with access to the sites. An account that needs a second factor cannot be used."},
	Secret:  Field{Label: "Password", Needed: true},
	Options: []Field{
		{ID: "sites", Label: "Sites", Type: "list", Hint: "Only hosts of these sites, * for any characters. Empty: all that the user sees."},
		{ID: "days", Label: "Days to look back", Type: "number", Min: 1, Max: 3650, Example: strconv.Itoa(insightDays), Hint: "Hosts that were not scanned since then are not fetched."},
	},
	Open: func(c *Config, t Tools) (Connector, error) {
		if c.Username == "" || !c.Password.Given() {
			return nil, &Problem{Text: "It needs a user name and a password."}
		}
		w, err := t.Web(c.Address)
		if err != nil {
			return nil, err
		}
		w.Sign = func(r *http.Request) error {
			secret, err := c.Password.Read()
			if err == nil {
				r.SetBasicAuth(c.Username, secret)
			}
			return err
		}
		days := cmp.Or(c.values.number("days"), insightDays)
		return &insight{web: w, sites: c.Items("sites"), age: time.Duration(days * float64(24*time.Hour)), flaws: map[string]*insightFlaw{}}, nil
	},
}

const (
	insightDays      = 90
	insightAssets    = 100 // on a page: each comes with all that is known about it
	insightRows      = 500 // the most that a page can have
	mostInsightFlaws = 50_000
)

type insight struct {
	web   *Web
	sites []string
	age   time.Duration
	// What a vulnerability is, by its ID. A site has some thousand of them, and each is one question, so they stay for the
	// next rounds. They are asked for again after a day.
	flaws map[string]*insightFlaw
	scans map[int64]string // the status of each, for this round
}

type insightFlaw struct {
	CVEs     []string
	Title    string
	Severity string
	Date     string `json:"published"`
	CVSS     struct {
		V2, V3 struct{ Score float64 }
	}
	Text struct{ Text string } `json:"description"`

	known time.Time
	gone  bool // the console does not have it any more
}

type insightAsset struct {
	ID       int64
	IP       string
	Name     string                          `json:"hostName"`
	Names    []struct{ Name, Source string } `json:"hostNames"`
	OS       string
	MAC      string
	IDs      []struct{ ID, Source string }
	Assessed bool `json:"assessedForVulnerabilities"`
	Software []struct{ Vendor, Product, Version string }
	History  []insightChange
	More     []struct{ MAC string } `json:"addresses"`
}

type insightChange struct {
	Type    string
	Date    string
	Scan    int64 `json:"scanId"`
	Version int
}

// looks are the changes that come from a look at the host, and not from a person or an import of its name.
var insightLooks = []string{"SCAN", "AGENT-IMPORT", "SCAN-LOG-IMPORT"}

// last returns the latest look, and the number of the latest change of any kind: an exception is one too.
func (a *insightAsset) last() (look insightChange, at time.Time, version int) {
	for _, c := range a.History {
		version = max(version, c.Version)
		t := defenderTime(c.Date)
		if slices.Contains(insightLooks, c.Type) && !t.Before(at) {
			look, at = c, t
		}
	}
	return look, at, version
}

// all asks for one page after the other. The console counts them, and a list that ends too early is an error: what is
// missing would look as if it was gone.
func all[T any](ctx context.Context, i *insight, path string, size int, row func(*T) error) error {
	total, got := 0, 0
	for page := 0; page < mostPages; page++ {
		var about struct{ TotalResources, TotalPages int }
		known, n := false, 0
		q := url.Values{"page": {strconv.Itoa(page)}, "size": {strconv.Itoa(size)}, "sort": {"id,ASC"}}
		if err := i.web.Get(ctx, path, q, nil, MostReport, listing("InsightVM", func(l *lister) error {
			return l.fields(func(name string) error {
				switch name {
				case "resources":
					known = true
					return rows(l, func(x *T) error { n++; return row(x) })
				case "page":
					return l.into(&about)
				}
				return l.skip()
			})
		})); err != nil {
			return err
		}
		if !known {
			return notOf("InsightVM")
		}
		total, got = about.TotalResources, got+n
		if n == 0 || page+1 >= about.TotalPages {
			break
		}
	}
	if got < total {
		return &Problem{Text: fmt.Sprintf("InsightVM gave only %d of %d rows of a list.", got, total), Do: "It is tried again by itself."}
	}
	return nil
}

// see returns the hosts that the settings want, once each.
func (i *insight) see(ctx context.Context) (list []*insightAsset, err error) {
	paths := []string{"/api/3/assets"}
	if len(i.sites) > 0 {
		paths = nil
		type site struct {
			ID   int64
			Name string
		}
		if err := all(ctx, i, "/api/3/sites", insightRows, func(s *site) error {
			if fits(i.sites, s.Name) {
				paths = append(paths, fmt.Sprintf("/api/3/sites/%d/assets", s.ID))
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	seen := map[int64]bool{}
	for _, path := range paths {
		if err := all(ctx, i, path, insightAssets, func(a *insightAsset) error {
			if a.ID == 0 || seen[a.ID] {
				return nil
			}
			if len(seen) == mostMachines {
				return errTooMany
			}
			seen[a.ID] = true
			a.Software, a.More, a.IDs = nil, nil, nil // they are asked for again with the host
			list = append(list, a)
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return list, nil
}

func (i *insight) List(ctx context.Context, _ string) (*Listing, error) {
	i.scans = nil
	list, err := i.see(ctx)
	if err != nil {
		return nil, err
	}
	out, never, old := &Listing{}, 0, 0
	for _, a := range list {
		_, at, version := a.last()
		switch {
		case !a.Assessed || at.IsZero():
			never++
		case time.Since(at) > i.age:
			old++
		default:
			out.Units = append(out.Units, Unit{Key: strconv.FormatInt(a.ID, 10), Version: strconv.Itoa(version) + " " + at.Format(time.RFC3339), Name: clip(cmp.Or(a.Name, a.IP), mostText)})
		}
	}
	var notes notes
	notes.say(never, "1 host was not scanned for vulnerabilities yet.", "%d hosts were not scanned for vulnerabilities yet.")
	notes.say(old, "1 host was not scanned in the days to look back, so it is left out.", "%d hosts were not scanned in the days to look back, so they are left out.")
	out.Note = notes.text()
	return out, nil
}

var insightID = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,200}$`)

// flaw says what a vulnerability is.
func (i *insight) flaw(ctx context.Context, id string) (*insightFlaw, error) {
	if f := i.flaws[id]; f != nil && time.Since(f.known) < 24*time.Hour {
		return f, nil
	}
	f := &insightFlaw{known: time.Now()}
	if !insightID.MatchString(id) || id == "." || id == ".." {
		return nil, notOf("InsightVM")
	}
	err := i.web.Get(ctx, "/api/3/vulnerabilities/"+id, nil, nil, 4<<20, answer(f, "InsightVM"))
	if StatusOf(err) == http.StatusNotFound {
		f.gone, err = true, nil
	}
	if err != nil {
		return nil, err
	}
	f.Text.Text = clip(f.Text.Text, 4000)
	if len(i.flaws) >= mostInsightFlaws {
		clear(i.flaws)
	}
	i.flaws[id] = f
	return f, nil
}

// status asks how a scan ended. Empty: nobody knows.
func (i *insight) status(ctx context.Context, scan int64) (string, error) {
	if s, ok := i.scans[scan]; ok || scan == 0 {
		return s, nil
	}
	var about struct{ Status string }
	err := i.web.Get(ctx, "/api/3/scans/"+strconv.FormatInt(scan, 10), nil, nil, 4<<20, answer(&about, "InsightVM"))
	if closed(err) { // old scans can be deleted, and a user may see hosts without their scans
		about.Status, err = "", nil
	}
	if err != nil {
		return "", err
	}
	if i.scans == nil {
		i.scans = map[int64]string{}
	}
	i.scans[scan] = about.Status
	return about.Status, nil
}

func (i *insight) asset(ctx context.Context, key string) (*insightAsset, error) {
	a := &insightAsset{}
	err := i.web.Get(ctx, "/api/3/assets/"+key, nil, nil, 64<<20, answer(a, "InsightVM"))
	if StatusOf(err) == http.StatusNotFound {
		return nil, ErrGone
	}
	if err == nil && strconv.FormatInt(a.ID, 10) != key {
		err = notOf("InsightVM")
	}
	return a, err
}

func (i *insight) Get(ctx context.Context, u *Unit) ([]report.Report, error) {
	a, err := i.asset(ctx, u.Key)
	if err != nil {
		return nil, err
	}
	look, at, version := a.last()
	if at.IsZero() || !a.Assessed {
		return nil, ErrLater
	}
	seen := &report.HostSeen{Scanner: "insightvm", ID: u.Key, Name: a.Name, Address: a.IP, OS: a.OS, Scanned: at, MACs: []string{a.MAC}}
	// Laptops with the agent have the few addresses that all homes have. Two of them would become one host.
	if slices.ContainsFunc(a.History, func(c insightChange) bool { return c.Type == "AGENT-IMPORT" }) && a.Name != "" {
		seen.Address = ""
	}
	for _, x := range a.More {
		seen.MACs = append(seen.MACs, x.MAC)
	}
	for _, x := range a.IDs {
		seen.Agents = append(seen.Agents, x.ID)
	}
	for _, x := range a.Names {
		if x.Source == "netbios" || x.Source == "epsec" {
			seen.Names = append(seen.Names, x.Name)
		}
	}
	if look.Type == "SCAN" {
		status, err := i.status(ctx, look.Scan)
		if err != nil {
			return nil, err
		}
		switch status {
		case "finished":
			seen.Finished = "yes"
		case "running", "integrating", "dispatched":
			return nil, ErrLater
		case "", "unknown":
		default: // aborted, stopped, paused, error
			seen.Finished, seen.Partial = "no", "The scan did not finish"
		}
	}
	type finding struct {
		ID      string
		Status  string
		Results []struct {
			Port     int
			Protocol string
			Status   string
		}
	}
	var list []*finding
	if err := all(ctx, i, "/api/3/assets/"+u.Key+"/vulnerabilities", insightRows, func(f *finding) error { list = append(list, f); return nil }); err != nil {
		if StatusOf(err) == http.StatusNotFound {
			return nil, ErrGone
		}
		return nil, err
	}
	// The host can have been scanned while its pages were read. They do not belong together then.
	again, err := i.asset(ctx, u.Key)
	if err != nil {
		return nil, err
	}
	if _, _, now := again.last(); now != version {
		return nil, ErrLater
	}
	for _, f := range list {
		seen.Answered = seen.Answered || f.Status == "vulnerable"
		for _, r := range f.Results {
			if r.Port > 0 && strings.HasPrefix(r.Status, "vulnerable") {
				seen.Ports = append(seen.Ports, strconv.Itoa(r.Port)+"/"+r.Protocol)
			}
		}
	}
	h := report.NewHostScan(seen)
	for _, s := range a.Software {
		if s.Product != "" {
			h.Has(report.ProgramName(s.Vendor, s.Product), s.Version)
		}
	}
	for _, f := range list {
		if f.Status == "no-results" {
			continue
		}
		known, err := i.flaw(ctx, f.ID)
		if err != nil {
			return nil, err
		}
		if known.gone {
			known = &insightFlaw{} // counted as one without a CVE. What was known of it stays
		}
		// Somebody has made an exception in InsightVM. When it is not for each place, nobody knows about the others.
		accepted := len(f.Results) > 0
		for _, r := range f.Results {
			accepted = accepted && strings.HasSuffix(r.Status, "-with-exception-applied")
		}
		if f.Status != "vulnerable" && !accepted {
			continue
		}
		out := report.Finding{Check: f.ID, Title: known.Title, Description: known.Text.Text, Published: defenderDay(known.Date)}
		var places []string
		unsure := len(f.Results) > 0
		for _, r := range f.Results {
			if place := strconv.Itoa(r.Port) + "/" + r.Protocol; r.Port > 0 && len(places) < 10 && !slices.Contains(places, place) {
				places = append(places, place)
			}
			unsure = unsure && strings.HasPrefix(r.Status, "vulnerable-potential")
		}
		out.Where = strings.Join(places, ", ")
		if unsure {
			out.Description = "Uncertain: InsightVM calls it a potential vulnerability.\n\n" + out.Description
		}
		severity := map[string]string{"Moderate": "Medium", "Severe": "High", "Critical": "Critical"}[known.Severity]
		if err := h.Flaw(known.CVEs, out, severity, cmp.Or(known.CVSS.V3.Score, known.CVSS.V2.Score), accepted); err != nil {
			return nil, err
		}
	}
	r, err := h.Report()
	if err != nil {
		return nil, err
	}
	return []report.Report{*r}, nil
}

func defenderDay(s string) time.Time {
	t, _ := time.Parse(time.DateOnly, s[:min(len(s), 10)])
	return t
}

// Done forgets what can change until the next round.
func (i *insight) Done() { i.scans = nil }

func (i *insight) Check(ctx context.Context) (string, error) {
	var about struct{ Page struct{ TotalResources int } }
	var body json.RawMessage
	if err := i.web.Get(ctx, "/api/3/assets", url.Values{"page": {"0"}, "size": {"1"}}, nil, 64<<20, answer(&body, "InsightVM")); err != nil {
		if p, ok := errors.AsType[*Problem](err); ok && StatusOf(err) == http.StatusUnauthorized {
			return "", &Problem{Text: p.Text, Do: "Check them, and that the account needs no second factor.", Err: err, Wait: true}
		}
		return "", err
	}
	var form struct{ Resources *json.RawMessage }
	if json.Unmarshal(body, &form) != nil || form.Resources == nil || json.Unmarshal(body, &about) != nil {
		return "", notOf("InsightVM")
	}
	if about.Page.TotalResources == 0 {
		return "The password works, but the user sees no host. Give it the right to view the assets of the sites.", nil
	}
	return "Works. The user sees " + count(about.Page.TotalResources, "host") + ".", nil
}
