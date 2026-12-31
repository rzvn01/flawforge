package connect

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// defenderKind reads Microsoft Defender Vulnerability Management. What it relies on is described there, below
// https://learn.microsoft.com/en-us/defender-endpoint/api/:
//
//	exposed-apis-create-app-webapp           the sign-in, and the permissions of an app
//	get-machines, machine                    the machines, and lastSeen: the last full report, usually every 24 hours
//	get-assessment-software-vulnerabilities  the vulnerabilities by machine; made anew every 6 to 24 hours
//	get-assessment-software-inventory        the programs by machine
//	common-errors                            the errors, and Retry-After
//
// ../gov has the addresses of the clouds of the US government, and ../data-storage-privacy says when entries expire. It
// was not tried on a real tenant yet.
var defenderKind = &Kind{
	ID: "defender", Title: "Microsoft Defender Vulnerability Management", Scanner: "defender", Assets: []string{"host"}, About: "Reads the vulnerabilities and the programs of the machines that report to Microsoft Defender for Endpoint. What it does not list any more is never called fixed." + standIn,
	Every: 6 * time.Hour, Schemes: []string{"https"},
	Address: Field{Label: "Address of the API", Example: "https://api.security.microsoft.com", Hint: "Or the one of your region, such as https://eu.api.security.microsoft.com. GCC: https://api-gcc.securitycenter.microsoft.us, GCC High and DoD: https://api-gov.securitycenter.microsoft.us."},
	User:    Field{Label: "Application (client) ID", Needed: true, Hint: "Of an app registration in Microsoft Entra ID with the application permissions Machine.Read.All, Vulnerability.Read.All and Software.Read.All of WindowsDefenderATP, and the consent of an administrator."},
	Secret:  Field{Label: "Client secret", Needed: true, Hint: "Its value, not its ID. The configuration of the server can give a file with a certificate and its key instead."},
	Options: []Field{
		{ID: "tenant", Label: "Directory (tenant) ID", Type: "text", Needed: true, Hides: true, Example: "00000000-0000-0000-0000-000000000000"},
		{ID: "groups", Label: "Machine groups", Type: "list", Hint: "Only machines in these groups of Defender, * for any characters. Empty: all."},
		{ID: "days", Label: "Days to look back", Type: "number", Min: 1, Max: 180, Example: strconv.Itoa(defenderDays), Hint: "Machines that did not report since then are not read."},
	},
	Check: func(c *Config) (wrong []Wrong) {
		if defenderCloudOf(c.Address) == nil {
			wrong = append(wrong, Wrong{fieldAddress, "must be one of the addresses of Microsoft, such as https://api.security.microsoft.com"})
		}
		if !entraTenant(c.Text("tenant")) {
			wrong = append(wrong, Wrong{"tenant", "is needed: the directory ID, or a domain of the tenant"})
		}
		if c.fingerprint != "" {
			wrong = append(wrong, Wrong{fieldFingerprint, "is not possible here: Microsoft changes its certificates"})
		}
		return wrong
	},
	Open: openDefender,
}

// defenderCloud is one of the clouds of Microsoft. The secret goes to its sign-in only, which nobody can type.
type defenderCloud struct {
	hosts  []string
	signIn string
	scope  string
}

var defenderClouds = []*defenderCloud{
	{[]string{"api.security.microsoft.com", "us.api.security.microsoft.com", "eu.api.security.microsoft.com", "uk.api.security.microsoft.com", "au.api.security.microsoft.com", "swa.api.security.microsoft.com", "ina.api.security.microsoft.com", "aea.api.security.microsoft.com"},
		"https://login.microsoftonline.com", "https://api.securitycenter.microsoft.com/.default"},
	{[]string{"api-gcc.securitycenter.microsoft.us"}, "https://login.microsoftonline.com", "https://api-gcc.securitycenter.microsoft.us/.default"},
	{[]string{"api-gov.securitycenter.microsoft.us"}, "https://login.microsoftonline.us", "https://api-gov.securitycenter.microsoft.us/.default"},
}

func defenderCloudOf(address string) *defenderCloud {
	u, err := url.Parse(address)
	if err != nil || strings.Trim(u.Path, "/") != "" {
		return nil
	}
	i := slices.IndexFunc(defenderClouds, func(c *defenderCloud) bool { return slices.Contains(c.hosts, strings.ToLower(u.Host)) })
	if i < 0 {
		return nil
	}
	return defenderClouds[i]
}

const (
	defenderDays = 30
	// A machine sends a full report every day, and the lists are made anew within a day. Entries of a machine that is
	// silent begin to expire after 7 days.
	defenderFresh = 3 * 24 * time.Hour

	defenderPage     = 50_000
	mostMachines     = 5000      // as many assets as FlawForge keeps
	mostFlaws        = 2_000_000 // as many findings
	mostPrograms     = 5_000_000
	defenderPause    = 2100 * time.Millisecond // between two pages: 30 are allowed in a minute
	defenderMachines = "/api/machines"
	defenderPrograms = "/api/machines/SoftwareInventoryByMachine"
	defenderFlaws    = "/api/machines/SoftwareVulnerabilitiesByMachine"
)

// The application permission that each list needs.
var defenderRights = map[string]string{defenderMachines: "Machine.Read.All", defenderPrograms: "Software.Read.All", defenderFlaws: "Vulnerability.Read.All"}

func openDefender(c *Config, t Tools) (Connector, error) {
	if c.Username == "" || !c.Password.Given() {
		return nil, &Problem{Text: "It needs the client ID and a secret of an app registration."}
	}
	cloud := defenderCloudOf(c.Address)
	if cloud == nil {
		return nil, &Problem{Text: "This is not an address of Microsoft Defender."}
	}
	api, err := t.Web(c.Address)
	if err != nil {
		return nil, err
	}
	signIn, err := newEntra(t, cloud.signIn, c.Text("tenant"), c.Username, cloud.scope, c.Password)
	if err != nil {
		return nil, err
	}
	api.Sign, api.Explain = signIn.sign, explainDefender
	days := cmp.Or(c.values.number("days"), defenderDays)
	return &defender{web: api, groups: c.Items("groups"), age: time.Duration(days * float64(24*time.Hour))}, nil
}

func explainDefender(status int, body []byte) *Problem {
	var answer struct{ Error struct{ Code string } }
	_ = json.Unmarshal(body, &answer) // another form tells nothing
	switch {
	case status == http.StatusUnauthorized:
		return &Problem{Text: "Defender did not accept the token (401).", Do: "Check that the address belongs to the cloud of the tenant.", Wait: true}
	case status == http.StatusForbidden && answer.Error.Code == "DisabledFeature":
		return &Problem{Text: "Vulnerability Management is not switched on in this tenant (403).", Do: "It needs Microsoft Defender for Endpoint Plan 2, or Defender Vulnerability Management.", Wait: true}
	case status == http.StatusNotFound:
		return &Problem{Text: "Defender knows no machine that has reported lately (404).", Do: "Check that machines are onboarded, and that the tenant is the right one."}
	}
	return nil
}

type defender struct {
	web    *Web
	groups []string
	age    time.Duration
	read   *defenderRead // of this round
}

// defenderRead is what all lists say. A site can have two million findings, so each is only a few numbers.
type defenderRead struct {
	machines map[string]*defenderMachine
	order    []string // of their IDs
	texts    []string
	at       map[string]uint32 // in texts
	bytes    int
	flaws    int
	programs int

	silent, double int
}

type defenderMachine struct {
	ID       string
	Name     string `json:"computerDnsName"`
	First    string `json:"firstSeen"`
	Last     string `json:"lastSeen"`
	OS       string `json:"osPlatform"`
	Version  string
	Group    string `json:"rbacGroupName"`
	Status   string `json:"onboardingStatus"`
	first    time.Time
	last     time.Time // of the machine
	seen     time.Time // the latest entry in the list of flaws
	programs []defenderProgram
	flaws    []defenderFlaw
}

type defenderProgram struct {
	name, version uint32
	files         bool
}

type defenderFlaw struct {
	program      defenderProgram
	cve          uint32
	update, path uint32
	severity     uint32
	score        float32
}

// text keeps each text once. The first one is empty.
func (r *defenderRead) text(s string) (uint32, error) {
	if s = clip(s, 1000); s == "" {
		return 0, nil
	}
	if i, ok := r.at[s]; ok {
		return i, nil
	}
	if r.bytes += len(s) + 80; r.bytes > 2*mostNames {
		return 0, errDefenderLarge
	}
	r.at[s] = uint32(len(r.texts))
	r.texts = append(r.texts, s)
	return r.at[s], nil
}

var errDefenderLarge = &Problem{Text: "Defender lists more than FlawForge reads: at most 5,000 machines and 2 million findings.", Do: "Name some machine groups in the settings."}

// right names the permission that is missing when a list is refused.
func right(path string, err error) error {
	if p, ok := errors.AsType[*Problem](err); ok && StatusOf(err) == http.StatusForbidden && !strings.Contains(p.Text, "Vulnerability Management") {
		return missingRights([]string{defenderRights[path]}, err)
	}
	return err
}

func missingRights(names []string, err error) *Problem {
	what := "the application permission "
	if len(names) > 1 {
		what = "the application permissions "
	}
	return &Problem{Text: "The app lacks " + what + strings.Join(names, ", ") + " (403).", Do: "In Microsoft Entra ID: App registrations, API permissions, add it for WindowsDefenderATP as an application permission, and grant admin consent.", Err: err, Wait: true}
}

// each asks for one page of a list after the other. Without all of them, the list counts for nothing: something that is
// missing would look as if it was gone.
func each[T any](ctx context.Context, d *defender, path string, q url.Values, row func(*T) error) error {
	seen := map[string]bool{}
	for page := 0; ; page++ {
		if page == mostPages {
			return errDefenderLarge
		}
		if page > 0 {
			if err := d.web.pause(ctx, defenderPause); err != nil {
				return err
			}
		}
		next, known := "", false
		if err := d.web.Get(ctx, path, q, nil, MostReport, listing("Microsoft Defender", func(l *lister) error {
			return l.fields(func(name string) error {
				switch name {
				case "value":
					known = true
					return rows(l, row)
				case "@odata.nextLink":
					return l.into(&next)
				}
				return l.skip()
			})
		})); err != nil {
			return right(path, err)
		}
		if !known {
			return notOf("Microsoft Defender")
		}
		if next == "" {
			return nil
		}
		// Only what it says about the place in the list is used. The token goes nowhere else.
		u, err := url.Parse(next)
		if err != nil || !strings.EqualFold(u.Host, d.web.base.Host) || !strings.EqualFold(u.Path, path) || seen[u.RawQuery] {
			return &Problem{Text: "Defender gave a next page that leads elsewhere.", Do: "It is tried again by itself."}
		}
		seen[u.RawQuery] = true
		q = u.Query()
	}
}

// load reads all lists, once for each round.
func (d *defender) load(ctx context.Context) (*defenderRead, error) {
	if d.read != nil {
		return d.read, nil
	}
	r := &defenderRead{machines: map[string]*defenderMachine{}, texts: []string{""}, at: map[string]uint32{}}
	if err := d.machines(ctx, r); err != nil {
		return nil, err
	}
	pages := url.Values{"pageSize": {strconv.Itoa(defenderPage)}}
	type software struct {
		DeviceID      string
		Vendor        string `json:"softwareVendor"`
		Name          string `json:"softwareName"`
		Version       string `json:"softwareVersion"`
		DiskPaths     []string
		RegistryPaths []string
	}
	program := func(s *software) (p defenderProgram, err error) {
		if p.name, err = r.text(report.ProgramName(s.Vendor, s.Name)); err == nil {
			p.version, err = r.text(s.Version)
		}
		p.files = inFiles(s.DiskPaths, s.RegistryPaths)
		return p, err
	}
	if err := each(ctx, d, defenderPrograms, pages, func(s *software) error {
		m := r.machines[s.DeviceID]
		if m == nil || s.Name == "" {
			return nil
		}
		if r.programs++; r.programs > mostPrograms {
			return errDefenderLarge
		}
		p, err := program(s)
		m.programs = append(m.programs, p)
		return err
	}); err != nil {
		return nil, err
	}
	type flaw struct {
		software
		CVE      string  `json:"cveId"`
		Score    float32 `json:"cvssScore"`
		Severity string  `json:"vulnerabilitySeverityLevel"`
		Update   string  `json:"recommendedSecurityUpdate"`
		UpdateID string  `json:"recommendedSecurityUpdateId"`
		Seen     string  `json:"lastSeenTimestamp"`
	}
	if err := each(ctx, d, defenderFlaws, pages, func(x *flaw) error {
		m := r.machines[x.DeviceID]
		if m == nil || x.Name == "" {
			return nil
		}
		if at := defenderTime(x.Seen); at.After(m.seen) {
			m.seen = at
		}
		p, err := program(&x.software)
		if err != nil {
			return err
		}
		if x.CVE == "" { // a program without a flaw
			return nil
		}
		if r.flaws++; r.flaws > mostFlaws {
			return errDefenderLarge
		}
		f := defenderFlaw{program: p, score: x.Score}
		update := x.Update
		if x.UpdateID != "" {
			update = strings.TrimSpace(update + " KB" + strings.TrimPrefix(x.UpdateID, "KB"))
		}
		path := ""
		if paths := append(x.DiskPaths, x.RegistryPaths...); len(paths) > 0 {
			path = clip(paths[0], 200)
		}
		for _, t := range []struct {
			to   *uint32
			text string
		}{{&f.cve, x.CVE}, {&f.severity, x.Severity}, {&f.update, update}, {&f.path, path}} {
			if *t.to, err = r.text(t.text); err != nil {
				return err
			}
		}
		m.flaws = append(m.flaws, f)
		return nil
	}); err != nil {
		return nil, err
	}
	r.at = nil
	d.read = r
	return r, nil
}

// inFiles tells whether a program was found in files or in the profile of a user, see report.InFiles. Paths of Linux are
// questions to its package manager.
func inFiles(disk, registry []string) bool {
	for _, p := range registry {
		if p = strings.ToUpper(p); !strings.HasPrefix(p, "HKEY_USERS") && !strings.HasPrefix(p, "HKU") && !strings.HasPrefix(p, "HKEY_CURRENT_USER") {
			return false
		}
	}
	for _, p := range disk {
		if strings.HasPrefix(p, "rpm ") || strings.HasPrefix(p, "dpkg") {
			return false
		}
	}
	return len(disk)+len(registry) > 0
}

func defenderTime(s string) time.Time {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.9999999", "2006-01-02T15:04:05.9999999"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// machines reads those that report to Defender. It also lists others that it only has seen in the network.
func (d *defender) machines(ctx context.Context, r *defenderRead) error {
	const most = 10_000 // on a page
	now := time.Now()
	known := map[string]bool{}
	for skip := 0; ; skip += most {
		q := url.Values{"$top": {strconv.Itoa(most)}}
		if skip > 0 {
			q.Set("$skip", strconv.Itoa(skip))
			if err := d.web.pause(ctx, defenderPause); err != nil {
				return err
			}
		}
		n := 0
		if err := each(ctx, d, defenderMachines, q, func(m *defenderMachine) error {
			n++
			m.first, m.last = defenderTime(m.First), defenderTime(m.Last)
			if m.ID == "" || known[m.ID] || m.Status != "" && !strings.EqualFold(m.Status, "onboarded") || !fits(d.groups, m.Group) {
				return nil
			}
			known[m.ID] = true
			if now.Sub(m.last) > d.age {
				r.silent++
				return nil
			}
			if len(r.machines) == mostMachines {
				return errDefenderLarge
			}
			r.machines[m.ID], r.order = m, append(r.order, m.ID)
			return nil
		}); err != nil {
			return err
		}
		if n < most {
			break
		}
	}
	// A machine that was set up again has a new ID, and the old one stays in the list for half a year. It is the same one
	// when it has the same full name and began after the other one had ended. Without a domain, two can have one name.
	latest := map[string]*defenderMachine{}
	for _, m := range r.machines {
		name := strings.ToLower(m.Name)
		if l := latest[name]; strings.Contains(name, ".") && (l == nil || m.last.After(l.last)) {
			latest[name] = m
		}
	}
	r.order = slices.DeleteFunc(r.order, func(id string) bool {
		m := r.machines[id]
		l := latest[strings.ToLower(m.Name)]
		if l == nil || l == m || !l.first.After(m.last) {
			return false
		}
		delete(r.machines, id)
		r.double++
		return true
	})
	return nil
}

// at is when Defender looked at the machine for the lists, which are up to a day old.
func (m *defenderMachine) at() time.Time {
	if !m.seen.IsZero() && m.seen.Before(m.last) {
		return m.seen
	}
	return m.last
}

func (m *defenderMachine) fresh() bool { return time.Since(m.at()) < defenderFresh }

// version is another one when something about the machine has changed, and once a day while it reports. The rows can come
// in another order each time.
func (r *defenderRead) version(m *defenderMachine) string {
	var sum uint64
	add := func(parts ...string) {
		h := fnv.New64a()
		for _, p := range parts {
			fmt.Fprintf(h, "%d %s", len(p), p)
		}
		sum += h.Sum64()
	}
	add(m.Name, m.OS, m.Version, strconv.FormatBool(m.fresh()))
	for _, p := range m.programs {
		add("program", r.texts[p.name], r.texts[p.version], strconv.FormatBool(p.files))
	}
	for _, f := range m.flaws {
		add("flaw", r.texts[f.program.name], r.texts[f.program.version], r.texts[f.cve], r.texts[f.severity], fmt.Sprint(f.score))
	}
	return m.at().Format(time.DateOnly) + " " + strconv.FormatUint(sum, 16)
}

func (d *defender) List(ctx context.Context, _ string) (*Listing, error) {
	d.read = nil
	r, err := d.load(ctx)
	if err != nil {
		return nil, err
	}
	out, empty := &Listing{}, 0
	for _, id := range r.order {
		m := r.machines[id]
		u := Unit{Key: id, Name: clip(m.Name, mostText), Version: r.version(m)}
		if name := strings.ToLower(m.Name); strings.Contains(name, ".") {
			u.Spot = clip(name, mostText) // one that was set up again takes the place of the old one
		}
		if len(m.programs) == 0 {
			u.Later = true // every machine has programs, so nothing is known about this one
			empty++
		}
		out.Units = append(out.Units, u)
	}
	var notes notes
	notes.say(empty, "Defender has no list of programs of 1 machine yet, so nothing is said about it.", "Defender has no list of programs of %d machines yet, so nothing is said about them.")
	notes.say(r.silent, "1 machine did not report in the days to look back, so it is left out.", "%d machines did not report in the days to look back, so they are left out.")
	notes.say(r.double, "1 machine was set up again, and its old entry is left out.", "%d machines were set up again, and their old entries are left out.")
	out.Note = notes.text()
	return out, nil
}

func (d *defender) Get(ctx context.Context, u *Unit) ([]report.Report, error) {
	r, err := d.load(ctx) // this can be asked for another connection, without a list before
	if err != nil {
		return nil, err
	}
	m := r.machines[u.Key]
	switch {
	case m == nil:
		return nil, ErrGone
	case len(m.programs) == 0:
		return nil, ErrLater
	}
	x := report.NewMachine(m.ID, m.Name, systemName(m.OS, m.Version), m.at(), m.fresh())
	place := map[bool]string{false: report.InMachine, true: report.InFiles}
	has := func(p defenderProgram) { x.Has(place[p.files], r.texts[p.name], r.texts[p.version]) }
	for _, p := range m.programs {
		has(p)
	}
	for _, f := range m.flaws {
		has(f.program) // the lists can be of two different hours
		about := ""
		if f.update != 0 {
			about = "Microsoft names this update for it: " + r.texts[f.update] + "."
		}
		if err := x.Flaw(report.Finding{CVE: r.texts[f.cve], Package: r.texts[f.program.name], Installed: r.texts[f.program.version], Where: r.texts[f.path], Description: about}, r.texts[f.severity], math.Round(float64(f.score)*10)/10); err != nil {
			return nil, err
		}
	}
	out, err := x.Report()
	if err != nil {
		return nil, err
	}
	return []report.Report{*out}, nil
}

// systemName writes "Windows 11 23H2" for Windows11.
func systemName(platform, version string) string {
	name := platform
	if i := strings.IndexAny(name, "0123456789"); i > 0 && strings.HasPrefix(name, "Windows") && name[i-1] != ' ' {
		name = name[:i] + " " + name[i:]
	}
	name = strings.Replace(name, "WindowsServer", "Windows Server", 1)
	return strings.TrimSpace(name + " " + version)
}

// Done forgets the lists. They are large, and the next round reads them again.
func (d *defender) Done() { d.read = nil }

func (d *defender) Check(ctx context.Context) (string, error) {
	var missing []string
	var first error
	n := 0
	for _, path := range []string{defenderMachines, defenderFlaws, defenderPrograms} {
		err := each(ctx, d, path, url.Values{"$top": {"1"}}, func(*json.RawMessage) error { n++; return nil })
		if StatusOf(err) == http.StatusForbidden {
			if p, _ := errors.AsType[*Problem](err); p != nil && !strings.Contains(p.Text, "The app lacks") {
				return "", err
			}
			missing, first = append(missing, defenderRights[path]), cmp.Or(first, err)
			continue
		}
		if err != nil {
			return "", err
		}
	}
	if len(missing) > 0 {
		return "", missingRights(missing, first)
	}
	if n == 0 {
		return "The app may read everything it needs, but Defender lists no machine yet.", nil
	}
	return "Works. The app may read the machines, their vulnerabilities and their programs.", nil
}
