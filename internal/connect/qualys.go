package connect

import (
	"cmp"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// qualysKind reads the detections of Qualys VM and VMDR, with the XML interface that Qualys describes at
// https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/:
//
//	qapi-assets/host_lists/host_detection.htm  version 6.0 of the detections of each host, and who may read them
//	qapi-scan/kbase/knowledgebase.htm          version 4.0 of what each check (QID) is about
//
// ../../latest/scans/vulnerability_status.htm says what New, Active, Fixed and Re-Opened mean, and
// ../../latest/option_profiles/op_scan_tab.htm when something is called Fixed that nobody has looked at. The limits are in
// https://cdn2.qualys.com/docs/qualys-api-limits.pdf. It was not tried on a real subscription yet.
var qualysKind = &Kind{
	ID: "qualys", Title: "Qualys VMDR", Scanner: "qualys", Assets: []string{"host"}, About: "Reads what Qualys VM or VMDR has found on the hosts of a subscription." + standIn,
	Every: 6 * time.Hour, Schemes: []string{"https"},
	Address: Field{Label: "Address of the API", Example: "https://qualysapi.qg2.apps.qualys.com", Hint: "Each platform of Qualys has its own. In Qualys: Help, About, or the page Platform Identification."},
	User:    Field{Label: "User name", Needed: true, Hint: "Of a user of its own with the role Reader, access to the API, and the asset groups that it may see. The subscription needs the right to download the KnowledgeBase."},
	Secret:  Field{Label: "Password", Needed: true},
	Options: []Field{
		{ID: "groups", Label: "Asset groups", Type: "list", Hint: "Only hosts in the asset groups with exactly these titles. Empty: all that the user sees."},
		{ID: "days", Label: "Days to look back", Type: "number", Min: 1, Max: 3650, Example: strconv.Itoa(qualysDays), Hint: "Hosts that were not scanned since then are not fetched."},
	},
	Check: func(c *Config) (wrong []Wrong) {
		if slices.ContainsFunc(c.Items("groups"), func(s string) bool { return strings.ContainsAny(s, ",*") }) {
			wrong = append(wrong, Wrong{"groups", "must be whole titles, without , and *"})
		}
		return wrong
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
				r.Header.Set("X-Requested-With", "FlawForge") // without it, Qualys refuses every question
			}
			return err
		}
		w.Busy, w.Explain = qualysBusy, explainQualys
		return &qualys{web: w, groups: c.Items("groups"), days: int(cmp.Or(c.values.number("days"), qualysDays)), checks: map[uint32]*qualysCheck{}}, nil
	},
}

const (
	qualysDays      = 90
	qualysHosts     = 250 // in one answer: each has some hundred detections of a KB
	qualysIDs       = 900 // checks in one question, which may have 8,000 characters
	mostDetections  = 4_000_000
	mostQualysCheck = 200_000
	qualysPatience  = 10 * time.Minute

	qualysDetections = "/api/6.0/fo/asset/host/vm/detection/"
	qualysKnowledge  = "/api/4.0/fo/knowledge_base/vuln/"
)

// qualysBusy reads the limits of an answer. A subscription may ask 300 times an hour and twice at once by default, and
// every question over that is refused with 409. When there are too many at once, nothing is said about the time.
func qualysBusy(status int, h http.Header) time.Duration {
	if status != http.StatusConflict {
		return 0
	}
	seconds, err := strconv.Atoi(strings.TrimSpace(h.Get("X-RateLimit-ToWait-Sec")))
	if err != nil || seconds <= 0 {
		return 30 * time.Second
	}
	if wait := time.Duration(seconds) * time.Second; wait <= qualysPatience {
		return wait
	}
	return 0 // the next round is as good
}

func explainQualys(status int, _ []byte) *Problem {
	switch status {
	case http.StatusConflict:
		return &Problem{Text: "Qualys gets too many requests from this subscription (409).", Do: "It is tried again by itself. The limits count for all programs that use the API: fetch less often, or ask Qualys for a higher one."}
	case http.StatusForbidden:
		return &Problem{Text: "The user may not use this part of the API (403).", Do: "Give it access to the API, and ask Qualys to allow the download of the KnowledgeBase for the subscription.", Wait: true}
	}
	return nil
}

type qualys struct {
	web    *Web
	groups []string
	days   int
	// What the checks are about, by QID, also for the next rounds. They are asked for again after a day.
	checks map[uint32]*qualysCheck
	read   *qualysRead // of this round
}

type qualysCheck struct {
	cves        []string
	title, text string
	product     string
	score       float64
	published   time.Time
	remote      bool // it needs no sign-in
	known       time.Time
}

type qualysRead struct {
	hosts map[string]*qualysHost
	order []string
	rows  int
}

// qualysHost is a host with all that was ever found on it, as far as Qualys keeps it.
type qualysHost struct {
	ID, IP, Tracking, OS string
	DNS, NetBIOS, Agent  string
	scanned, signedIn    int64 // the end of the last scan, and of the last one with a sign-in
	list                 []detection
}

// detection is one check on one place. A site has millions of them.
type detection struct {
	qid                  uint32
	port                 uint16
	udp                  bool
	status               byte // 'N', 'A', 'R' or 'F'
	kind                 byte // 'C'onfirmed, 'P'otential, or 'I' for information
	severity             byte
	out                  bool // ignored, or switched off
	found, fixed, tested int64
}

// qualysXML walks through an answer. Nothing outside of it is read, and it may not define anything itself.
type qualysXML struct {
	d    *xml.Decoder
	read int64
	from int64
	r    io.Reader
}

var errQualysLarge = &Problem{Text: "Qualys lists more than FlawForge reads: at most 5,000 hosts and 4 million detections.", Do: "Name some asset groups in the settings."}

func (x *qualysXML) Read(b []byte) (int, error) {
	n, err := x.r.Read(b)
	if x.read += int64(n); x.read-x.from > mostRow {
		return 0, errTooMany
	}
	return n, err
}

// each calls do for every element below this one, which has to read it, and returns the text between them.
func (x *qualysXML) each(do func(name string) error) (string, error) {
	var text strings.Builder
	for {
		x.from = x.read
		t, err := x.d.Token()
		if err != nil {
			return "", err
		}
		switch t := t.(type) {
		case xml.Directive:
			if strings.Contains(string(t), "[") {
				return "", errOther // with definitions of its own
			}
		case xml.CharData:
			if text.Len() < 64<<10 {
				text.Write(t)
			}
		case xml.StartElement:
			if err := do(t.Name.Local); err != nil {
				return "", err
			}
		case xml.EndElement:
			return strings.TrimSpace(text.String()), nil
		}
	}
}

func (x *qualysXML) skip() error { x.from = x.read; return x.d.Skip() }

func (x *qualysXML) text() (string, error) { return x.each(func(string) error { return x.skip() }) }

// fields reads the elements that have a place, and skips all others.
func (x *qualysXML) fields(to map[string]*string) error {
	_, err := x.each(func(name string) error {
		if p := to[name]; p != nil {
			s, err := x.text()
			*p = s
			return err
		}
		return x.skip()
	})
	return err
}

// answer reads one answer: do gets each element below RESPONSE. The address of the next part is in WARNING.
func (q *qualys) answer(ctx context.Context, path string, form url.Values, root string, do func(x *qualysXML, name string) error) (next string, err error) {
	err = q.web.Form(ctx, path, form, MostReport, func(in io.Reader) error {
		x := &qualysXML{r: in}
		x.d = xml.NewDecoder(x)
		x.d.CharsetReader = func(string, io.Reader) (io.Reader, error) { return nil, errOther }
		known := false
		code := ""
		for {
			x.from = x.read
			t, err := x.d.Token()
			if err == io.EOF && known {
				return nil
			}
			if err != nil {
				return qualysWrong(err)
			}
			if d, ok := t.(xml.Directive); ok && strings.Contains(string(d), "[") {
				return qualysWrong(errOther)
			}
			start, ok := t.(xml.StartElement)
			if !ok {
				continue
			}
			if start.Name.Local != root && start.Name.Local != "SIMPLE_RETURN" {
				return notOf("Qualys")
			}
			known = true
			if _, err := x.each(func(name string) error {
				if name != "RESPONSE" {
					return x.skip()
				}
				_, err := x.each(func(name string) error {
					switch name {
					case "WARNING":
						// Usually code 1980: there is more. Whatever it is, without an address the list is not the whole one.
						err := x.fields(map[string]*string{"URL": &next})
						next = cmp.Or(next, "?")
						return err
					case "CODE":
						code, err = x.text()
						return err
					}
					return do(x, name)
				})
				return err
			}); err != nil {
				return qualysWrong(err)
			}
			if start.Name.Local == "SIMPLE_RETURN" {
				return &Problem{Text: "Qualys refused the question (code " + cmp.Or(versionOnly(code), "unknown") + ").", Do: "Check that the user may use the API and see hosts, and that the subscription may download the KnowledgeBase."}
			}
		}
	})
	return next, err
}

func qualysWrong(err error) error {
	if p, ok := errors.AsType[*Problem](err); ok {
		return p
	}
	return notOf("Qualys")
}

func qualysTime(s string) int64 {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return 0
	}
	return t.Unix()
}

// load reads the detections of all hosts, once for each round. Information is asked for too: that something was found in
// a scan is the only sign that the host was on.
func (q *qualys) load(ctx context.Context) (*qualysRead, error) {
	if q.read != nil {
		return q.read, nil
	}
	r := &qualysRead{hosts: map[string]*qualysHost{}}
	form := url.Values{"action": {"list"}, "output_format": {"XML"}, "show_results": {"0"}, "show_igs": {"1"}, "status": {"New,Active,Re-Opened,Fixed"}, "include_ignored": {"1"}, "include_disabled": {"1"},
		"truncation_limit": {strconv.Itoa(qualysHosts)}, "max_days_since_last_vm_scan": {strconv.Itoa(q.days)}}
	if len(q.groups) > 0 {
		form.Set("ag_titles", strings.Join(q.groups, ","))
	}
	from := 0
	for page := 0; page < mostPages; page++ {
		next, err := q.answer(ctx, qualysDetections, form, "HOST_LIST_VM_DETECTION_OUTPUT", func(x *qualysXML, name string) error {
			if name != "HOST_LIST" {
				return x.skip()
			}
			_, err := x.each(func(name string) error {
				if name != "HOST" {
					return x.skip()
				}
				return r.host(x)
			})
			return err
		})
		if err != nil {
			return nil, err
		}
		if next == "" {
			q.read = r
			return r, nil
		}
		// Only the number of the next host is taken from the address. The password goes nowhere else.
		u, err := url.Parse(next)
		if err != nil {
			return nil, errQualysNext
		}
		at, err := strconv.Atoi(u.Query().Get("id_min"))
		if err != nil || at <= from {
			return nil, errQualysNext
		}
		from = at
		form.Set("id_min", strconv.Itoa(at))
	}
	return nil, errQualysLarge
}

var errQualysNext = &Problem{Text: "Qualys gave only a part of the list, and does not say how it goes on.", Do: "It is tried again by itself."}

func (r *qualysRead) host(x *qualysXML) error {
	h := &qualysHost{}
	scanned, signedIn := "", ""
	to := map[string]*string{"ID": &h.ID, "IP": &h.IP, "TRACKING_METHOD": &h.Tracking, "OS": &h.OS, "DNS": &h.DNS, "NETBIOS": &h.NetBIOS, "QG_HOSTID": &h.Agent, "LAST_VM_SCANNED_DATE": &scanned, "LAST_VM_AUTH_SCANNED_DATE": &signedIn}
	if _, err := x.each(func(name string) error {
		if name == "DETECTION_LIST" {
			_, err := x.each(func(name string) error {
				if name != "DETECTION" {
					return x.skip()
				}
				if r.rows++; r.rows > mostDetections {
					return errQualysLarge
				}
				return h.detection(x)
			})
			return err
		}
		if p := to[name]; p != nil {
			s, err := x.text()
			*p = clip(s, mostText)
			return err
		}
		return x.skip()
	}); err != nil {
		return err
	}
	h.scanned, h.signedIn = qualysTime(scanned), qualysTime(signedIn)
	if h.ID == "" {
		return errOther
	}
	if r.hosts[h.ID] == nil {
		if len(r.hosts) == mostMachines {
			return errQualysLarge
		}
		r.order = append(r.order, h.ID)
	}
	r.hosts[h.ID] = h
	return nil
}

func (h *qualysHost) detection(x *qualysXML) error {
	var qid, kind, severity, port, protocol, status, found, fixed, tested, ignored, off string
	if err := x.fields(map[string]*string{"QID": &qid, "TYPE": &kind, "SEVERITY": &severity, "PORT": &port, "PROTOCOL": &protocol, "STATUS": &status, "LAST_FOUND_DATETIME": &found, "LAST_FIXED_DATETIME": &fixed, "LAST_TEST_DATETIME": &tested,
		"IS_IGNORED": &ignored, "IS_DISABLED": &off}); err != nil {
		return err
	}
	n, err := strconv.ParseUint(qid, 10, 32)
	if err != nil {
		return errOther
	}
	p, _ := strconv.ParseUint(port, 10, 16)
	level, _ := strconv.ParseUint(severity, 10, 8)
	d := detection{qid: uint32(n), port: uint16(p), udp: strings.EqualFold(protocol, "udp"), severity: byte(level), out: ignored == "1" || off == "1", found: qualysTime(found), fixed: qualysTime(fixed), tested: qualysTime(tested)}
	switch strings.ToLower(kind) {
	case "confirmed":
		d.kind = 'C'
	case "potential":
		d.kind = 'P'
	default:
		d.kind = 'I'
	}
	switch strings.ToLower(status) {
	case "fixed":
		d.status = 'F'
	case "new":
		d.status = 'N'
	case "re-opened":
		d.status = 'R'
	default:
		d.status = 'A' // a word that is not known closes nothing
	}
	h.list = append(h.list, d)
	return nil
}

// retested tells whether Qualys has surely looked for this again and not found it. The word Fixed alone is not enough: with
// "Close Vulnerabilities on Dead Hosts" everything is called so when the host did not answer for some scans, and with the
// option "Authoritative" a scan of a few ports closes what is on the others.
func (h *qualysHost) retested(d *detection, c *qualysCheck) bool {
	if d.status != 'F' || d.out || d.tested == 0 || d.fixed == 0 || d.tested < d.fixed || d.fixed < d.found {
		return false
	}
	return slices.ContainsFunc(h.list, func(o detection) bool {
		if o.status == 'F' || o.found != d.tested { // something else that the same scan has found
			return false
		}
		if d.port != 0 {
			return o.port == d.port && o.udp == d.udp
		}
		return !c.remote && h.signedIn == d.tested
	})
}

func (d *detection) place() string {
	if d.udp {
		return strconv.Itoa(int(d.port)) + "/udp"
	}
	return strconv.Itoa(int(d.port)) + "/tcp"
}

func (h *qualysHost) version() string {
	var sum uint64
	for _, d := range h.list {
		f := fnv.New64a()
		fmt.Fprintf(f, "%d %d %t %c %c %d %t %d %d", d.qid, d.port, d.udp, d.status, d.kind, d.severity, d.out, d.fixed, d.tested)
		sum += f.Sum64()
	}
	f := fnv.New64a()
	fmt.Fprintf(f, "%q %q %q %d", h.DNS, h.OS, h.IP, h.signedIn)
	return fmt.Sprintf("%d %x", h.scanned, sum+f.Sum64())
}

func (h *qualysHost) name() string { return cmp.Or(h.DNS, h.NetBIOS, h.IP) }

func (q *qualys) List(ctx context.Context, _ string) (*Listing, error) {
	q.read = nil
	r, err := q.load(ctx)
	if err != nil {
		return nil, err
	}
	out, never := &Listing{}, 0
	for _, id := range r.order {
		h := r.hosts[id]
		if h.scanned == 0 {
			never++
			continue
		}
		out.Units = append(out.Units, Unit{Key: id, Version: h.version(), Name: h.name()})
	}
	var notes notes
	notes.say(never, "Qualys does not say when 1 host was scanned, so it is left out.", "Qualys does not say when %d hosts were scanned, so they are left out.")
	out.Note = notes.text()
	return out, nil
}

// know asks what some checks are about. Those that Qualys does not explain are noted without a CVE.
func (q *qualys) know(ctx context.Context, h *qualysHost) error {
	var ask []uint32
	for _, d := range h.list {
		if c := q.checks[d.qid]; d.kind != 'I' && (c == nil || time.Since(c.known) > 24*time.Hour) {
			ask = append(ask, d.qid)
		}
	}
	slices.Sort(ask)
	ask = slices.Compact(ask)
	if len(q.checks)+len(ask) > mostQualysCheck {
		clear(q.checks)
		return q.know(ctx, h)
	}
	for part := range slices.Chunk(ask, qualysIDs) {
		var ids []string
		for _, id := range part {
			ids = append(ids, strconv.FormatUint(uint64(id), 10))
		}
		got := map[uint32]*qualysCheck{}
		next, err := q.answer(ctx, qualysKnowledge, url.Values{"action": {"list"}, "details": {"All"}, "ids": {strings.Join(ids, ",")}}, "KNOWLEDGE_BASE_VULN_LIST_OUTPUT", func(x *qualysXML, name string) error {
			if name != "VULN_LIST" {
				return x.skip()
			}
			_, err := x.each(func(name string) error {
				if name != "VULN" {
					return x.skip()
				}
				id, c, err := qualysVuln(x)
				got[id] = c
				return err
			})
			return err
		})
		if err != nil {
			return err
		}
		if next != "" {
			return errQualysNext
		}
		for _, id := range part {
			q.checks[id] = cmp.Or(got[id], &qualysCheck{known: time.Now(), remote: true})
		}
	}
	return nil
}

func qualysVuln(x *qualysXML) (id uint32, c *qualysCheck, err error) {
	c = &qualysCheck{known: time.Now(), remote: true}
	var qid, title, published, text string
	var scores [3]string
	products := 0
	to := map[string]*string{"QID": &qid, "TITLE": &title, "PUBLISHED_DATETIME": &published, "CONSEQUENCE": &text}
	_, err = x.each(func(name string) error {
		if p := to[name]; p != nil {
			s, err := x.text()
			*p = s
			return err
		}
		switch name {
		case "CVE_LIST":
			_, err := x.each(func(string) error {
				cve := ""
				err := x.fields(map[string]*string{"ID": &cve})
				if len(c.cves) < 1000 {
					c.cves = append(c.cves, clip(cve, 30))
				}
				return err
			})
			return err
		case "SOFTWARE_LIST":
			_, err := x.each(func(string) error {
				product, vendor := "", ""
				err := x.fields(map[string]*string{"PRODUCT": &product, "VENDOR": &vendor})
				products++
				c.product = clip(report.ProgramName(vendor, product), 200)
				return err
			})
			return err
		case "CVSS":
			return x.fields(map[string]*string{"BASE": &scores[0]})
		case "CVSS_V3":
			return x.fields(map[string]*string{"BASE": &scores[1]})
		case "CVSS_V4":
			return x.fields(map[string]*string{"BASE": &scores[2]})
		case "DISCOVERY":
			remote := ""
			err := x.fields(map[string]*string{"REMOTE": &remote})
			c.remote = remote != "0"
			return err
		}
		return x.skip()
	})
	if err != nil {
		return 0, nil, err
	}
	n, err := strconv.ParseUint(qid, 10, 32)
	if err != nil {
		return 0, nil, errOther
	}
	if products != 1 {
		c.product = "" // several, and nothing says which one it is
	}
	for _, s := range scores {
		if f, err := strconv.ParseFloat(s, 64); err == nil && f > 0 {
			c.score = f
		}
	}
	if at := qualysTime(published); at > 0 {
		c.published = time.Unix(at, 0).UTC()
	}
	c.title, c.text = clip(title, mostText), clip(withoutTags(text), 4000)
	return uint32(n), c, nil
}

// withoutTags makes plain text of the HTML in the KnowledgeBase.
func withoutTags(s string) string {
	var out strings.Builder
	for len(s) > 0 {
		before, rest, found := strings.Cut(s, "<")
		out.WriteString(before)
		if !found {
			break
		}
		_, after, closed := strings.Cut(rest, ">")
		if !closed {
			break
		}
		if name := strings.ToUpper(rest[:min(len(rest), 2)]); name == "P>" || name == "BR" {
			out.WriteByte('\n')
		}
		s = after
	}
	return strings.TrimSpace(strings.NewReplacer("&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#39;", "'", "&nbsp;", " ", "&amp;", "&").Replace(out.String()))
}

func (q *qualys) Get(ctx context.Context, u *Unit) ([]report.Report, error) {
	r, err := q.load(ctx) // this can be asked for another connection, without a list before
	if err != nil {
		return nil, err
	}
	h := r.hosts[u.Key]
	if h == nil {
		return nil, ErrGone
	}
	if h.scanned == 0 {
		return nil, ErrLater
	}
	if err := q.know(ctx, h); err != nil {
		return nil, err
	}
	seen := &report.HostSeen{Scanner: "qualys", ID: h.ID, Name: h.name(), Address: h.IP, OS: h.OS, Scanned: time.Unix(h.scanned, 0).UTC(), Agents: []string{h.Agent}, Names: []string{h.NetBIOS}, RightsKnown: true}
	if h.name() != h.IP && !strings.EqualFold(h.Tracking, "IP") && !strings.EqualFold(h.Tracking, "DNS") && !strings.EqualFold(h.Tracking, "NETBIOS") {
		seen.Address = "" // of an agent: laptops at home have the same few
	}
	if h.signedIn > 0 && h.signedIn >= h.scanned {
		seen.Rights = []string{"local checks"}
	} else {
		seen.NoSignIn = "Qualys did not sign in to this host in the last scan"
	}
	// A check can be there for several places. It has looked again only when that is sure for all of them.
	surely, last, places, open := map[uint32]bool{}, map[uint32]int64{}, map[uint32][]string{}, map[uint32]bool{}
	for i := range h.list {
		d := &h.list[i]
		if d.found == h.scanned && d.status != 'F' {
			seen.Answered = true
			if d.port != 0 {
				seen.Ports = append(seen.Ports, d.place())
			}
		}
		if d.kind == 'I' {
			continue
		}
		place := ""
		if d.port != 0 {
			place = d.place()
		}
		places[d.qid] = append(places[d.qid], place)
		open[d.qid] = open[d.qid] || !d.out // somewhere it was not ignored
		was, known := surely[d.qid]
		surely[d.qid] = (was || !known) && h.retested(d, q.checks[d.qid])
		if at := last[d.qid]; at == 0 || d.tested < at {
			last[d.qid] = d.tested
		}
	}
	x := report.NewHostScan(seen)
	for _, qid := range slices.Sorted(maps.Keys(surely)) {
		if surely[qid] {
			x.Retested(strconv.FormatUint(uint64(qid), 10), q.checks[qid].cves, time.Unix(last[qid], 0).UTC(), places[qid]...)
		}
	}
	for i := range h.list {
		d := &h.list[i]
		if d.kind == 'I' || d.status == 'F' {
			continue
		}
		if d.out && open[d.qid] {
			continue // ignored here, and not at another place. When nothing has it there any more, that is no reason to leave it out
		}
		c := q.checks[d.qid]
		f := report.Finding{Check: strconv.FormatUint(uint64(d.qid), 10), Title: c.title, Description: c.text, Package: c.product, Published: c.published}
		if d.port != 0 {
			f.Where = d.place()
		}
		if d.kind == 'P' {
			f.Description = "Uncertain: Qualys calls it a potential vulnerability.\n\n" + f.Description
		}
		severity := []string{"", "Low", "Low", "Medium", "High", "Critical"}[min(d.severity, 5)]
		if err := x.Flaw(c.cves, f, severity, c.score, d.out); err != nil {
			return nil, err
		}
	}
	out, err := x.Report()
	if err != nil {
		return nil, err
	}
	return []report.Report{*out}, nil
}

// Done forgets the detections. The next round reads them again.
func (q *qualys) Done() { q.read = nil }

func (q *qualys) Check(ctx context.Context) (string, error) {
	hosts := 0
	form := url.Values{"action": {"list"}, "output_format": {"XML"}, "show_results": {"0"}, "truncation_limit": {"1"}, "max_days_since_last_vm_scan": {strconv.Itoa(q.days)}, "show_igs": {"1"}}
	if len(q.groups) > 0 {
		form.Set("ag_titles", strings.Join(q.groups, ","))
	}
	if _, err := q.answer(ctx, qualysDetections, form, "HOST_LIST_VM_DETECTION_OUTPUT", func(x *qualysXML, name string) error {
		if name != "HOST_LIST" {
			return x.skip()
		}
		_, err := x.each(func(string) error { hosts++; return x.skip() })
		return err
	}); err != nil {
		return "", err
	}
	// The KnowledgeBase needs a right of its own, which not every subscription has.
	known := 0
	if _, err := q.answer(ctx, qualysKnowledge, url.Values{"action": {"list"}, "details": {"Basic"}, "ids": {"38170"}}, "KNOWLEDGE_BASE_VULN_LIST_OUTPUT", func(x *qualysXML, name string) error {
		if name == "VULN_LIST" {
			known++
		}
		return x.skip()
	}); err != nil {
		return "", within("KnowledgeBase", err)
	}
	if known == 0 {
		return "", &Problem{Text: "Qualys gives nothing from its KnowledgeBase, so it is not known which CVE a finding is.", Do: "Ask Qualys to allow its download for the subscription."}
	}
	if hosts == 0 {
		return "The password works, but the user sees no host that was scanned lately. Give it an asset group, or look back for longer.", nil
	}
	return "Works. The user may read the hosts and the KnowledgeBase.", nil
}
