package report

import (
	"cmp"
	"encoding/xml"
	"iter"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// greenbone reads reports of Greenbone and OpenVAS: the answer to get_reports and the XML export of the web page.
// Inside, the results of all hosts come first, and what is known about the hosts after them.
type greenbone struct{ b *builder }

type greenboneReport struct {
	b        *builder
	hosts    map[string]*entry
	order    []*entry
	version  string
	status   string
	filter   string
	start    time.Time
	end      time.Time
	results  int               // in the file
	matching int               // of the filter, or -1
	critical bool              // this version has a level of its own for the critical ones
	troubled map[string]string // what went wrong on a host, by address
	general  string            // what went wrong with the scan as a whole
	images   bool
	task     string          // its ID
	settings []string        // the IDs of its target and configuration
	silent   map[string]bool // by address
	ended    map[string]bool // by address, only of hosts that the report describes
}

func (g *greenbone) root(x *xmlIn, root xml.StartElement) error {
	if root.Name.Local == "report" {
		return g.report(x, root, 0)
	}
	if status := attr(root, "status"); status != "" && !strings.HasPrefix(status, "2") {
		return &Error{"Greenbone answered with an error instead of a report", clip(oneLine(attr(root, "status_text")), 200)}
	}
	_, err := x.children(func(e xml.StartElement) error {
		if e.Name.Local == "report" {
			return g.report(x, e, 0)
		}
		return x.skip()
	})
	return err
}

func (g *greenbone) report(x *xmlIn, root xml.StartElement, depth int) error {
	if attr(root, "type") == "delta" {
		return fail("This report compares two scans. Export the report of one scan.")
	}
	if depth > 3 {
		return errDeep
	}
	g.b.part++
	r := &greenboneReport{b: g.b, hosts: map[string]*entry{}, matching: -1}
	outer := false
	text, err := x.children(func(e xml.StartElement) (err error) {
		var s string
		switch e.Name.Local {
		case "report": // the outer one says in which format the inner one is
			outer = true
			return g.report(x, e, depth+1)
		case "gmp", "omp":
			_, err = x.children(func(e xml.StartElement) error {
				if e.Name.Local == "version" {
					return x.into(&r.version)
				}
				return x.skip()
			})
			return err
		case "scan_run_status":
			return x.into(&r.status)
		case "task":
			r.task = r.b.short(attr(e, "id"))
			_, err = x.children(func(e xml.StartElement) error {
				if id := attr(e, "id"); id != "" && (e.Name.Local == "target" || e.Name.Local == "scan_config") && len(r.settings) < 10 {
					r.settings = append(r.settings, e.Name.Local+" "+r.b.short(id))
				}
				return x.skip()
			})
			return err
		case "filters":
			_, err = x.children(func(e xml.StartElement) error {
				if e.Name.Local == "term" {
					return x.into(&r.filter)
				}
				return x.skip()
			})
			return err
		case "scan_start":
			err = x.into(&s)
			r.start = when(s)
		case "scan_end":
			err = x.into(&s)
			r.end = when(s)
		case "results":
			_, err = x.children(func(e xml.StartElement) error {
				if e.Name.Local == "result" {
					return x.entry(func() error { return r.result(x) })
				}
				return x.skip()
			})
		case "errors":
			_, err = x.children(func(e xml.StartElement) error {
				if e.Name.Local == "error" {
					return x.entry(func() error { return r.trouble(x) })
				}
				return x.skip()
			})
		case "result_count":
			_, err = x.children(func(e xml.StartElement) error {
				if e.Name.Local != "filtered" {
					r.critical = r.critical || e.Name.Local == "critical"
					return x.skip()
				}
				err := x.into(&s)
				if n, bad := strconv.Atoi(s); bad == nil {
					r.matching = n
				}
				return err
			})
		case "host":
			return r.host(x)
		default:
			return x.skip()
		}
		return err
	})
	if err != nil {
		return err
	}
	if !outer && len(text) > 1000 {
		return fail("This report is packed in another format than XML. Export it in the format XML.")
	}
	return r.finish(outer)
}

// trouble reads what the scanner could not do on a host.
func (r *greenboneReport) trouble(x *xmlIn) error {
	var address, what string
	_, err := x.children(func(e xml.StartElement) (err error) {
		switch e.Name.Local {
		case "host":
			return x.into(&address)
		case "description":
			return x.into(&what)
		}
		return x.skip()
	})
	r.note(address, what)
	return err
}

// note keeps the first trouble of a host. Something is missing in its results then.
func (r *greenboneReport) note(address, what string) {
	if address = r.b.short(address); address == "" && r.general == "" {
		r.general = r.problem(what) // no single host: the list of ports is wrong, or some tests could not be started
	}
	if address == "" || r.troubled[address] != "" {
		return
	}
	if len(r.troubled) >= mostAssets {
		r.general = cmp.Or(r.general, r.problem(what)) // nobody can tell any more which hosts had one
		return
	}
	if r.troubled == nil {
		r.troubled = map[string]string{}
	}
	r.troubled[address] = r.problem(what)
}

func (r *greenboneReport) problem(what string) string {
	return r.b.short("Greenbone had a problem with this: " + cmp.Or(clip(oneLine(what), 200), "no description"))
}

func (r *greenboneReport) entry(key string) (*entry, error) {
	if e := r.hosts[key]; e != nil {
		return e, nil
	}
	e, err := r.b.start("greenbone")
	if err != nil {
		return nil, err
	}
	e.Asset.Kind, e.NoSignIn = "host", "Greenbone did not sign in to this host" // it only writes about a sign-in that it tried
	r.hosts[strings.Clone(key)] = e
	r.b.kept += len(key)
	r.order = append(r.order, e)
	return e, nil
}

type greenboneResult struct {
	address, asset, hostname, port, path string
	threat, severity, qod, description   string
	title, oid, summary, insight, base   string
	cpe, base2, base3, base4             string
	image, digest                        string
	names, links                         []string // CVEs and web addresses
}

func (r *greenboneReport) result(x *xmlIn) error {
	r.results++
	var v greenboneResult
	_, err := x.children(func(e xml.StartElement) (err error) {
		switch e.Name.Local {
		case "host":
			v.address, err = x.children(func(e xml.StartElement) error {
				switch e.Name.Local {
				case "asset":
					v.asset = attr(e, "asset_id")
				case "hostname":
					return x.into(&v.hostname)
				}
				return x.skip()
			})
			return err
		case "port":
			return x.into(&v.port)
		case "path":
			return x.into(&v.path)
		case "threat":
			return x.into(&v.threat)
		case "severity":
			return x.into(&v.severity)
		case "description":
			return x.into(&v.description)
		case "qod":
			_, err = x.children(func(e xml.StartElement) error {
				if e.Name.Local == "value" {
					return x.into(&v.qod)
				}
				return x.skip()
			})
			return err
		case "oci_image":
			_, err = x.children(func(e xml.StartElement) error {
				switch e.Name.Local {
				case "name":
					return x.into(&v.image)
				case "digest":
					return x.into(&v.digest)
				}
				return x.skip()
			})
			return err
		case "detection":
			return v.detection(x)
		case "nvt":
			v.oid = attr(e, "oid")
			return v.nvt(x)
		}
		return x.skip()
	})
	if err != nil {
		return err
	}
	return r.add(&v)
}

// detection finds the product another result detected.
func (v *greenboneResult) detection(x *xmlIn) error {
	var name, value string
	_, err := x.children(func(e xml.StartElement) error {
		_, err := x.children(func(e xml.StartElement) error { // result
			_, err := x.children(func(e xml.StartElement) error { // details
				name, value = "", ""
				_, err := x.children(func(e xml.StartElement) error { // detail
					switch e.Name.Local {
					case "name":
						return x.into(&name)
					case "value":
						return x.into(&value)
					}
					return x.skip()
				})
				if name == "product" {
					v.cpe = value
				}
				return err
			})
			return err
		})
		return err
	})
	return err
}

// name adds those that are a CVE.
func (v *greenboneResult) name(ids iter.Seq[string]) {
	for id := range ids {
		if id = cveID(id); id != "" {
			v.names = append(v.names, strings.Clone(id))
		}
	}
}

func (v *greenboneResult) nvt(x *xmlIn) error {
	_, err := x.children(func(e xml.StartElement) (err error) {
		var s string
		switch e.Name.Local {
		case "name":
			return x.into(&v.title)
		case "cvss_base":
			return x.into(&v.base)
		case "cpe":
			v.cpe = attr(e, "id")
		case "cve": // before GMP 9 a list
			if err = x.into(&s); err == nil {
				v.name(strings.SplitSeq(s, ","))
			}
			return err
		case "xref":
			if err = x.into(&s); err == nil {
				v.links = some(v.links, func(yield func(string) bool) {
					for l := range strings.SplitSeq(s, ",") {
						if !yield(strings.TrimPrefix(strings.TrimSpace(l), "URL:")) {
							return
						}
					}
				})
			}
			return err
		case "tags":
			if err = x.into(&s); err == nil {
				for t := range strings.SplitSeq(s, "|") {
					switch key, value, _ := strings.Cut(t, "="); key {
					case "summary":
						v.summary = value
					case "insight":
						v.insight = value
					}
				}
			}
			return err
		case "refs":
			_, err = x.children(func(e xml.StartElement) error {
				switch attr(e, "type") {
				case "cve":
					v.name(slices.Values([]string{attr(e, "id")}))
				case "url":
					v.links = some(v.links, slices.Values([]string{attr(e, "id")}))
				}
				return x.skip()
			})
			return err
		case "severities":
			_, err = x.children(func(e xml.StartElement) error {
				kind := attr(e, "type")
				_, err := x.children(func(e xml.StartElement) error {
					if e.Name.Local != "score" {
						return x.skip()
					}
					switch kind {
					case "cvss_base_v2":
						return x.into(&v.base2)
					case "cvss_base_v3":
						return x.into(&v.base3)
					case "cvss_base_v4":
						return x.into(&v.base4)
					}
					return x.skip()
				})
				return err
			})
			return err
		}
		return x.skip()
	})
	return err
}

func (r *greenboneReport) add(v *greenboneResult) error {
	severity, bad := strconv.ParseFloat(v.severity, 64)
	threat := strings.ToLower(v.threat)
	failed := threat == "error" || bad == nil && severity == -3
	key := r.b.short(v.address)
	if v.image != "" || v.digest != "" {
		key = "image " + r.b.short(v.image) + "@" + r.b.short(v.digest)
	}
	if key == "" {
		if failed {
			r.note("", v.description)
		}
		return nil
	}
	e, err := r.entry(key)
	if err != nil {
		return err
	}
	if v.image != "" || v.digest != "" {
		e.Asset, e.NoSignIn = Asset{Kind: "image", Name: r.b.short(imageName(cmp.Or(v.image, v.digest))), ID: r.b.short(v.digest)}, ""
		r.images = true
	} else {
		e.Asset.Address = r.b.short(v.address)
		e.Asset.ID = cmp.Or(e.Asset.ID, r.b.short(v.asset))
		e.Asset.Name = cmp.Or(e.Asset.Name, r.b.short(v.hostname))
		// A scan for CVEs only looks at what an earlier one wrote down, and never at the host.
		if v.port != "" && v.port[0] >= '0' && v.port[0] <= '9' && cveID(v.oid) == "" && !failed {
			e.Look.Host = "answered"
			number, protocol, _ := strings.Cut(v.port, "/")
			e.Look.port(number, strings.ToLower(protocol))
		}
	}
	if failed {
		if e.Asset.Kind == "image" { // it has no address
			e.Partial = cmp.Or(e.Partial, r.problem(v.description))
		} else {
			r.note(v.address, v.description)
		}
	}
	// 0 is a log message and -1 a false positive. Overrides of the user are part of the number.
	if bad == nil && severity <= 0 || threat == "log" || threat == "false positive" || threat == "debug" || threat == "error" {
		if !failed && threat != "debug" {
			for _, id := range append(v.names, v.oid) {
				if id = cveID(id); id != "" {
					r.b.ignored(e, []string{id}, ByCheck+v.oid)
				}
			}
		}
		return nil
	}
	f := Finding{Check: cmp.Or(r.b.short(v.oid), NoCheck), Severity: level(v.threat), Title: v.title}
	f.Links, f.Cut = r.b.links(v.links)
	if s := score(severity); bad == nil && s != nil {
		f.Severity = fromScore(s) // older versions have no level Critical
	}
	for _, base := range []string{v.base4, v.base3, v.base2, v.base, v.severity} {
		if n, err := strconv.ParseFloat(base, 64); err == nil && score(n) != nil {
			f.Score = score(n)
			break
		}
	}
	f.Description = lines(v.summary)
	if v.insight != "" {
		f.Description += "\n\n" + lines(v.insight)
	}
	f.Description = cmp.Or(strings.TrimSpace(f.Description), lines(v.description))
	if q, err := strconv.Atoi(v.qod); err == nil && q < 70 {
		f.Description = "Uncertain: the quality of detection is " + strconv.Itoa(q) + " %.\n\n" + f.Description
	}
	port := v.port
	if port == "package" || strings.HasPrefix(port, "general/") || strings.HasPrefix(port, "cpe:") {
		port = ""
	}
	packages := installedIn(v.description, false)
	if len(packages) == 0 {
		packages = []installed{{}}
	}
	product, version := cpe(v.cpe)
	added := false
	ids := append([]string{v.oid}, v.names...)
	seen := map[string]bool{}
	for _, id := range ids {
		if f.CVE = cveID(id); f.CVE == "" || seen[f.CVE] {
			continue
		}
		seen[f.CVE], added = true, true
		if e.Asset.Kind == "host" && cveID(v.oid) == "" {
			e.Look.Host = "answered"
		}
		for _, p := range packages {
			f.Package, f.Installed, f.Fixed = cmp.Or(p.name, product), cmp.Or(p.version, version), p.fixed
			f.Where = strings.TrimSpace(port + " " + cmp.Or(v.path, p.where))
			if err := r.b.add(e, f); err != nil {
				return err
			}
		}
	}
	if !added {
		e.skip(ids...)
		r.b.other(e, Other{v.oid, v.title, f.Severity, port})
	}
	return nil
}

// lines removes the indentation of a text.
func lines(s string) string {
	var out strings.Builder
	for line := range strings.Lines(strings.TrimSpace(s)) {
		out.WriteString(strings.TrimSpace(line))
		out.WriteByte('\n')
	}
	return strings.TrimSpace(out.String())
}

// host reads what is known about a host, which can have thousands of details.
func (r *greenboneReport) host(x *xmlIn) error {
	var address, asset, hostname, end, os string
	dead, answered, details := false, false, false
	var open Look
	var feed string
	var machine []string
	signedIn := map[string]bool{} // by protocol, only what was tried
	text, err := x.children(func(e xml.StartElement) error {
		switch e.Name.Local {
		case "ip":
			return x.into(&address)
		case "asset":
			asset = attr(e, "asset_id")
		case "hostname":
			return x.into(&hostname)
		case "end":
			return x.into(&end)
		case "detail":
			var name, value string
			_, err := x.children(func(e xml.StartElement) error {
				switch e.Name.Local {
				case "name":
					return x.into(&name)
				case "value":
					return x.into(&value)
				}
				return x.skip()
			})
			switch { // of a scan. One for CVEs writes only about apps, from the notes of an earlier scan
			case name == "hostname", name == "traceroute", strings.HasPrefix(name, "Auth-"), strings.HasPrefix(name, "scanned_with_"):
				details = true
			}
			switch name { // what only a host that answers can show
			case "best_os_txt", "ports", "tcp_ports", "MAC", "ssh-key", "SSLInfo":
				answered, details = answered || value != "", true
			}
			switch name {
			case "ports", "tcp_ports":
				for port := range strings.FieldsFuncSeq(value, func(r rune) bool { return r == ',' || r == ' ' }) {
					number, protocol, _ := strings.Cut(port, "/")
					open.port(number, cmp.Or(protocol, "tcp"))
				}
			case "scanned_with_feedversion":
				feed = value
			case "MAC":
				r.b.machine(&machine, "mac", value)
			case "MAC-Ifaces": // interface|MAC|address
				if parts := strings.Split(value, "|"); len(parts) == 3 {
					r.b.machine(&machine, "mac", parts[1])
				}
			case "agentID":
				r.b.machine(&machine, "agent", value)
			case "ssh-key": // port, kind and key
				if words := strings.Fields(value); len(words) > 0 {
					r.b.machine(&machine, "ssh", methodOf(words[len(words)-1]))
				}
			case "SSLInfo": // port:name:fingerprint
				r.b.machine(&machine, "cert", value[strings.LastIndexByte(value, ':')+1:])
			}
			switch {
			case name == "best_os_txt":
				os = value
			case name == "Host dead" && value != "" && value != "0":
				dead = true
			case name == "hostname":
				hostname = cmp.Or(hostname, value)
			case strings.HasPrefix(name, "Auth-"): // Auth-SSH-Success
				if parts := strings.Split(name, "-"); len(parts) == 3 && len(signedIn) < 10 {
					protocol := r.b.short(parts[1])
					signedIn[protocol] = signedIn[protocol] || parts[2] == "Success"
				}
			}
			return err
		}
		return x.skip()
	})
	if err != nil {
		return err
	}
	address = r.b.short(cmp.Or(address, text))
	if address == "" {
		return nil
	}
	if r.images && r.hosts[address] == nil {
		return nil // a scan of images, where hosts stand for nothing
	}
	if r.silent == nil {
		r.silent, r.ended = map[string]bool{}, map[string]bool{}
	}
	r.silent[address], r.ended[address] = dead, !when(end).IsZero()
	if dead {
		r.note(address, "it did not answer")
	}
	e, err := r.entry(address)
	if err != nil {
		return err
	}
	if answered {
		e.Look.Host = "answered"
	}
	for _, port := range open.Ports {
		number, protocol, _ := strings.Cut(port, "/")
		e.Look.port(number, protocol)
	}
	e.Look.Feed = r.b.short(feed)
	e.Look.RightsKnown = details // it writes about each sign-in that it tried
	r.b.machine(&machine, "os", systemFamily(os))
	a := &e.Asset
	a.Address, a.ID, a.Name = r.b.short(address), cmp.Or(a.ID, r.b.short(asset)), cmp.Or(r.b.short(hostname), a.Name)
	a.OS = r.b.short(os)
	e.Scanned = when(end)
	for i, protocol := range slices.Sorted(maps.Keys(signedIn)) {
		if i == 0 {
			e.NoSignIn = ""
		}
		if signedIn[protocol] {
			e.Look.Host, e.Look.Rights = "answered", append(e.Look.Rights, r.b.short(strings.ToLower(protocol)))
		} else {
			e.NoSignIn = "Greenbone could not sign in to this host with " + protocol
		}
	}
	slices.Sort(e.Look.Rights)
	slices.Sort(machine)
	e.Look.Machine = machine
	return nil
}

// harmless are the words of a filter that take no result away. Rows and first show in the number of results.
var harmless = []string{"apply_overrides", "autofp", "delta_states", "first", "notes", "overrides", "result_hosts_only", "rows", "show_closed_cves", "sort", "sort-reverse", "timezone"}

// leftOut returns the word of the filter that takes away findings, if there is one: a severity, a host, or a search.
func (r *greenboneReport) leftOut() string {
	overrides, levels := false, ""
	for word := range strings.FieldsSeq(r.filter) {
		if value, ok := strings.CutPrefix(word, "levels="); ok {
			levels = value
		}
		overrides = overrides || word == "apply_overrides=1"
	}
	// What somebody made a false positive or a log message is not in the file then, and nothing says so.
	if overrides && levels != "" && (!strings.Contains(levels, "f") || !strings.Contains(levels, "g")) {
		return "apply_overrides=1 without the levels g and f"
	}
	for word := range strings.FieldsSeq(r.filter) {
		at := strings.IndexAny(word, "=<>~:")
		if at < 0 {
			return word
		}
		switch key, value := word[:at], word[at+1:]; {
		case word[at] != '=':
			return word
		case key == "levels":
			for _, level := range "chml" {
				if !strings.ContainsRune(value, level) && (level != 'c' || r.critical) {
					return word
				}
			}
		case key == "min_qod":
			if n, err := strconv.Atoi(value); err != nil || n > 70 { // what Greenbone itself takes
				return word
			}
		case !slices.Contains(harmless, key):
			return word
		}
	}
	return ""
}

// method is the task with its target, and the quality of detection that the export asks for. The other words of the filter
// make the report incomplete or change nothing. Empty when the file does not name the task.
func (r *greenboneReport) method() string {
	if r.task == "" {
		return ""
	}
	words := slices.Clone(r.settings)
	for word := range strings.FieldsSeq(r.filter) {
		if strings.HasPrefix(word, "min_qod=") {
			words = append(words, clip(word, 50))
		}
	}
	slices.Sort(words)
	return r.b.short("task " + r.task + "; " + strings.Join(words, " "))
}

func (r *greenboneReport) finish(outer bool) error {
	if outer {
		return nil
	}
	partial, method := "", r.method()
	missing := r.leftOut()
	switch {
	case r.status != "" && r.status != "Done":
		partial = "The scan did not finish: " + r.status
	case r.results < r.matching:
		partial = "The file holds only " + strconv.Itoa(r.results) + " of " + strconv.Itoa(r.matching) + " results. Export it with the filter rows=-1"
	case missing != "":
		partial = "The filter of the export leaves out results: " + missing
	default:
		partial = r.general
	}
	if len(r.order) == 0 {
		r.b.nothing = fail("The report names no host. An export leaves out hosts without results: ask for them with result_hosts_only=0, or lower the filter.")
	}
	anywhere := ""
	for _, address := range slices.Sorted(maps.Keys(r.troubled)) {
		anywhere = r.troubled[address]
		break
	}
	for _, e := range r.order {
		e.Asset.Name, e.Method = cmp.Or(e.Asset.Name, e.Asset.Address), method
		if r.version != "" {
			e.Version = "GMP " + r.version
		}
		if e.Scanned.IsZero() {
			e.Scanned = r.end
		}
		if e.Scanned.IsZero() {
			e.Scanned = r.start
		}
		ended, described := r.ended[e.Asset.Address]
		unfinished := ""
		if described && !ended {
			unfinished = "The scan of this host did not finish"
		}
		trouble := r.troubled[e.Asset.Address]
		if e.Asset.Kind != "host" {
			trouble = anywhere // an image has no address, so an error can be about each of them
		}
		e.Partial = cmp.Or(partial, trouble, unfinished, e.Partial)
		if e.Asset.Kind == "host" {
			l := &e.Look
			switch {
			case r.silent[e.Asset.Address]:
				l.Host = "silent"
			case r.status != "" && r.status != "Done", r.general != "", trouble != "", unfinished != "":
				l.Finished = "no"
			case r.status == "Done" && ended:
				l.Finished = "yes"
			}
		}
		if err := r.b.place(e); err != nil {
			return err
		}
	}
	return nil
}
