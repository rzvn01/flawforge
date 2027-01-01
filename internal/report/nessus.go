package report

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"iter"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// nessus reads the .nessus format, version 2.
type nessus struct {
	b      *builder
	policy string // what decides which flaws the scan can find, as a hash. Empty when the file has no policy
	task   string // the name of the scan
}

// methodOf makes a short text of the settings of a scan, which can be long.
func methodOf(settings ...string) string {
	sum := sha256.New()
	for _, s := range settings {
		fmt.Fprintf(sum, "%d %s\n", len(s), s)
	}
	return hex.EncodeToString(sum.Sum(nil)[:8])
}

// These settings of a policy decide what a scan can find. The list of all plugins is not one of them: it is another one
// with every update. The names of accounts and the targets are none either.
var (
	nessusSettings = []string{"port_range", "safe_checks", "plugins_timeout", "unscanned_closed", "assessment_mode", "discovery_mode", "cgi_path", "network_scanners.syn", "network_scanners.tcp", "network_scanners.udp", "non_simult_ports"}
	nessusOptions  = []string{"Report paranoia", "Thorough tests", "Do not scan fragile devices", "Ping the remote host"}
)

func (n *nessus) readPolicy(x *xmlIn) error {
	sum := sha256.New()
	note := func(what, value string) { fmt.Fprintf(sum, "%s %d %s\n", what, len(value), value) }
	var read func(depth int) error
	read = func(depth int) error {
		name, wanted := "", false
		_, err := x.children(func(e xml.StartElement) error {
			switch what := e.Name.Local; what {
			case "policyName", "FamilyName", "PluginId", "Status":
				s, err := x.text()
				note(what, s)
				return err
			case "name", "fullName":
				err := x.into(&name)
				wanted = slices.Contains(nessusSettings, name) || slices.ContainsFunc(nessusOptions, func(o string) bool { return strings.Contains(name, o) })
				return err
			case "value", "selectedValue":
				if wanted {
					s, err := x.text()
					note(name, s)
					return err
				}
			case "Preferences", "ServerPreferences", "preference", "PluginsPreferences", "item", "FamilySelection", "FamilyItem", "IndividualPluginSelection", "PluginItem":
				if depth < 4 {
					return read(depth + 1)
				}
			}
			return x.skip()
		})
		return err
	}
	err := read(0)
	n.policy = hex.EncodeToString(sum.Sum(nil)[:8])
	return err
}

func (n *nessus) root(x *xmlIn) error {
	n.b.part++
	_, err := x.children(func(e xml.StartElement) error {
		if e.Name.Local == "Policy" {
			return n.readPolicy(x) // often the larger part of the file
		}
		if e.Name.Local != "Report" {
			return x.skip()
		}
		n.task = n.b.short(attr(e, "name"))
		_, err := x.children(func(e xml.StartElement) error {
			if e.Name.Local == "ReportHost" {
				return n.host(x, attr(e, "name"))
			}
			return x.skip()
		})
		return err
	})
	return err
}

func (n *nessus) host(x *xmlIn, asked string) error {
	e, err := n.b.start("nessus")
	if err != nil {
		return err
	}
	tags := map[string]string{}
	seen := &nessusHost{limits: map[string]bool{}}
	_, err = x.children(func(c xml.StartElement) error {
		switch c.Name.Local {
		case "HostProperties":
			return x.entry(func() error {
				_, err := x.children(func(c xml.StartElement) error {
					switch name := attr(c, "name"); name {
					case "host-ip", "host-fqdn", "host-rdns", "hostname", "netbios-name", "operating-system", "operating-system-conf", "host-uuid", "bios-uuid", "mac-address", "local-checks-proto", "HOST_END", "HOST_END_TIMESTAMP", "Credentialed_Scan":
						s, err := x.text()
						tags[name] = s
						return err
					}
					return x.skip()
				})
				return err
			})
		case "ReportItem":
			return x.entry(func() error { return n.item(x, c, e, seen) })
		}
		return x.skip()
	})
	if err != nil {
		return err
	}
	name := cmp.Or(tags["host-fqdn"], tags["hostname"])
	if name == "" && net.ParseIP(asked) == nil {
		name = asked
	}
	system, _, _ := strings.Cut(tags["operating-system"], "\n") // more lines are more guesses
	e.Asset = Asset{
		Kind: "host", Name: cmp.Or(name, tags["netbios-name"], tags["host-rdns"], asked, tags["host-ip"]),
		Address: tags["host-ip"], OS: system, ID: tags["host-uuid"],
	}
	if e.Asset.Address == "" && net.ParseIP(asked) != nil {
		e.Asset.Address = asked
	}
	if seconds, err := strconv.ParseInt(tags["HOST_END_TIMESTAMP"], 10, 64); err == nil && seconds > 0 && seconds < 1<<33 {
		e.Scanned = SaneTime(time.Unix(seconds, 0))
	} else if t, err := time.Parse(time.ANSIC, tags["HOST_END"]); err == nil {
		e.Scanned = SaneTime(t) // the clock of the scanner, without its zone
	} else {
		e.Scanned = when(tags["HOST_END"])
	}
	n.look(e, seen, tags)
	return n.b.place(e)
}

// nessusHost is what the plugins say about the scan of one host, and not about its flaws.
type nessusHost struct {
	info     string // the output of plugin 19506, which runs at the end of each host
	informed bool   // that plugin ran
	silent   bool   // it did not answer
	fragile  bool   // Nessus left it alone
	answered bool
	checks   bool // the patches could be looked at
	noChecks bool
	protos   []string // that signing in worked with
	limits   map[string]bool
	machine  []string
}

// nessusLimits are the plugins that say that an account could sign in and still not see everything.
var nessusLimits = map[string]string{
	"110385": "the account has too few rights",
	"102094": "some commands need more rights",
	"24786":  "the account is no administrator",
	"26917":  "the registry cannot be read",
	"10428":  "the registry cannot be read completely",
	"35705":  "the registry service could not be started",
	"117885": "signing in failed at times",
	"21745":  "the patches could not be checked",
}

// note reads the plugins that report about the scan itself.
func (h *nessusHost) note(b *builder, plugin, output string) {
	switch plugin {
	case "19506": // "Nessus Scan Information"
		h.info, h.informed = output, true
	case "10180": // "Ping the remote host"
		h.silent = h.silent || strings.Contains(output, "considered as dead") || strings.Contains(output, "not scanning")
		h.answered = h.answered || strings.Contains(output, "is up")
	case "11933", "22481": // "Do not scan printers", "Do not scan fragile devices"
		h.fragile = true
	case "110095", "141118", "117887": // no issues, valid credentials, patches can be checked
		h.checks = h.checks || plugin == "117887"
		h.worked(protocols(output)...)
	case "117886":
		h.noChecks = true
	case "104410": // signing in failed, for one protocol
		if len(h.limits) < 20 {
			h.limits[strings.TrimSpace("signing in failed "+strings.Join(protocols(output), ", "))] = true
		}
	case "10863": // certificate
		if _, print, ok := strings.Cut(output, "SHA-1 Fingerprint:"); ok {
			print, _, _ = strings.Cut(print, "\n")
			b.machine(&h.machine, "cert", strings.ReplaceAll(print, " ", ""))
		}
	case "10881": // SSH
		for line := range strings.Lines(output) {
			if what, print, ok := strings.Cut(line, "host key fingerprint"); ok && strings.Contains(what, "SSH") {
				b.machine(&h.machine, "ssh", strings.Trim(print, ": \r\n"))
			}
		}
	}
	if plugin == "21745" {
		h.noChecks = true
	}
	if limit := nessusLimits[plugin]; limit != "" {
		h.limits[limit] = true
	}
}

// worked notes the protocols that signing in worked with.
func (h *nessusHost) worked(protocols ...string) {
	for _, p := range protocols {
		if len(h.protos) < 20 && !slices.Contains(h.protos, p) {
			h.protos = append(h.protos, strings.Clone(p)) // not a piece of the whole output
		}
	}
}

// protocols finds "Protocol : SSH" and "Proto: SSH" in the output of a plugin.
func protocols(output string) (out []string) {
	for line := range strings.Lines(output) {
		for _, key := range []string{"Protocol", "Proto"} {
			if _, value, ok := strings.Cut(line, key); ok {
				if value = strings.TrimSpace(value); strings.HasPrefix(value, ":") {
					if words := strings.Fields(value[1:]); len(words) > 0 && len(out) < 20 {
						out = append(out, strings.ToLower(clip(words[0], 20)))
					}
				}
				break
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// scanLines are the lines of plugin 19506 that say what a scan can find.
var scanLines = []string{"Scan type", "Scan policy used", "Port scanner(s)", "Port range", "Thorough tests", "Experimental tests", "Paranoia level", "Safe checks", "Patch management checks", "Display superseded patches", "CGI scanning", "Web application tests"}

// look says how well Nessus looked at the host. What the file does not say stays unknown.
func (n *nessus) look(e *entry, h *nessusHost, tags map[string]string) {
	info := map[string]string{}
	for line := range strings.Lines(h.info) {
		if key, value, ok := strings.Cut(line, ":"); ok {
			info[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	l := &e.Look
	e.Version, l.Feed = info["Nessus version"], n.b.short(info["Plugin feed version"])

	tag, checks := tags["Credentialed_Scan"], info["Credentialed checks"]
	says := func(s string) bool { return s == "true" || strings.HasPrefix(s, "yes") }
	signedIn := says(cmp.Or(tag, checks)) && says(cmp.Or(checks, tag))
	if !signedIn {
		e.NoSignIn = "Nessus did not sign in to this host"
	}
	if l.RightsKnown = tag != "" || checks != ""; signedIn {
		if h.checks || !h.noChecks {
			l.Rights = append(l.Rights, "local checks")
		}
		if _, way, ok := strings.Cut(checks, " via "); ok {
			h.worked(strings.ToLower(clip(way, 20)))
		}
		for _, p := range append(h.protos, strings.FieldsFunc(clip(strings.ToLower(tags["local-checks-proto"]), 100), func(r rune) bool { return r == ',' || r == ' ' })...) {
			if p != "" && len(l.Rights) < 20 {
				l.Rights = append(l.Rights, n.b.short(p))
			}
		}
		slices.Sort(l.Rights)
		l.Rights = slices.Compact(l.Rights)
		l.Limited = n.b.short(strings.Join(slices.Sorted(maps.Keys(h.limits)), ", "))
	}

	ended := tags["HOST_END"] != "" || tags["HOST_END_TIMESTAMP"] != ""
	agent := strings.Contains(info["Scan type"], "Agent")
	switch {
	case h.silent:
		l.Host = "silent"
	case h.answered || signedIn || agent || tags["mac-address"] != "" || len(e.Findings) > 0:
		l.Host = "answered"
	}
	switch {
	case !ended:
		l.Finished, e.Partial = "no", "The scan of this host did not finish"
	case h.silent:
		e.Partial = "Nessus did not scan this host, because it did not answer"
	case h.fragile:
		l.Finished, e.Partial = "no", "Nessus did not scan this host, because it takes it for a fragile device"
	case !h.informed:
		e.Partial = "The file does not say that the scan of this host was completed: plugin 19506 is missing. Export the scan without a filter"
	default:
		l.Finished = "yes"
	}

	for mac := range strings.FieldsSeq(tags["mac-address"]) {
		n.b.machine(&h.machine, "mac", mac)
	}
	n.b.machine(&h.machine, "bios", tags["bios-uuid"])
	n.b.machine(&h.machine, "agent", tags["host-uuid"])
	n.b.machine(&h.machine, "name", tags["hostname"])
	n.b.machine(&h.machine, "name", tags["netbios-name"])
	if sure, err := strconv.Atoi(tags["operating-system-conf"]); err != nil || sure >= 70 {
		n.b.machine(&h.machine, "os", systemFamily(tags["operating-system"]))
	}
	slices.Sort(h.machine)
	l.Machine = h.machine

	settings := []string{n.policy}
	for _, key := range scanLines {
		value := info[key]
		if key == "Display superseded patches" {
			value, _, _ = strings.Cut(value, " ") // whether its plugin ran is no setting
		}
		settings = append(settings, value)
	}
	if n.task != "" && h.informed {
		e.Method = n.b.short("task " + clip(strings.ReplaceAll(n.task, ";", ","), 200) + "; " + methodOf(settings...))
	}
}

// machine notes something that tells one machine from another, unless many machines have the same.
func (b *builder) machine(list *[]string, kind, value string) {
	value = strings.ToLower(b.short(value))
	switch kind {
	case "mac":
		value = strings.ReplaceAll(value, "-", ":")
		// Those of containers come from their address, and those of virtual routers move from one device to another.
		for _, shared := range []string{"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "02:42:", "00:00:5e:00:0", "00:00:0c:07:ac:"} {
			if strings.HasPrefix(value, shared) {
				return
			}
		}
	case "bios":
		if value == "03000200-0400-0500-0006-000700080009" || strings.Trim(value, "0-") == "" || strings.Trim(value, "f-") == "" {
			return
		}
	}
	if value == "" || len(*list) >= 50 {
		return
	}
	if value = b.short(kind + ":" + value); !slices.Contains(*list, value) {
		*list = append(*list, value)
	}
}

// systemFamily is "windows" or "linux" and so on, which no update changes. Empty when the text names none or several.
func systemFamily(system string) string {
	system = strings.ToLower(system)
	found := ""
	for _, f := range []struct {
		name  string
		words []string
	}{
		{"windows", []string{"windows"}},
		{"linux", []string{"linux", "ubuntu", "debian", "centos", "fedora", "suse"}},
		{"macos", []string{"mac os", "macos"}},
		{"bsd", []string{"freebsd", "openbsd", "netbsd"}},
		{"esxi", []string{"esxi", "vmware esx"}},
		{"cisco", []string{"cisco"}},
		{"solaris", []string{"solaris", "sunos"}},
		{"aix", []string{"aix"}},
	} {
		if slices.ContainsFunc(f.words, func(w string) bool { return strings.Contains(system, w) }) {
			if found != "" {
				return ""
			}
			found = f.name
		}
	}
	return found
}

func (n *nessus) item(x *xmlIn, c xml.StartElement, e *entry, seen *nessusHost) error {
	severity, plugin, port := attr(c, "severity"), attr(c, "pluginID"), attr(c, "port")
	seen.answered = seen.answered || port != "" && port != "0"
	e.Look.port(port, attr(c, "protocol")) // also of what is only an information, such as an open port
	var ids, links, products []string
	var v2, v3, v4, output, description, synopsis, published, risk string
	_, err := x.children(func(c xml.StartElement) (err error) {
		var s string
		switch c.Name.Local {
		case "cve":
			if err = x.into(&s); err == nil && cveID(s) != "" {
				ids = append(ids, cveID(s))
			}
		case "see_also":
			if err = x.into(&s); err == nil {
				links = some(links, strings.FieldsSeq(s))
			}
		case "cpe":
			if err = x.into(&s); err == nil {
				products = some(products, strings.FieldsSeq(s))
			}
		case "cvss_base_score":
			err = x.into(&v2)
		case "cvss3_base_score":
			err = x.into(&v3)
		case "cvss4_base_score":
			err = x.into(&v4)
		case "plugin_output":
			err = x.into(&output)
		case "description":
			err = x.into(&description)
		case "synopsis":
			err = x.into(&synopsis)
		case "risk_factor":
			err = x.into(&risk)
		case "vuln_publication_date":
			err = x.into(&published)
		default:
			err = x.skip()
		}
		return err
	})
	if err != nil {
		return err
	}
	seen.note(n.b, plugin, output)
	if plugin == "19506" {
		return nil // of an old Nessus, where the lowest severity is 1
	}
	if severity == "0" {
		if level(risk) != "" && !strings.EqualFold(risk, "none") {
			n.b.ignored(e, ids, ByCheck+plugin) // somebody made a flaw an information: the plugin itself still names its risk
		}
		return nil
	}
	if len(ids) == 0 {
		e.skip(byCheck(plugin))
		at := port
		if at == "0" {
			at = ""
		} else if at != "" {
			at += "/" + attr(c, "protocol")
		}
		rank := level(risk)
		if i, err := strconv.Atoi(severity); err == nil && i > 0 && i < len(ranks) {
			rank = ranks[i]
		}
		n.b.other(e, Other{plugin, attr(c, "pluginName"), rank, at})
		return nil
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	f := Finding{Check: cmp.Or(n.b.short(plugin), NoCheck), Title: attr(c, "pluginName"), Description: lines(cmp.Or(description, synopsis)), Published: when(published)}
	f.Links, f.Cut = n.b.links(links)
	if i, err := strconv.Atoi(severity); err == nil && i > 0 && i < len(ranks) {
		f.Severity = ranks[i]
	} else {
		f.Severity = level(risk)
	}
	for _, base := range []string{v4, v3, v2} {
		if s, err := strconv.ParseFloat(base, 64); err == nil && score(s) != nil {
			f.Score = score(s)
			break
		}
	}
	if port == "0" {
		port = ""
	}
	if port != "" {
		port += "/" + attr(c, "protocol")
	}
	family := attr(c, "pluginFamily") // the names alone do not tell: the release of an RPM can have an underscore too
	packages := installedIn(output, strings.HasPrefix(family, "Debian ") || strings.HasPrefix(family, "Ubuntu "))
	if len(packages) == 0 {
		packages = []installed{{}}
	}
	product := ""
	for _, p := range products {
		if name, _ := cpe(p); name != "" && product != "" && name != product {
			product = "" // several, and nothing says which one it is
			break
		} else {
			product = cmp.Or(product, name)
		}
	}
	for _, id := range ids {
		f.CVE = id
		for _, p := range packages {
			f.Package, f.Installed, f.Fixed = cmp.Or(p.name, product), p.version, p.fixed
			f.Where = strings.TrimSpace(port + " " + p.where)
			if err := n.b.add(e, f); err != nil {
				return err
			}
		}
	}
	return nil
}

// some adds the first items to a list. Nobody needs more than a few of them.
func some(list []string, more iter.Seq[string]) []string {
	for item := range more {
		if len(list) == 1000 {
			break
		}
		if item != "" {
			list = append(list, strings.Clone(item))
		}
	}
	return list
}
