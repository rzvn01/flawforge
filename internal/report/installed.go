package report

import (
	"cmp"
	"strings"
)

const mostInstalled = 200 // packages of one result

// installed is a package as a plugin of Greenbone or Nessus writes it into its output.
type installed struct{ name, version, fixed, where string }

// installedIn finds the lines both scanners use for versions, such as "Fixed version: 1.2". An output can list several packages.
// Nessus has the same two lines, "Remote package installed" and "Should be", for a package of Debian and for an RPM: debian says which one it is.
func installedIn(output string, debian bool) []installed {
	var list []installed
	var now installed
	set := func(field *string, value string) {
		if *field != "" && now.version+now.fixed != "" { // the next package begins
			if len(list) < mostInstalled {
				list = append(list, now)
			}
			now = installed{}
		}
		*field = value
	}
	for line := range strings.Lines(output) {
		key, value, ok := strings.Cut(line, ":")
		if !ok || len(key) > 60 {
			continue
		}
		key, value = strings.ToLower(strings.Trim(key, " \t-*")), strings.TrimSpace(value)
		if value == "" {
			continue
		}
		switch key {
		case "vulnerable package":
			set(&now.name, value)
		case "installed version":
			version := strings.TrimPrefix(value, now.name+"-")
			set(&now.version, version)
		case "fixed version":
			if v := strings.ToLower(value); v == "none" || v == "n/a" {
				continue
			}
			set(&now.fixed, strings.TrimPrefix(strings.TrimLeft(value, "<>= "), cmp.Or(now.name, "\n")+"-"))
		case "remote package installed", "installed package":
			if name, version := full(debian || key == "installed package", value); name != "" {
				set(&now.name, name)
				now.version = version
			}
		case "should be", "fixed package": // only about the package before it
			if name, version := full(debian || key == "fixed package", value); name != "" && name == now.name {
				now.fixed = version
			}
		case "path / port", "path", "url":
			set(&now.where, value)
		}
	}
	if now.name+now.version+now.fixed != "" && len(list) < mostInstalled {
		list = append(list, now)
	}
	return list
}

// full splits name_version of Debian, or name-version-release of Red Hat. What does not look like it gives nothing.
func full(debian bool, s string) (name, version string) {
	i := strings.IndexByte(s, '_')
	if !debian {
		if i = strings.LastIndexByte(s, '-'); i > 0 {
			i = strings.LastIndexByte(s[:i], '-')
		}
	}
	if i <= 0 || i+1 == len(s) || s[i+1] < '0' || s[i+1] > '9' || strings.ContainsAny(s, " \t") {
		return "", ""
	}
	return s[:i], s[i+1:]
}

// cpe returns the product of a CPE, and its version when the CPE has one. Operating systems do not count.
func cpe(s string) (name, version string) {
	s = strings.TrimSpace(s)
	inDistribution := strings.HasPrefix(s, "p-cpe:")
	s = strings.TrimPrefix(s, "p-")
	s = strings.TrimPrefix(strings.TrimPrefix(s, "cpe:2.3:"), "cpe:/")
	parts := strings.Split(s, ":")
	if parts[0] != "a" || len(parts) < 3 {
		return "", ""
	}
	if inDistribution { // the product is the distribution, and the package takes the place of the version
		if len(parts) < 4 {
			return "", ""
		}
		return parts[3], ""
	}
	if len(parts) > 3 && parts[3] != "*" && parts[3] != "-" {
		version = parts[3]
	}
	return parts[2], version
}
