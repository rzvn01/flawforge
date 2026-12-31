package report

import (
	"fmt"
	"strings"
	"testing"
)

// A scanner can be told to leave out more findings than a report keeps. What the others hide may still be there, so
// such a report does not count as complete.
func TestMoreLeftOutThanAReportKeeps(t *testing.T) {
	each := func(n int, one func(cve string) string) string {
		var b strings.Builder
		for i := range n {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString(one(fmt.Sprintf("CVE-2020-%d", 100000+i)))
		}
		return b.String()
	}
	files := map[string]func(n int) string{
		"grype": func(n int) string {
			return `{"matches":[],"ignoredMatches":[` + each(n, func(cve string) string {
				return `{"vulnerability":{"id":"` + cve + `","severity":"High"},"artifact":{"name":"curl","version":"1","type":"deb"}}`
			}) + `],"source":{"type":"image","target":{"userInput":"web:1","imageID":"sha256:aa","architecture":"amd64"}},"distro":{"name":"debian","version":"12"},"descriptor":{"name":"grype","version":"0.1","configuration":{}}}`
		},
		"grype, the list after the matches": func(n int) string {
			return `{"source":{"type":"image","target":{"userInput":"web:1","imageID":"sha256:aa","architecture":"amd64"}},"distro":{"name":"debian","version":"12"},"descriptor":{"name":"grype","version":"0.1","configuration":{}},"matches":[],"ignoredMatches":[` + each(n, func(cve string) string {
				return `{"vulnerability":{"id":"` + cve + `","severity":"High"},"artifact":{"name":"curl","version":"1","type":"deb"}}`
			}) + `]}`
		},
		"trivy": func(n int) string {
			return `{"SchemaVersion":2,"ArtifactName":"web:1","ArtifactType":"container_image","Metadata":{"OS":{"Family":"debian","Name":"12"},"ImageID":"sha256:aa","ImageConfig":{"architecture":"amd64"}},"Results":[{"Target":"t","Class":"os-pkgs","Type":"debian","Packages":[{"Name":"curl","Version":"1"}],"ExperimentalModifiedFindings":[` + each(n, func(cve string) string {
				return `{"Type":"vulnerability","Status":"ignored","Source":".trivyignore","Finding":{"VulnerabilityID":"` + cve + `","PkgName":"curl","InstalledVersion":"1","Severity":"HIGH"}}`
			}) + `],"Vulnerabilities":[]}]}`
		},
		"cyclonedx": func(n int) string {
			return `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"tools":[{"name":"trivy","version":"1"}],"component":{"type":"application","name":"shop"}},"components":[{"type":"library","name":"curl","version":"1","purl":"pkg:deb/debian/curl@1","bom-ref":"a"}],"vulnerabilities":[{"id":"CVE-2019-0001","ratings":[{"severity":"high"}],"affects":[{"ref":"a"}]},` + each(n, func(cve string) string {
				return `{"id":"` + cve + `","analysis":{"state":"not_affected"},"affects":[{"ref":"a"}]}`
			}) + `]}`
		},
	}
	for name, file := range files {
		for _, c := range []struct {
			n   int
			cut bool
		}{{mostListed, false}, {mostListed + 1, true}} {
			list, err := parse(file(c.n))
			if err != nil || len(list) != 1 {
				t.Fatal(name, c.n, err, len(list))
			}
			r := &list[0]
			if len(r.Ignored) != mostListed {
				t.Error(name, c.n, "keeps", len(r.Ignored))
			}
			if cut := strings.Contains(r.Partial, "leave out"); cut != c.cut {
				t.Errorf("%s with %d left out: partial is %q", name, c.n, r.Partial)
			}
		}
	}
}
