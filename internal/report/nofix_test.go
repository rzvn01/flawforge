package report

import "testing"

// Each scanner has words of its own for a flaw without a fix. One that has a fixed version gives no reason.
func TestWhyThereIsNoFix(t *testing.T) {
	trivy := func(fields string) string {
		return `{"SchemaVersion":2,"ArtifactName":"web:1","ArtifactType":"container_image","Metadata":{"ImageID":"sha256:1"},"Results":[{"Target":"web:1 (debian 12)","Class":"os-pkgs","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-1000","PkgName":"tar","InstalledVersion":"1","Severity":"LOW",` + fields + `}]}]}`
	}
	grype := func(fix string) string {
		return `{"matches":[{"vulnerability":{"id":"CVE-2026-1000","severity":"Low","fix":` + fix + `},"artifact":{"name":"tar","version":"1","type":"deb"}}],"source":{"type":"image","target":{"userInput":"web:1","imageID":"sha256:1"}},"descriptor":{"name":"grype","version":"0.104.0"}}`
	}
	for _, x := range []struct{ name, text, want string }{
		{"Trivy", trivy(`"Status":"will_not_fix"`), "will-not-fix"},
		{"Trivy", trivy(`"Status":"fix_deferred"`), "deferred"},
		{"Trivy", trivy(`"Status":"end_of_life"`), "end-of-support"},
		{"Trivy", trivy(`"Status":"affected"`), "not-yet"},
		{"Trivy", trivy(`"Status":"under_investigation"`), "under-investigation"},
		{"Trivy", trivy(`"Status":"something new"`), ""},
		{"Trivy", trivy(`"Status":"fixed","FixedVersion":"2"`), ""},
		{"Grype", grype(`{"versions":[],"state":"wont-fix"}`), "will-not-fix"},
		{"Grype", grype(`{"versions":[],"state":"not-fixed"}`), "not-yet"},
		{"Grype", grype(`{"versions":[],"state":"unknown"}`), ""},
		{"Grype", grype(`{"versions":["2"],"state":"fixed"}`), ""},
	} {
		list, err := parse(x.text)
		if err != nil || len(list) != 1 || len(list[0].Findings) != 1 {
			t.Fatalf("%s: %v %+v", x.name, err, list)
		}
		if got := list[0].Findings[0].NoFix; got != x.want {
			t.Errorf("%s: %q, expected %q in %s", x.name, got, x.want, x.text)
		}
	}
	if worse("not-yet", "will-not-fix") != "will-not-fix" || worse("deferred", "") != "deferred" {
		t.Error("the reason that leaves less hope counts")
	}
}
