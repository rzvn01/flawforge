package report

import (
	"fmt"
	"strings"
	"testing"
)

func TestPackages(t *testing.T) {
	read := func(text string) *Packages {
		t.Helper()
		list, err := Parse(strings.NewReader(text), 1<<20)
		if err != nil || len(list) != 1 {
			t.Fatal(err, len(list))
		}
		return list[0].Packages
	}
	trivy := `{"SchemaVersion":2,"ArtifactName":"web:1","ArtifactType":"container_image","Results":[
		{"Target":"t","Class":"os-pkgs","Type":"debian","Packages":[{"Name":"openssl","Version":"3.0.1","Release":"2","Epoch":1},{"Name":"curl","Version":"8"}],"Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","PkgName":"openssl","InstalledVersion":"1:3.0.1-2","Severity":"LOW"}]},
		{"Target":"app/package-lock.json","Class":"lang-pkgs","Type":"npm"%s}]}`
	p := read(fmt.Sprintf(trivy, `,"Packages":[{"Name":"lodash","Version":"4"}]`))
	if p.Worth != Complete || fmt.Sprint(p.Kinds) != "[debian npm app/package-lock.json]" || !p.Has("openssl", "1:3.0.1-2") || !p.Has("curl", "7, 8") || p.Has("curl", "7") || p.Has("curl", "") {
		t.Errorf("%+v", p)
	}
	if !p.Lacks("bash", []string{"debian"}) || p.Lacks("curl", nil) || p.Lacks("bash", []string{"debian", "gobinary"}) || p.Lacks("", nil) {
		t.Error("what is gone")
	}
	if p = read(fmt.Sprintf(trivy, "")); p.Worth == Complete || p.Lacks("bash", nil) || !p.Has("curl", "8") {
		t.Errorf("one kind is not listed: %+v", p)
	}
	// Some tools write only the packages with a finding, and the file does not say so.
	for tool, worth := range map[string]Worth{"trivy": Complete, "grype": Unknown, "osv-scanner": Unknown, "": Unknown} {
		p = read(fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"tools":[{"name":"%s","version":"1"}],"component":{"type":"container","name":"web:1"}},"components":[{"type":"library","name":"curl","version":"8","purl":"pkg:deb/debian/curl@8","bom-ref":"a"}],"vulnerabilities":[{"id":"CVE-2026-0001","affects":[{"ref":"a"}]}]}`, tool))
		if p.Worth != worth || p.Lacks("bash", []string{"deb"}) != (worth == Complete) || p.Lacks("bash", nil) || !p.Has("curl", "8") || fmt.Sprint(p.Kinds) != "[deb]" {
			t.Errorf("%s: %+v", tool, p)
		}
	}
	kernel := &Packages{Worth: Complete, All: true, Except: []string{"kernel"}}
	if kernel.Lacks("kernel-core", nil) || !kernel.Lacks("curl", nil) || (*Packages)(nil).Lacks("curl", nil) || (*Packages)(nil).Has("curl", "8") {
		t.Error("exceptions")
	}
	// Two lists are worth as much as the weaker one.
	kernel.Add("curl", "8")
	all := kernel.with(&Packages{Worth: Affected, Versions: map[string][]string{"curl": {"9"}}}, &joined{})
	if all.Worth != Unknown || !all.Has("curl", "9") || !all.Has("curl", "8") || len(kernel.Of("curl")) != 1 || (*Packages)(nil).with(nil, &joined{}) != nil || kernel.with(nil, &joined{}).Worth != Unknown {
		t.Errorf("%+v", all)
	}
	// One that does not fit into the memory proves nothing about what is missing.
	var many strings.Builder
	for i := range mostListed + 2 {
		fmt.Fprintf(&many, `,{"Name":"p%d","Version":"1"}`, i)
	}
	list, err := Parse(strings.NewReader(fmt.Sprintf(trivy, `,"Packages":[{"Name":"lodash","Version":"4"}`+many.String()+`]`)), 16<<20)
	if err != nil || list[0].Packages.Worth == Complete {
		t.Error(err, "a list without an end")
	}
}

// Only a few short fields of a package count. What else is in its entry, such as a long list of files, must not matter.
func TestTrivyBigPackage(t *testing.T) {
	files := `"InstalledFiles":["` + strings.Repeat(`/usr/src/linux-headers-6.1/include/linux/a.h","`, 45_000) + `"]`
	if int64(len(files)) < 2*mostValue {
		t.Fatal("too small to prove anything:", len(files))
	}
	for what, big := range map[string]string{
		"files last":  `"Name":"linux-headers","Version":"6.1","Release":"3","Epoch":2,"FilePath":"srv/a",` + files,
		"files first": files + `,"FilePath":"srv/a","Epoch":2,"Release":"3","Version":"6.1","Name":"linux-headers"`,
	} {
		for class, kinds := range map[string]string{"os-pkgs": "[debian]", "lang-pkgs": "[debian srv]"} {
			list, err := Parse(strings.NewReader(`{"SchemaVersion":2,"ArtifactName":"web:1","ArtifactType":"container_image","Results":[{"Target":"t","Class":"`+class+`","Type":"debian","Packages":[{`+big+`},{"Name":"curl","Version":"8","FilePath":"srv/b"}],"Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","PkgName":"linux-headers","InstalledVersion":"2:6.1-3","Severity":"LOW"}]}]}`), 16<<20)
			if err != nil || len(list) != 1 || len(list[0].Findings) != 1 {
				t.Errorf("%s, %s: %d %v", what, class, len(list), err)
				continue
			}
			if p := list[0].Packages; p.Worth != Complete || fmt.Sprint(p.Versions["linux-headers"]) != "[2:6.1-3]" || !p.Has("curl", "8") || fmt.Sprint(p.Kinds) != kinds {
				t.Errorf("%s, %s: %+v", what, class, p)
			}
		}
	}
}

func TestTwoLooks(t *testing.T) {
	a := Look{Host: "answered", Finished: "yes", Rights: []string{"smb", "ssh"}, RightsKnown: true, Machine: []string{"mac:1"}, Feed: "2", Ports: []string{"443/tcp"}}
	b := Look{Host: "answered", Finished: "yes", Rights: []string{"ssh"}, RightsKnown: true, Limited: "less", Machine: []string{"mac:1", "os:linux"}, Feed: "1", Ports: []string{"22/tcp", "443/tcp"}}
	both := Report{Look: a}
	both.Unite(&Report{Look: b})
	if got := fmt.Sprintf("%+v", both.Look); got != "{Host:answered Finished:yes Rights:[ssh] RightsKnown:true Limited:less Machine:[mac:1 os:linux] Feed:1 Ports:[22/tcp 443/tcp]}" {
		t.Error(got)
	}
	if got := a.with(Look{}); got.Host != "" || got.Finished != "" || got.RightsKnown || got.Rights != nil || got.Feed != "" {
		t.Errorf("%+v", got)
	}
	if got := a.with(Look{Host: "silent", Finished: "no"}); got.Host != "silent" || got.Finished != "no" {
		t.Errorf("%+v", got)
	}
}

func TestCutVersions(t *testing.T) {
	long := strings.Repeat("1.", 200) + "34"
	if got := Fit(long, 120); len(got) > 120 || !WasCut(got) || WasCut("1.2.34") || Fit("1.2.34", 6) != "1.2.34" {
		t.Error(got)
	}
	if got := Fit("1.1.1n, 3.0.2, 3.1.4", 18); got != "1.1.1n, 3.0.2, …" {
		t.Error(got)
	}
	for i := range 40 {
		if got := Fit("ä1é2ö3ü4", i); len(got) > max(i, len(Cut)) || strings.ContainsRune(got, '�') {
			t.Errorf("%d %q", i, got)
		}
	}
	text := fmt.Sprintf(`{"SchemaVersion":2,"ArtifactName":"web:1","ArtifactType":"container_image","Results":[{"Target":"t","Class":"os-pkgs","Type":"debian","Packages":[{"Name":"openssl","Version":%q}],"Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","PkgName":"openssl","InstalledVersion":%q,"FixedVersion":%q,"Severity":"LOW"}]}]}`, long, long, long)
	list, err := Parse(strings.NewReader(text), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if f, p := list[0].Findings[0], list[0].Packages; !WasCut(f.Installed) || !WasCut(f.Fixed) || p.Worth == Complete || len(p.Versions) != 0 {
		t.Errorf("%+v %+v", f, p)
	}
}
