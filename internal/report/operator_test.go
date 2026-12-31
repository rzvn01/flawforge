package report

import (
	"fmt"
	"strings"
	"testing"
)

const (
	digestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func operatorItemOf(server, repository, tag, digest string) string {
	return fmt.Sprintf(`{"kind":"VulnerabilityReport","metadata":{"name":"r","namespace":"n"},"report":{"artifact":{"repository":%q,"tag":%q,"digest":%q},"registry":{"server":%q},"vulnerabilities":[{"vulnerabilityID":"CVE-2026-1","resource":"p","severity":"HIGH"}]}}`, repository, tag, digest, server)
}

// What the operator writes for images that are named with their digest, as it was seen in a cluster.
func TestNamesFromTheOperator(t *testing.T) {
	const hub = "index.docker.io"
	for _, c := range []struct{ server, repository, tag, name, or string }{ // of 0.25 to 0.37, whose code is the same
		{hub, "library/nginx", "1.16.1", "nginx:1.16.1", ""},
		{hub, "library/nginx", "nginx:1.16.1", "nginx:1.16.1", ""},
		{hub, "library/nginx", "docker.io/library/nginx:1.16.1", "nginx:1.16.1", ""},
		{hub, "library/nginx", "docker.io/nginx:latest", "nginx:latest", ""},
		{hub, "library/redis", "redis", "redis@" + digestA, "redis:redis"},
		{hub, "library/redis", "docker.io/library/redis", "redis@" + digestA, ""},
		{hub, "library/redis", "redis:redis", "redis:redis", ""},
		{hub, "library/redis", "", "redis@" + digestA, ""},
		{hub, "bitnami/redis", "bitnami/redis", "bitnami/redis@" + digestA, ""},
		{hub, "bitnami/redis", "docker.io/bitnami/redis:7", "bitnami/redis:7", ""},
		{hub, "bitnami/redis", "redis", "bitnami/redis:redis", ""},
		{"gcr.io", "x/y", "1", "gcr.io/x/y:1", ""},
		{"gcr.io", "x/y", "", "gcr.io/x/y@" + digestA, ""},
		{"registry:5000", "a/b", "b", "registry:5000/a/b:b", ""},
	} {
		list, err := parse(operatorItemOf(c.server, c.repository, c.tag, digestA))
		if err != nil {
			t.Fatal(err)
		}
		if a := list[0].Asset; a.Name != c.name || a.Or != c.or || a.ID != digestA {
			t.Errorf("%s %q: %+v", c.repository, c.tag, a)
		}
	}
}

// Before 0.25, an image with a digest has no tag at all, and before 0.16 one with a tag has no digest.
func TestNamesFromEarlierOperators(t *testing.T) {
	for _, c := range []struct{ repository, tag, digest, name string }{
		{"library/nginx", "", digestA, "nginx@" + digestA},
		{"library/nginx", "1.16.1", "", "nginx:1.16.1"},
		{"library/redis", "redis", "", "redis:redis"},
	} {
		list, err := parse(operatorItemOf("index.docker.io", c.repository, c.tag, c.digest))
		if err != nil {
			t.Fatal(err)
		}
		if a := list[0].Asset; a.Name != c.name || a.Or != "" || a.ID != c.digest {
			t.Errorf("%+v: %+v", c, a)
		}
	}
}

// Another report of the same build tells whether "redis" was a tag.
func TestATagLikeTheName(t *testing.T) {
	names := func(items ...string) (out []string) {
		list, err := parse(`{"kind":"List","items":[` + strings.Join(items, ",") + `]}`)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range list {
			out = append(out, x.Asset.Name)
		}
		return
	}
	one := func(tag, digest string) string {
		return operatorItemOf("index.docker.io", "library/redis", tag, digest)
	}
	if got := fmt.Sprint(names(one("redis", digestA), one("redis", digestB))); got != "[redis@"+digestA+" redis@"+digestB+"]" {
		t.Error(got)
	}
	if got := fmt.Sprint(names(one("redis", digestA), one("redis:redis", digestA), one("redis", digestB))); got != "[redis:redis redis:redis redis@"+digestB+"]" {
		t.Error(got)
	}
}

func TestMisnamed(t *testing.T) {
	for name, want := range map[string]string{
		"nginx:nginx:1.16.1": "nginx 1.16.1 true true", "nginx:docker.io/library/nginx:1.16.1": "nginx 1.16.1 true true", "bitnami/redis:bitnami/redis:7": "bitnami/redis 7 true true",
		"redis:redis": "redis  false true", "redis:docker.io/library/redis:latest": "redis latest false true", "nginx:nginx:latest": "nginx latest true true",
		"nginx:1.16.1": "  false false", "registry:5000/a/b:1": "  false false", "redis@" + digestA: "  false false", "": "  false false", ":": "  false false", "a:": "  false false", "bitnami/redis:redis": "  false false",
	} {
		repo, tag, sure, ok := Misnamed(name)
		if got := fmt.Sprint(repo, " ", tag, " ", sure, " ", ok); got != want {
			t.Errorf("%s: %s", name, got)
		}
	}
}

// A cluster scan of Trivy itself and Grype have the whole name.
func TestNamesByDigestElsewhere(t *testing.T) {
	for in, want := range map[string]string{
		"docker.io/library/nginx:1.16.1@" + digestA: "nginx:1.16.1", "redis@" + digestA: "redis@" + digestA, "index.docker.io/library/redis@" + digestA: "redis@" + digestA,
	} {
		for what, file := range map[string]string{
			"trivy k8s": `{"ClusterName":"c","Resources":[{"Namespace":"n","Kind":"Deployment","Name":"d","Metadata":[{"ImageID":"sha256:c","RepoDigests":["nginx@` + digestA + `","redis@` + digestA + `"]}],"Results":[{"Target":"` + in + ` (debian 12)","Class":"os-pkgs","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-1","PkgName":"p"}]}]}]}`,
			"grype":     `{"matches":[],"source":{"type":"image","target":{"userInput":"` + in + `","imageID":"sha256:c","tags":[],"repoDigests":["index.docker.io/library/redis@` + digestA + `"]}},"descriptor":{"name":"grype","version":"1"}}`,
		} {
			list, err := parse(file)
			if err != nil {
				t.Fatal(what, err)
			}
			if a := list[0].Asset; a.Name != want || a.ID != digestA {
				t.Errorf("%s, %s: %+v", what, in, a)
			}
		}
	}
}
