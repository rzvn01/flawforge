package connect

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The two examples are of the test suite that AWS publishes for Signature Version 4.
func TestInspectorSignature(t *testing.T) {
	at := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	for method, want := range map[string]string{"GET": "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31", "POST": "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"} {
		r, err := http.NewRequest(method, "https://example.amazonaws.com/", nil)
		ok(t, err)
		ok(t, signAWS(r, "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "us-east-1", "service", at))
		if got := r.Header.Get("Authorization"); got != "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature="+want {
			t.Error(method, got)
		}
	}
}

// cloud plays ListFindings of Inspector2, after the public API reference: nobody has tried it on AWS.
type cloud struct {
	*httptest.Server
	list []object
	bad  *trouble
}

func newCloud(t *testing.T) *cloud {
	c := &cloud{}
	c.Server = httptest.NewTLSServer(c)
	t.Cleanup(c.Close)
	return c
}

func (c *cloud) add(resource, state, cve, pkg, version string) {
	details := object{"awsEc2Instance": object{"platform": "UBUNTU_22_04", "ipV4Addresses": []string{"10.0.0.1"}}}
	kind := "AWS_EC2_INSTANCE"
	if strings.HasPrefix(resource, "arn:") {
		kind = "AWS_ECR_CONTAINER_IMAGE"
		details = object{"awsEcrContainerImage": object{"repositoryName": "shop", "registry": "123456789012", "imageHash": "sha256:aaaa", "imageTags": []string{"1.0"}, "architecture": "AMD64", "pushedAt": 1.7e9}}
	}
	c.list = append(c.list, object{"findingArn": "arn:finding/" + strconv.Itoa(len(c.list)), "type": "PACKAGE_VULNERABILITY", "status": state, "severity": "HIGH", "inspectorScore": 8.1, "updatedAt": 1.7e9, "title": cve + " - " + pkg,
		"resources":                   []object{{"id": resource, "type": kind, "tags": object{"Name": "web"}, "details": details}},
		"packageVulnerabilityDetails": object{"vulnerabilityId": cve, "sourceUrl": "https://example.org/a", "vulnerablePackages": []object{{"name": pkg, "version": version, "release": "2", "epoch": 1, "fixedInVersion": "0:9.0"}}}})
}

func (c *cloud) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if c.bad.meets(w, r) {
		return
	}
	body, _ := io.ReadAll(r.Body)
	// The signature is made again from what has arrived.
	again, _ := http.NewRequest(r.Method, "https://"+r.Host+r.URL.RequestURI(), strings.NewReader(string(body)))
	again.Header.Set("Content-Type", r.Header.Get("Content-Type"))
	at, _ := time.Parse("20060102T150405Z", r.Header.Get("X-Amz-Date"))
	signAWS(again, "AKIDTEST", "secret-of-the-test", "eu-central-1", "inspector2", at)
	if again.Header.Get("Authorization") != r.Header.Get("Authorization") {
		w.WriteHeader(403)
		io.WriteString(w, `{"__type":"InvalidSignatureException","message":"INNER"}`)
		return
	}
	var ask struct {
		NextToken      string
		FilterCriteria map[string][]struct{ Comparison, Value string }
	}
	if r.Method != "POST" || r.URL.Path != "/findings/list" || json.Unmarshal(body, &ask) != nil {
		w.WriteHeader(404)
		return
	}
	var list []object
	for _, f := range c.list {
		if x := ask.FilterCriteria["resourceId"]; x == nil || f["resources"].([]object)[0]["id"] == x[0].Value {
			list = append(list, f)
		}
	}
	// One on a page.
	from, _ := strconv.Atoi(ask.NextToken)
	page := object{"findings": append([]object{}, list[min(from, len(list)):min(from+1, len(list))]...)}
	if from+1 < len(list) {
		page["nextToken"] = strconv.Itoa(from + 1)
	}
	json.NewEncoder(w).Encode(page)
}

func TestInspectorReads(t *testing.T) {
	c := newCloud(t)
	const image = "arn:aws:ecr:eu-central-1:123456789012:repository/shop/sha256:aaaa"
	c.add("i-0aaa", "ACTIVE", "CVE-2026-0001", "openssl", "1.0")
	c.add("i-0aaa", "SUPPRESSED", "CVE-2026-0002", "curl", "1.0")
	c.add("i-0aaa", "CLOSED", "CVE-2026-0003", "zlib", "1.0")
	c.add("i-0bbb", "CLOSED", "CVE-2026-0004", "zlib", "1.0")
	c.add(image, "ACTIVE", "CVE-2026-0005", "bash", "5.0")
	more := map[string]any{"region": "eu-central-1"}
	x := opened(t, inspectorKind, c.Server, "AKIDTEST", "secret-of-the-test", more)
	r := newRounds(inspectorKind, x)
	_, err := r.round(t)
	ok(t, err)
	got := map[string]string{}
	for id, a := range r.last {
		got[a.Asset.Kind+" "+a.Asset.Name] = r.cves(id)
		if a.Asset.Name == "i-0aaa" {
			f := a.Findings[0]
			if f.Installed != "1:1.0-2" || f.Fixed != "9.0" || a.Asset.Address != "" {
				t.Errorf("%+v %+v", f, a.Asset)
			}
		}
	}
	want := map[string]string{"host i-0aaa": "CVE-2026-0001 CVE-2026-0002", "host i-0bbb": "", "image 123456789012.dkr.ecr.eu-central-1.amazonaws.com/shop:1.0": "CVE-2026-0005"}
	for name, cves := range want {
		if g, found := got[name]; !found || g != cves {
			t.Error(name, ":", g, found)
		}
	}
	if len(got) != len(want) {
		t.Error(got)
	}

	more["judged"] = true
	l, err := opened(t, inspectorKind, c.Server, "AKIDTEST", "secret-of-the-test", more).List(context.Background(), "")
	ok(t, err)
	at := slices.IndexFunc(l.Units, func(u Unit) bool { return u.Key == "i-0aaa" })
	list, err := opened(t, inspectorKind, c.Server, "AKIDTEST", "secret-of-the-test", more).Get(context.Background(), &l.Units[at])
	ok(t, err)
	if !slices.Equal(list[0].Ignored, []string{"CVE-2026-0002 curl"}) || len(list[0].Findings) != 1 {
		t.Error(list[0].Ignored, len(list[0].Findings))
	}

	_, err = opened(t, inspectorKind, c.Server, "AKIDTEST", "secret-of-the-test-wrong", more).Check(context.Background())
	says(t, err, "signature")
	c.bad = &trouble{status: 429, times: 1}
	_, err = x.Check(context.Background())
	ok(t, err)
}

func TestInspectorSettings(t *testing.T) {
	for address, want := range map[string]string{"https://inspector2.eu-central-1.amazonaws.com": "eu-central-1", "https://inspector2.us-gov-west-1.amazonaws.com": "us-gov-west-1", "https://inspector.example.org": ""} {
		if got := awsRegion(&Config{Address: address, values: Values{}}); got != want {
			t.Error(address, got)
		}
	}
}
