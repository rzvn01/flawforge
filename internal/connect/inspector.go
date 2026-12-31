package connect

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// inspectorKind reads the findings of AWS Inspector with ListFindings of Inspector2, as described at
// https://docs.aws.amazon.com/inspector/v2/APIReference/API_ListFindings.html, signed with Signature Version 4:
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html. It was not tried on AWS yet.
var inspectorKind = &Kind{
	ID: "aws-inspector", Title: "AWS Inspector", Scanner: "inspector", Assets: []string{"host", "image"}, About: "Reads the package vulnerabilities that AWS Inspector has found on EC2 instances and in ECR images." + standIn,
	Every: 6 * time.Hour, Schemes: []string{"https"},
	Address: Field{Label: "Address of Inspector", Example: "https://inspector2.eu-central-1.amazonaws.com", Hint: "One per region. Make a connection for each region."},
	User:    Field{Label: "Access key ID", Needed: true, Hint: "Of an IAM user of its own that may do inspector2:ListFindings and nothing else."},
	Secret:  Field{Label: "Secret access key", Needed: true},
	Options: []Field{
		{ID: "region", Label: "Region", Type: "text", More: true, Hint: "Only for an address that does not name it."},
		{ID: "judged", Label: "Leave out what was suppressed there", Type: "switch", More: true, Hides: true, Hint: "What is suppressed there later is gone here, but not fixed. Off: it is listed like all others, because FlawForge has decisions of its own."},
	},
	Check: func(c *Config) (wrong []Wrong) {
		if awsRegion(c) == "" {
			wrong = append(wrong, Wrong{"region", "is needed, such as eu-central-1"})
		}
		return wrong
	},
	Open: func(c *Config, t Tools) (Connector, error) {
		if c.Username == "" || !c.Password.Given() {
			return nil, &Problem{Text: "It needs an access key ID and its secret access key."}
		}
		w, err := t.Web(c.Address)
		if err != nil {
			return nil, err
		}
		region := awsRegion(c)
		w.Sign = func(r *http.Request) error {
			secret, err := c.Password.Read()
			if err != nil {
				return err
			}
			return signAWS(r, c.Username, strings.TrimSpace(secret), region, "inspector2", time.Now())
		}
		w.Explain = explainInspector
		return &inspector{web: w, region: region, judged: c.On("judged")}, nil
	},
}

var regionName = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)

func awsRegion(c *Config) string {
	if r := strings.TrimSpace(c.values.text("region")); r != "" {
		if regionName.MatchString(r) {
			return r
		}
		return ""
	}
	if u, err := url.Parse(c.Address); err == nil && (strings.HasSuffix(u.Hostname(), ".amazonaws.com") || strings.HasSuffix(u.Hostname(), ".amazonaws.com.cn") || strings.HasSuffix(u.Hostname(), ".api.aws")) {
		for _, part := range strings.Split(u.Hostname(), ".") {
			if regionName.MatchString(part) {
				return part
			}
		}
	}
	return ""
}

// signAWS signs a request with Signature Version 4. Signed are the host, the time and the content type; the query has to
// be in the order of its names already, as url.Values writes it.
func signAWS(r *http.Request, key, secret, region, service string, at time.Time) error {
	body := sha256.New()
	if r.GetBody != nil {
		in, err := r.GetBody()
		if err != nil {
			return err
		}
		if _, err := io.Copy(body, in); err != nil {
			return err
		}
	}
	stamp := at.UTC().Format("20060102T150405Z")
	r.Header.Set("X-Amz-Date", stamp)
	signed, headers := "host;x-amz-date", "host:"+r.URL.Host+"\nx-amz-date:"+stamp+"\n"
	if t := r.Header.Get("Content-Type"); t != "" {
		signed, headers = "content-type;"+signed, "content-type:"+t+"\n"+headers
	}
	request := strings.Join([]string{r.Method, cmp.Or(r.URL.EscapedPath(), "/"), strings.ReplaceAll(r.URL.RawQuery, "+", "%20"), headers, signed, hex.EncodeToString(body.Sum(nil))}, "\n")
	scope := stamp[:8] + "/" + region + "/" + service + "/aws4_request"
	sum := sha256.Sum256([]byte(request))
	mac := func(k []byte, text string) []byte {
		h := hmac.New(sha256.New, k)
		h.Write([]byte(text))
		return h.Sum(nil)
	}
	k := []byte("AWS4" + secret)
	for _, part := range strings.Split(scope, "/") {
		k = mac(k, part)
	}
	signature := hex.EncodeToString(mac(k, "AWS4-HMAC-SHA256\n"+stamp+"\n"+scope+"\n"+hex.EncodeToString(sum[:])))
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+key+"/"+scope+", SignedHeaders="+signed+", Signature="+signature)
	return nil
}

func explainInspector(status int, body []byte) *Problem {
	text := string(body)
	switch {
	case status == http.StatusForbidden && strings.Contains(text, "AccessDenied"):
		return &Problem{Text: "The access key may not list findings (403).", Do: "Allow its user inspector2:ListFindings. Inspector has to be activated in this region."}
	case status == http.StatusForbidden || status == http.StatusUnauthorized:
		return &Problem{Text: "AWS refused the access key or the signature.", Do: "Check the key ID, the secret, the region, and the clock of the server.", Wait: true}
	case status == http.StatusTooManyRequests:
		return &Problem{Text: "AWS gets too many requests (429).", Do: "It is tried again later. Fetch less often if it stays.", Wait: true}
	}
	return nil
}

type inspector struct {
	web    *Web
	region string
	judged bool
}

func (i *inspector) client() *Web { return i.web }

// epoch is a time as AWS writes it: seconds, with a fraction.
type epoch struct{ time.Time }

func (e *epoch) UnmarshalJSON(data []byte) error {
	if s, err := strconv.ParseFloat(string(data), 64); err == nil && s > 0 && s < 1e11 {
		e.Time = report.SaneTime(time.Unix(int64(s), 0))
	}
	return nil
}

type inspected struct {
	ARN         string `json:"findingArn"`
	Type        string
	Status      string
	Severity    string
	Title       string
	Description string
	Score       float64 `json:"inspectorScore"`
	Updated     epoch   `json:"updatedAt"`
	Resources   []struct {
		ID, Type string
		Tags     map[string]string
		Details  struct {
			Instance struct{ Platform string } `json:"awsEc2Instance"`
			Image    struct {
				Repository   string   `json:"repositoryName"`
				Hash         string   `json:"imageHash"`
				Tags         []string `json:"imageTags"`
				Registry     string
				Architecture string
				Pushed       epoch `json:"pushedAt"`
			} `json:"awsEcrContainerImage"`
		}
	}
	Details struct {
		ID        string   `json:"vulnerabilityId"`
		SourceURL string   `json:"sourceUrl"`
		More      []string `json:"referenceUrls"`
		Packages  []struct {
			Name, Version, Release string
			Epoch                  int
			Fixed                  string `json:"fixedInVersion"`
			Path                   string `json:"filePath"`
		} `json:"vulnerablePackages"`
	} `json:"packageVulnerabilityDetails"`
}

// findings reads every page of the package vulnerabilities, of all states: a resource whose findings are all closed
// still has to be read. With a resource, only those of it.
func (i *inspector) findings(ctx context.Context, resource string, each func(*inspected) error) error {
	equals := func(value string) []map[string]string {
		return []map[string]string{{"comparison": "EQUALS", "value": value}}
	}
	criteria := map[string]any{"findingType": equals("PACKAGE_VULNERABILITY")}
	if resource != "" {
		criteria["resourceId"] = equals(resource)
	}
	ask, seen := map[string]any{"maxResults": 100, "filterCriteria": criteria}, map[string]bool{}
	for range mostPages {
		var page struct {
			Findings *[]*inspected
			Next     string `json:"nextToken"`
		}
		err := i.web.Post(ctx, "/findings/list", nil, ask, 32<<20, func(r io.Reader) error {
			if json.NewDecoder(r).Decode(&page) != nil || page.Findings == nil {
				return notOf("AWS Inspector")
			}
			return nil
		})
		if err != nil {
			return err
		}
		for _, f := range *page.Findings {
			if f == nil || len(f.Resources) == 0 || f.Type != "PACKAGE_VULNERABILITY" {
				continue
			}
			if err := each(f); err != nil {
				return err
			}
		}
		if page.Next == "" {
			return nil
		}
		if seen[page.Next] {
			break
		}
		seen[page.Next], ask["nextToken"] = true, page.Next
	}
	return errTooMany
}

// asset names what a finding is about, or nothing for a kind that FlawForge does not have. An instance is named by its
// ID: the tag Name is often the same on many, and two of them must not become one host.
func (i *inspector) asset(f *inspected) (report.Asset, bool) {
	x := &f.Resources[0]
	switch x.Type {
	case "AWS_EC2_INSTANCE":
		return report.Asset{Kind: "host", ID: x.ID, Name: x.ID, OS: strings.ReplaceAll(x.Details.Instance.Platform, "_", " ")}, x.ID != ""
	case "AWS_ECR_CONTAINER_IMAGE":
		image := &x.Details.Image
		if image.Repository == "" || image.Registry == "" {
			return report.Asset{}, false
		}
		name := image.Registry + ".dkr.ecr." + i.region + ".amazonaws.com/" + image.Repository
		if len(image.Tags) > 0 {
			name += ":" + slices.Min(image.Tags)
		} else if image.Hash != "" {
			name += "@" + image.Hash
		}
		a := report.Image(name, image.Hash)
		a.Pushed, a.Platform = image.Pushed.Time, strings.ToLower(image.Architecture)
		return a, true
	}
	return report.Asset{}, false
}

type inspectorUnit struct {
	Resource string `json:"r"`
	Sum      string `json:"s"`
}

func (i *inspector) see(ctx context.Context) (states map[string][]string, names map[string]string, other int, err error) {
	states, names = map[string][]string{}, map[string]string{}
	kept, others := room{}, map[string]bool{}
	err = i.findings(ctx, "", func(f *inspected) error {
		id := f.Resources[0].ID
		a, ok := i.asset(f)
		if !ok {
			others[id] = true
			return nil
		}
		state := fmt.Sprint(clip(f.ARN, 200), " ", clip(f.Status, 20), " ", f.Updated.Unix())
		names[id] = a.Name
		states[id] = append(states[id], state)
		return kept.take(id, state)
	})
	return states, names, len(others), err
}

func (i *inspector) List(ctx context.Context, _ string) (*Listing, error) {
	states, names, other, err := i.see(ctx)
	if err != nil {
		return nil, err
	}
	out := &Listing{}
	for _, id := range slices.Sorted(maps.Keys(states)) {
		list := states[id]
		slices.Sort(list)
		sum := sha256.Sum256(fmt.Appendf(nil, "%t %s %s", i.judged, names[id], strings.Join(list, "\n")))
		version, err := json.Marshal(inspectorUnit{id, hex.EncodeToString(sum[:12])})
		if err != nil {
			return nil, err
		}
		out.Units = append(out.Units, Unit{Key: id, Name: names[id], Version: string(version)})
	}
	var notes notes
	notes.say(other, "1 resource is neither an EC2 instance nor an ECR image, so it is left out.", "%d resources are neither EC2 instances nor ECR images, so they are left out.")
	out.Note = notes.text()
	return out, nil
}

func (i *inspector) Get(ctx context.Context, u *Unit) ([]report.Report, error) {
	var about inspectorUnit
	if json.Unmarshal([]byte(u.Version), &about) != nil || about.Resource == "" {
		return nil, ErrGone
	}
	var r *report.Alerted
	size := 0
	err := i.findings(ctx, about.Resource, func(f *inspected) error {
		a, ok := i.asset(f)
		if !ok || f.Resources[0].ID != about.Resource {
			return nil
		}
		if r == nil {
			r = report.NewInspected(a)
		}
		if size += len(f.Description) + 1000; size > MostReport {
			return &report.Error{Text: "The findings of this resource are more than FlawForge reads."}
		}
		d := &f.Details
		for _, p := range d.Packages {
			switch {
			case f.Status == "CLOSED":
				r.Closed(d.ID, p.Name)
				continue
			case f.Status == "SUPPRESSED" && i.judged:
				r.Dismissed(d.ID, p.Name)
				continue
			}
			installed := p.Version
			if p.Release != "" {
				installed += "-" + p.Release
			}
			if p.Epoch > 0 && installed != "" {
				installed = strconv.Itoa(p.Epoch) + ":" + installed
			}
			fixed := strings.TrimPrefix(p.Fixed, "0:")
			if fixed == "NotAvailable" {
				fixed = ""
			}
			err := r.Flaw(report.Advisory{CVE: d.ID, Package: p.Name, Installed: installed, Fixed: fixed, Manifest: p.Path, Title: f.Title, Description: f.Description,
				Severity: f.Severity, Score: f.Score, Links: append([]string{d.SourceURL}, d.More[:min(len(d.More), 100)]...)})
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, ErrGone
	}
	out, err := r.Report()
	if err != nil {
		return nil, err
	}
	return []report.Report{*out}, nil
}

func (i *inspector) Check(ctx context.Context) (string, error) {
	states, _, _, err := i.see(ctx)
	if err != nil {
		return "", err
	}
	if len(states) == 0 {
		return "The access key works, but Inspector lists no package vulnerability of an instance or image in " + i.region + ".", nil
	}
	return "Works. Sees " + count(len(states), "resource") + " with findings, instances and images.", nil
}
