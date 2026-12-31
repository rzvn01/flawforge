package connect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// harborKind reads the results of the scanner that is built into Harbor, as described in api/v2.0/swagger.yaml of Harbor
// 2.16. It never starts a scan. What that file leaves open is from the code of the same version.
var harborKind = &Kind{
	ID: "harbor", Title: "Harbor", Scanner: "trivy", Assets: []string{"image"}, About: "Reads what Trivy found in the images of a Harbor registry.",
	Every: 4 * time.Hour, Leaves: true, Schemes: []string{"https"},
	Address: Field{Label: "Address of Harbor", Example: "https://harbor.example.org"},
	User:    Field{Label: "Robot account", Needed: true, Example: "robot$flawforge", Hint: "With the rights to list repositories, to list artifacts and to read artifact additions. It needs no right to pull."},
	Secret:  Field{Label: "Secret", Needed: true},
	Options: []Field{
		{ID: "projects", Label: "Projects", Type: "list", Hint: "Only these, * for any characters. Empty: all that the account sees."},
		{ID: "newest", Label: "Newest images of each repository", Type: "number", Min: 1, Max: 1000, Example: fmt.Sprint(harborNewest), Hint: "By the time of the push. Older ones are left out, and leave when newer ones come."},
		{ID: "untagged", Label: "Also images without a tag", Type: "switch", More: true},
		{ID: "oneName", Label: "One name for each image", Type: "switch", More: true, Hint: "An image with the tags 1.4.2, 1.4 and latest is listed as 1.4.2 only. Off: under each of its tags, so that it meets the name that a cluster or another report uses."},
		{ID: "registry", Label: "Name of the registry", Type: "text", More: true, Example: "harbor.example.org", Hint: "What the names of the images begin with when they are pulled. Empty: the host of the address."},
	},
	Check: func(c *Config) (wrong []Wrong) {
		if name := c.Text("registry"); name != "" && !registryName.MatchString(name) {
			wrong = append(wrong, Wrong{"registry", "must be a host with an optional port and path, without https://"})
		}
		return wrong
	},
	Open: func(c *Config, t Tools) (Connector, error) {
		if c.Username == "" || !c.Password.Given() {
			return nil, &Problem{Text: "Harbor needs a robot account and its secret."}
		}
		w, err := t.Web(c.Address)
		if err != nil {
			return nil, err
		}
		w.Explain = explainHarbor
		w.Sign = func(r *http.Request) error {
			secret, err := c.Password.Read()
			if err != nil {
				return err
			}
			r.SetBasicAuth(c.Username, strings.TrimSpace(secret))
			return nil
		}
		newest := int(c.values.number("newest"))
		return &harbor{web: w, projects: c.Items("projects"), newest: cmp.Or(newest, harborNewest), untagged: c.On("untagged"), oneName: c.On("oneName"), registry: strings.TrimSuffix(c.Text("registry"), "/"), readable: map[string]bool{}}, nil
	},
}

const (
	harborNewest = 10
	harborPage   = 100 // the most that Harbor allows
	mostTags     = 20  // of one image
)

var (
	registryName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?(/[A-Za-z0-9._/-]*)?$`)
	// Signatures of older versions of cosign look like images.
	signature  = regexp.MustCompile(`^sha256-[0-9a-f]{64}(\.[a-z]+)?$`)
	versionTag = regexp.MustCompile(`^:v?[0-9]+(\.[0-9]+)*`)
)

func explainHarbor(status int, body []byte) *Problem {
	switch {
	case status == http.StatusUnauthorized:
		return errHarborSignIn(&StatusError{status})
	case status == http.StatusForbidden && strings.Contains(string(body), `"errors"`):
		return &Problem{Text: "The account may not read this in Harbor (403).", Do: "Give the robot account these rights for the project: list repository, list artifact, read artifact addition."}
	case status == http.StatusNotFound:
		return &Problem{Text: "Harbor does not know this (404).", Do: "Check the address, and the names of the projects."}
	}
	return nil
}

func errHarborSignIn(err error) *Problem {
	return &Problem{Text: "Harbor refused the robot account or its secret.", Do: "Check both, with the whole name such as robot$flawforge, and whether the account has expired or is disabled.", Wait: true, Err: err}
}

type harbor struct {
	web               *Web
	projects          []string
	newest            int
	untagged, oneName bool
	registry          string

	kept     room            // of this list
	readable map[string]bool // projects whose reports could be read once
	last     struct {        // the report that was read last, because an image can have several names
		version string
		report  *report.Report
	}
}

type harborProject struct {
	Name     string
	Metadata struct{ Public string }
}

type harborTag struct {
	Name string
	Push time.Time `json:"push_time"`
}

type harborImage struct {
	Type, Digest string
	Tags         []harborTag
	Push         time.Time                `json:"push_time"`
	Attrs        struct{ Created string } `json:"extra_attrs"`
	Scans        map[string]harborScan    `json:"scan_overview"`
}

type harborScan struct {
	ID       string    `json:"report_id"`
	Status   string    `json:"scan_status"`
	End      time.Time `json:"end_time"`
	Complete int       `json:"complete_percent"`
	Scanner  struct{ Name string }
}

// start signs in. Harbor answers a wrong secret with what everybody may see, so a private project would seem to be gone.
// Only somebody who is signed in gets to see the version.
func (h *harbor) start(ctx context.Context) (version, registry string, err error) {
	var info struct {
		Mode     string `json:"auth_mode"`
		Version  string `json:"harbor_version"`
		Registry string `json:"registry_url"`
	}
	if err := h.web.Get(ctx, "/api/v2.0/systeminfo", nil, nil, 1<<20, answer(&info, "Harbor")); err != nil {
		return "", "", err
	}
	if info.Mode == "" {
		return "", "", &Problem{Text: "The answer is not one of Harbor.", Do: "Check the address."}
	}
	if info.Version == "" {
		return "", "", errHarborSignIn(nil)
	}
	h.kept = room{}
	// The name decides which images these are, also those that somebody else reports. So it is that of the address, and
	// another one only when an administrator says so.
	own := strings.TrimSuffix(strings.ToLower(h.web.base.Host), ":443")
	if registry = strings.TrimSuffix(info.Registry, "/"); h.registry == "" && registryName.MatchString(registry) && strings.TrimSuffix(strings.ToLower(registry), ":443") != own {
		return "", "", &Problem{Text: "Harbor says that its images are pulled from another registry than " + own + ", which this connection goes to.", Do: "If that is right, set the registry in the settings of the connection to the one that the names of the images begin with in your clusters. The log of FlawForge has the name that Harbor gives.", Wait: true, Err: fmt.Errorf("Harbor names the registry %q", clip(registry, 100))}
	}
	return versionOnly(info.Version), cmp.Or(h.registry, own), nil
}

// see returns the wanted projects. Those that are named but not there have an error.
func (h *harbor) see(ctx context.Context) (list []harborProject, missing map[string]error, err error) {
	missing = map[string]error{}
	err = pages(ctx, h.web, "/api/v2.0/projects", "page", url.Values{"page_size": {strconv.Itoa(harborPage)}, "with_detail": {"false"}}, "Harbor", func(p *harborProject) string { return p.Name }, func(p *harborProject) error {
		if fits(h.projects, p.Name) {
			list = append(list, *p)
			return h.kept.take(p.Name, p.Metadata.Public)
		}
		return nil
	})
	for _, name := range h.projects {
		if !strings.Contains(name, "*") && !slices.ContainsFunc(list, func(p harborProject) bool { return strings.EqualFold(p.Name, name) }) {
			missing[name] = &Problem{Text: "The account does not see this project.", Do: "Check its name, and add it to the robot account."}
		}
	}
	return list, missing, err
}

func (h *harbor) repositories(ctx context.Context, project string) (names []string, err error) {
	q := url.Values{"page_size": {strconv.Itoa(harborPage)}, "sort": {"name"}}
	type repository struct{ Name string }
	err = pages(ctx, h.web, "/api/v2.0/projects/"+project+"/repositories", "page", q, "Harbor", func(r *repository) string { return r.Name }, func(r *repository) error {
		if name, ok := strings.CutPrefix(r.Name, project+"/"); ok {
			names = append(names, name)
			return h.kept.take(name)
		}
		return nil
	})
	return names, err
}

// within says which project an error is about. A name that only Harbor gave is a word of the source, and those are for the
// log.
func (h *harbor) within(project string, err error) error {
	if slices.ContainsFunc(h.projects, func(name string) bool { return strings.EqualFold(name, project) }) {
		return within("Project "+project, err)
	}
	p, ok := errors.AsType[*Problem](within("One of the projects", err))
	if !ok {
		return err
	}
	p.Err = errors.Join(fmt.Errorf("project %q", project), p.Err)
	return p
}

// artifacts is the path of the images of a repository. A slash in its name has to be encoded twice; once is done here and
// once with the whole address.
func artifacts(project, repository string) string {
	return "/api/v2.0/projects/" + project + "/repositories/" + strings.ReplaceAll(repository, "/", "%2F") + "/artifacts"
}

// images returns the newest images of a repository.
func (h *harbor) images(ctx context.Context, project, repository string) (list []harborImage, err error) {
	size := min(h.newest, harborPage)
	q := url.Values{"page_size": {strconv.Itoa(size)}, "sort": {"-push_time"}, "with_tag": {"true"}, "with_scan_overview": {"true"}}
	if !h.untagged {
		q.Set("q", "tags=*")
	}
	header, seen, kept := http.Header{"X-Accept-Vulnerabilities": {report.HarborTypes}}, map[string]bool{}, room{}
	for page := 1; page <= mostPages; page++ {
		count, fresh := 0, false
		q.Set("page", strconv.Itoa(page))
		err := h.web.Get(ctx, artifacts(project, repository), q, header, MostList, listing("Harbor", func(l *lister) error {
			return rows(l, func(a *harborImage) error {
				if count++; seen[a.Digest] {
					return nil
				}
				seen[a.Digest], fresh = true, true
				a.Tags = slices.DeleteFunc(a.Tags, func(t harborTag) bool {
					return signature.MatchString(t.Name)
				})
				if len(list) == h.newest || a.Type != "IMAGE" || len(a.Tags) == 0 && !h.untagged {
					return kept.take(a.Digest) // a chart, or a signature
				}
				if len(a.Attrs.Created) > 64 {
					a.Attrs.Created = "" // no time is that long
				}
				list = append(list, *a)
				for _, t := range a.Tags {
					kept.bytes += len(t.Name) + 64
				}
				for kind, s := range a.Scans {
					kept.bytes += len(kind) + len(s.ID) + len(s.Status) + len(s.Scanner.Name) + 200
				}
				return kept.take(a.Digest)
			})
		}))
		if err != nil {
			return nil, err
		}
		if len(list) == h.newest || count < size || !fresh {
			return list, nil
		}
	}
	return list, nil
}

// names are those that an image is pulled by: ":1.4.2", or "@sha256:..." without a tag.
func (h *harbor) names(a *harborImage) (names []string, more int) {
	if len(a.Tags) == 0 {
		return []string{"@" + a.Digest}, 0
	}
	tags := slices.Clone(a.Tags)
	slices.SortStableFunc(tags, func(a, b harborTag) int {
		return cmp.Or(b.Push.Compare(a.Push), strings.Compare(a.Name, b.Name))
	})
	for _, t := range tags {
		names = append(names, ":"+t.Name)
	}
	if h.oneName {
		// The one that says the most: a version with the most parts.
		return []string{slices.MaxFunc(names, func(a, b string) int {
			return cmp.Or(cmp.Compare(parts(a), parts(b)), cmp.Compare(len(b), len(a)), strings.Compare(b, a))
		})}, 0
	}
	if len(names) > mostTags {
		return names[:mostTags], len(names) - mostTags
	}
	return names, 0
}

// parts counts those of a version: most for ":v1.4.2", 1 for another name with a number, 0 for ":latest".
func parts(tag string) int {
	if v := versionTag.FindString(tag); v != "" {
		return 2 + strings.Count(v, ".")
	}
	if strings.ContainsAny(tag, "0123456789") {
		return 1
	}
	return 0
}

// harborCounts are for the note about what there is no result of.
type harborCounts struct{ all, never, failed, waiting, other, names, public int }

func (c *harborCounts) note() string {
	var parts, out notes
	parts.say(c.never, "1 was never scanned", "%d were never scanned")
	parts.say(c.failed, "1 could not be scanned", "%d could not be scanned")
	parts.say(c.waiting, "1 is being scanned", "%d are being scanned")
	parts.say(c.other, "1 was scanned by another scanner than Trivy, which FlawForge does not read here", "%d were scanned by another scanner than Trivy, which FlawForge does not read here")
	if len(parts) > 0 {
		out = append(out, fmt.Sprintf("Of %s in Harbor, %s. That does not mean that they have no findings.", count(c.all, "image"), strings.Join(parts, ", ")))
	}
	out.say(c.names, "1 more tag of an image with very many is left out.", "%d more tags of images with very many are left out.")
	out.say(c.public, "1 public project is left out, because the account has no rights there.", "%d public projects are left out, because the account has no rights there.")
	return out.text()
}

func (h *harbor) List(ctx context.Context, _ string) (*Listing, error) {
	_, registry, err := h.start(ctx)
	if err != nil {
		return nil, err
	}
	projects, missing, err := h.see(ctx)
	if err != nil {
		return nil, err
	}
	out, count := &Listing{Unread: missing, Left: map[string]bool{}}, &harborCounts{}
	read := 0
	var first error
	for _, p := range projects {
		before := *count
		units, err := h.project(ctx, p.Name, registry, count)
		switch {
		case err == nil:
			out.Units = append(out.Units, units...)
			read++
		case !closed(err):
			return nil, h.within(p.Name, err)
		case p.Metadata.Public == "true" && StatusOf(err) == http.StatusForbidden && len(h.projects) == 0:
			// Harbor lists public projects to every robot account.
			*count = before
			count.public++
			out.Left[p.Name] = true
		default:
			*count = before
			out.Unread[p.Name] = err
			first = cmp.Or(first, h.within(p.Name, err))
		}
	}
	if read == 0 {
		if first == nil && len(missing) > 0 {
			first = &Problem{Text: "The account sees none of the projects that are named here.", Do: "Check their names, and add them to the robot account."}
		}
		if first == nil {
			first = &Problem{Text: "The account sees no project in Harbor that it may read.", Do: "Add projects to the robot account."}
		}
		return nil, first
	}
	out.Note = count.note()
	return out, nil
}

func (h *harbor) project(ctx context.Context, project, registry string, count *harborCounts) (units []Unit, err error) {
	repositories, err := h.repositories(ctx, project)
	if err != nil {
		return nil, err
	}
	for _, repository := range repositories {
		images, err := h.images(ctx, project, repository)
		if StatusOf(err) == http.StatusNotFound {
			continue // deleted a moment ago
		}
		if err != nil {
			return nil, err
		}
		for i := range images {
			a := &images[i]
			version := h.version(a, registry, count)
			names, more := h.names(a)
			built, _ := time.Parse(time.RFC3339, a.Attrs.Created)
			count.names += more
			for _, name := range names {
				key := project + "/" + repository + name
				if err := h.kept.take(key, version); err != nil {
					return nil, err
				}
				units = append(units, Unit{Key: key, Version: version, Name: key, Scope: project, Later: version == "", Built: built, Pushed: a.Push})
			}
		}
	}
	return units, h.mayRead(ctx, project, units)
}

// version names the scan of an image, or is empty when there is no result.
func (h *harbor) version(a *harborImage, registry string, count *harborCounts) string {
	count.all++
	var scan harborScan
	for _, kind := range strings.Split(report.HarborTypes, ", ") {
		if s, ok := a.Scans[kind]; ok {
			scan = s
			break
		}
	}
	switch scan.Status {
	case "Success":
	case "":
		count.never++
		return ""
	case "Pending", "Scheduled", "Running":
		count.waiting++
		return ""
	default:
		count.failed++
		return ""
	}
	if name := scan.Scanner.Name; name != "" && !strings.Contains(strings.ToLower(name), "trivy") {
		count.other++
		return ""
	}
	return strings.Join([]string{a.Digest, scan.End.UTC().Format(time.RFC3339), strconv.Itoa(scan.Complete), strings.ReplaceAll(scan.ID, " ", ""), registry}, " ")
}

// mayRead tries the right to read reports, which is another one than for the list. Without it, only this project cannot
// be read.
func (h *harbor) mayRead(ctx context.Context, project string, units []Unit) error {
	i := slices.IndexFunc(units, func(u Unit) bool { return !u.Later })
	if i < 0 || h.readable[project] {
		return nil
	}
	err := h.report(ctx, &units[i], func(io.Reader) error { return nil })
	if StatusOf(err) == http.StatusForbidden {
		return err
	}
	if err == nil {
		h.readable[project] = true
	}
	if closed(err) {
		return nil
	}
	return err
}

func (h *harbor) report(ctx context.Context, u *Unit, read func(io.Reader) error) error {
	project, rest, _ := strings.Cut(u.Key, "/")
	repository, _, tagless := strings.Cut(rest, "@")
	if !tagless {
		repository = rest[:max(strings.LastIndexByte(rest, ':'), 0)]
	}
	digest, _, _ := strings.Cut(u.Version, " ")
	return h.web.Get(ctx, artifacts(project, repository)+"/"+digest+"/additions/vulnerabilities", nil, http.Header{"X-Accept-Vulnerabilities": {report.HarborTypes}}, MostReport, read)
}

func (h *harbor) Get(ctx context.Context, u *Unit) ([]report.Report, error) {
	about := strings.Split(u.Version, " ") // see version
	if len(about) != 5 {
		return nil, ErrGone
	}
	project, _, _ := strings.Cut(u.Key, "/")
	r := h.last.report
	if version := project + " " + u.Version; r == nil || h.last.version != version {
		err := h.report(ctx, u, func(in io.Reader) (err error) {
			r, err = report.Harbor(in, MostReport)
			return err
		})
		if StatusOf(err) == http.StatusForbidden {
			delete(h.readable, project) // the next list finds out
		}
		// A scan that began a moment ago has thrown the report away.
		if errors.Is(err, report.ErrNoReport) {
			return nil, ErrLater
		}
		if StatusOf(err) == http.StatusNotFound {
			return nil, ErrGone
		}
		if err != nil {
			return nil, err
		}
		h.last.version, h.last.report = version, r
	}
	one := *r
	one.Asset = report.Image(about[4]+"/"+u.Key, about[0])
	if one.Scanned.IsZero() {
		one.Scanned, _ = time.Parse(time.RFC3339, about[1])
	}
	if n, _ := strconv.Atoi(about[2]); n > 0 && n < 100 {
		one.Partial = "Harbor could not scan all platforms of this image"
	}
	return []report.Report{one}, nil
}

// Done lets go of the last report.
func (h *harbor) Done() { h.last.version, h.last.report = "", nil }

func (h *harbor) Check(ctx context.Context) (string, error) {
	version, registry, err := h.start(ctx)
	if err != nil {
		return "", err
	}
	projects, missing, err := h.see(ctx)
	if err != nil {
		return "", err
	}
	for name, err := range missing {
		return "", within("Project "+name, err)
	}
	may, closedTo, repositories, tried := 0, 0, 0, false
	var first error
	for _, p := range projects {
		if may+closedTo == 20 {
			break // enough to know
		}
		n, ok, err := h.try(ctx, p.Name, registry)
		if closed(err) {
			closedTo++
			if len(h.projects) > 0 || p.Metadata.Public != "true" {
				first = cmp.Or(first, h.within(p.Name, err))
			}
			continue
		}
		if err != nil {
			return "", err
		}
		may, repositories, tried = may+1, repositories+n, tried || ok
	}
	if first != nil {
		return "", first
	}
	if may == 0 {
		return "", &Problem{Text: "The sign-in works, but the account sees no project that it may read.", Do: "Add projects to the robot account."}
	}
	text := fmt.Sprintf("Works. Harbor %s, %s. Their images are named %s/…", version, count(len(projects)-closedTo, "project"), registry)
	switch {
	case repositories == 0:
		text += " There is no image in them yet."
	case !tried:
		text += " No image with a finished scan was found on the first look, so the right to read results could not be tried."
	}
	return text, nil
}

// try looks whether a project can be read, with its first images.
func (h *harbor) try(ctx context.Context, project, registry string) (repositories int, tried bool, err error) {
	type repository struct{ Name string }
	var list []string
	if err := h.web.Get(ctx, "/api/v2.0/projects/"+project+"/repositories", url.Values{"page": {"1"}, "page_size": {"3"}}, nil, MostList, listing("Harbor", func(l *lister) error {
		return rows(l, func(r *repository) error {
			if len(list) < 3 {
				list = append(list, r.Name)
			}
			return nil
		})
	})); err != nil {
		return 0, false, err
	}
	for _, name := range list {
		name = strings.TrimPrefix(name, project+"/")
		images, err := h.images(ctx, project, name)
		if err != nil {
			return 0, false, err
		}
		for i := range images {
			if version := h.version(&images[i], registry, &harborCounts{}); version != "" {
				err := h.report(ctx, &Unit{Key: project + "/" + name + "@", Version: version}, func(io.Reader) error { return nil })
				return len(list), err == nil, err
			}
		}
	}
	return len(list), false, nil
}
