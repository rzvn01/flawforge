package report

import (
	"cmp"
	"slices"
	"strings"
)

// operator reads the VulnerabilityReports of the Trivy Operator: one Kubernetes object or a list of them.
type operator struct {
	b     *builder
	one   *operatorItem
	other string // the kind of an object that is something else
	list  bool
}

type operatorItem struct {
	e        *entry
	kind     string
	reported bool
	metadata OperatorMetadata
}

// OperatorMetadata is what Kubernetes says about a report of the Trivy Operator.
type OperatorMetadata struct {
	Namespace, Name     string
	UID                 string
	ResourceVersion     string
	Labels, Annotations map[string]string
}

// Place says which container of which workload the report is about: "namespace/kind/name/container".
func (m *OperatorMetadata) Place() string {
	label := func(name string) string { return m.Labels["trivy-operator."+name] }
	// A name that is too long for a label is in an annotation.
	name := cmp.Or(label("resource.name"), m.Annotations["trivy-operator.resource.name"], m.Name)
	parts := []string{cmp.Or(label("resource.namespace"), m.Namespace), label("resource.kind"), name, label("container.name")}
	parts = slices.DeleteFunc(parts, func(p string) bool { return p == "" })
	return strings.Join(parts, "/")
}

const vulnerabilityReport = "VulnerabilityReport"

func (o *operator) field(x *jsonIn, name string) (err error) {
	if name == "items" {
		o.list = true
		return x.array(func() error {
			item := &operatorItem{}
			if item.e, err = o.b.start("trivy"); err != nil {
				return err
			}
			o.b.part++
			item.e.item = true
			if err := x.object(func(name string) error { return item.field(x, o.b, name) }); err != nil {
				return err
			}
			return o.place(item)
		})
	}
	if o.one == nil {
		o.one = &operatorItem{}
		if o.one.e, err = o.b.start("trivy"); err != nil {
			return err
		}
	}
	return o.one.field(x, o.b, name)
}

func (i *operatorItem) field(x *jsonIn, b *builder, name string) error {
	switch name {
	case "kind":
		return x.into(&i.kind)
	case "metadata":
		// A new one each time: a map that is there already keeps what it has.
		var m OperatorMetadata
		err := x.into(&m)
		i.metadata = m
		return err
	case "report":
		return i.report(x, b)
	}
	return x.skip()
}

func (i *operatorItem) report(x *jsonIn, b *builder) error {
	var artifact struct{ Repository, Digest, Tag string }
	var registry struct{ Server string }
	var os struct{ Family, Name string }
	e := i.e
	err := x.object(func(name string) error {
		switch name {
		case "updateTimestamp":
			var s string
			err := x.into(&s)
			e.Scanned = when(s)
			return err
		case "scanner":
			var s struct{ Version string }
			err := x.into(&s)
			e.Version = s.Version
			return err
		case "artifact":
			return x.into(&artifact)
		case "registry":
			return x.into(&registry)
		case "os":
			return x.into(&os)
		case "vulnerabilities":
			i.reported = true
			return x.array(func() error { return operatorVulnerability(x, b, e) })
		}
		return x.skip()
	})
	name := strings.TrimPrefix(registry.Server+"/"+artifact.Repository, "/")
	tag, doubtful := operatorTag(artifact.Repository, artifact.Tag, artifact.Digest)
	if artifact.Repository != "" {
		e.Asset = Asset{Kind: "image", ID: artifact.Digest}
		switch {
		case doubtful:
			e.Asset.Name, e.Asset.Or = imageName(name+"@"+artifact.Digest), b.short(imageName(name+":"+tag))
		case tag == "" && artifact.Digest != "":
			e.Asset.Name = imageName(name + "@" + artifact.Digest)
		case tag == "":
			e.Asset.Name = imageName(name)
		default:
			e.Asset.Name = imageName(name + ":" + tag)
		}
	}
	e.Asset.OS = osName(os.Family, os.Name)
	return err
}

// operatorTag finds the real tag. Since version 0.25, for an image of Docker Hub that is named with its digest, the
// operator writes all of the name in front of the digest into this field: "nginx:1.16.1" or
// "docker.io/library/nginx:1.16.1", and "redis" when there is no tag. A tag has no ":" and no "/". Only the last one is
// doubtful: it is also what "redis:redis" would give. Earlier versions leave the field empty for every image that is named
// with its digest, and before 0.16 there is no digest for one that is named with a tag.
func operatorTag(repository, tag, digest string) (real string, doubtful bool) {
	if strings.ContainsAny(tag, ":/") {
		_, real, _ = strings.Cut(tag[strings.LastIndexByte(tag, '/')+1:], ":")
		return real, false
	}
	return tag, digest != "" && repository == "library/"+tag
}

// Misnamed tells whether an image has a name that earlier versions made of such a field: "nginx:nginx:1.16.1", or
// "redis:redis". The tag is empty when there was none. It is sure when nothing else could give the same name.
func Misnamed(name string) (repo, tag string, sure, ok bool) {
	for i := range len(name) {
		if name[i] != ':' || i == 0 {
			continue
		}
		raw := name[i+1:]
		if raw == "" || repository(raw) != name[:i] {
			continue
		}
		_, tag, _ = strings.Cut(raw[strings.LastIndexByte(raw, '/')+1:], ":")
		// An address without a tag got the usual one.
		return name[:i], tag, tag != "" && (tag != "latest" || !strings.Contains(raw, "/")), true
	}
	return "", "", false, false
}

func operatorVulnerability(x *jsonIn, b *builder, e *entry) error {
	var v struct {
		VulnerabilityID, Resource, InstalledVersion, FixedVersion, PublishedDate string
		Severity, Title, Description, PrimaryLink, Target, Class, PackagePath    string
		Links                                                                    few[string]
		Score                                                                    float64
		CVSS                                                                     map[string]trivyScore
	}
	if err := x.into(&v); err != nil {
		return err
	}
	ids, _ := flawIDs([]string{v.VulnerabilityID})
	if len(ids) == 0 {
		e.skip(v.VulnerabilityID)
		return nil
	}
	f := Finding{
		CVE: ids[0], Package: v.Resource, Installed: v.InstalledVersion, Fixed: v.FixedVersion, Severity: level(v.Severity),
		Score: trivyCVSS(v.CVSS, ""), Title: v.Title, Description: v.Description, Published: when(v.PublishedDate), Where: v.PackagePath,
	}
	f.Links, f.Cut = b.links([]string{v.PrimaryLink}, v.Links)
	if f.Score == nil {
		f.Score = score(v.Score)
	}
	if f.Where == "" && v.Class == "lang-pkgs" {
		f.Where = v.Target
	}
	return b.add(e, f)
}

func (o *operator) place(i *operatorItem) error {
	if i.kind != "" && !strings.HasSuffix(i.kind, vulnerabilityReport) {
		o.other = cmp.Or(o.other, i.kind)
		return nil
	}
	if !i.reported {
		return nil
	}
	i.e.Asset.Used = []string{i.metadata.Place()}
	if i.e.Asset.Kind == "" {
		i.e.Asset.Kind = "app"
		i.e.Asset.Name = i.e.Asset.Used[0]
	}
	return o.b.place(i.e)
}

// settle gives an image its doubtful name when another report of the same build surely has it.
func (o *operator) settle() {
	sure := map[[2]string]bool{}
	for _, e := range o.b.list {
		if a := &e.Asset; a.Or == "" && a.ID != "" {
			sure[[2]string{a.Name, a.ID}] = true
		}
	}
	for _, e := range o.b.list {
		if a := &e.Asset; a.Or != "" && sure[[2]string{a.Or, a.ID}] {
			a.Name, a.Or = a.Or, ""
		}
	}
}

func (o *operator) finish() error {
	defer o.settle()
	if !o.list && o.one != nil {
		if err := o.place(o.one); err != nil {
			return err
		}
	}
	if o.other != "" {
		o.b.nothing = &Error{"These are other objects of Kubernetes. Upload the vulnerability reports, kubectl get vulnerabilityreports -A -o json, and not", clip(oneLine(o.other), 60)}
	}
	return nil
}
