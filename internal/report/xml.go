package report

import (
	"bytes"
	"encoding/xml"
	"io"
	"strings"
)

// xmlIn walks through XML without keeping it. Entities other than the five of XML itself are errors, so nothing expands.
type xmlIn struct {
	d     *xml.Decoder
	b     *builder
	src   *source
	whole bool  // inside something that has to fit into memory as a whole
	tags  []int // the sizes of those that are open: the decoder keeps their names
}

// entry reads one result or host. All of it together has a limit; everywhere else, each tag and text has.
func (x *xmlIn) entry(read func() error) error {
	x.src.mark(mostEntry)
	x.whole = true
	defer func() { x.whole = false }()
	return read()
}

func (x *xmlIn) token() (xml.Token, error) {
	if !x.whole {
		x.src.mark(mostEntry)
	}
	t, err := x.d.Token()
	if d, ok := t.(xml.Directive); ok && bytes.HasPrefix(bytes.ToUpper(d), []byte("DOCTYPE")) {
		return nil, fail("The file declares a document type, which no scanner report does.")
	}
	// The decoder keeps the namespaces of a tag until it is closed. No scanner writes more than some attributes.
	if e, ok := t.(xml.StartElement); ok && len(e.Attr) > mostAttributes {
		return nil, fail("A tag in the file has more than %d attributes, which no scanner writes.", mostAttributes)
	}
	switch t := t.(type) {
	case xml.StartElement:
		size := len(t.Name.Space) + len(t.Name.Local)
		for _, a := range t.Attr {
			size += len(a.Name.Space) + len(a.Name.Local) + len(a.Value) + 64
		}
		x.tags = append(x.tags, size)
		x.b.open += size
		if err := x.b.full(); err != nil {
			return nil, err
		}
	case xml.EndElement:
		x.b.open -= x.tags[len(x.tags)-1]
		x.tags = x.tags[:len(x.tags)-1]
	}
	return t, err
}

// children calls each for every child element, which each has to read, and returns the text between them.
func (x *xmlIn) children(each func(e xml.StartElement) error) (string, error) {
	var text []byte
	for {
		t, err := x.token()
		if err != nil {
			return "", err
		}
		switch t := t.(type) {
		case xml.CharData:
			if len(text) > 0 || len(bytes.TrimSpace(t)) > 0 {
				text = append(text, t[:min(len(t), max(0, 64<<10-len(text)))]...)
			}
		case xml.StartElement:
			if err := each(t); err != nil {
				return "", err
			}
			if err := x.b.full(); err != nil {
				return "", err
			}
		case xml.EndElement:
			return strings.TrimSpace(string(text)), nil
		}
	}
}

// text reads the text of an element.
func (x *xmlIn) text() (string, error) {
	return x.children(func(xml.StartElement) error { return x.skip() })
}

// into reads the text of an element into a variable.
func (x *xmlIn) into(s *string) (err error) {
	*s, err = x.text()
	return err
}

func (x *xmlIn) skip() error {
	for depth := 1; depth > 0; {
		t, err := x.token()
		if err != nil {
			return err
		}
		switch t.(type) {
		case xml.StartElement:
			if depth++; depth > mostDepth {
				return errDeep
			}
		case xml.EndElement:
			depth--
		}
	}
	return nil
}

func attr(e xml.StartElement, name string) string {
	for _, a := range e.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func readXML(in io.Reader, src *source, b *builder) error {
	x := &xmlIn{d: xml.NewDecoder(in), b: b, src: src}
	// The text is UTF-8 already, whatever the file says about itself.
	x.d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	for {
		t, err := x.token()
		if err != nil {
			return err
		}
		root, ok := t.(xml.StartElement)
		if !ok {
			continue
		}
		switch root.Name.Local {
		case "report", "get_reports_response":
			err = (&greenbone{b: b}).root(x, root)
		case "NessusClientData_v2":
			err = (&nessus{b: b}).root(x)
		case "NessusClientData":
			err = fail("This is the first version of the Nessus format. Export the scan as .nessus version 2.")
		case "get_results_response":
			err = fail("These are single results. Upload the whole report: get_reports, or the XML export of the web page.")
		case "bom":
			err = fail("This is CycloneDX as XML. Create it as JSON.")
		default:
			err = errUnknown
		}
		if err != nil {
			return err
		}
		return x.end()
	}
}

// end makes sure that nothing follows the report.
func (x *xmlIn) end() error {
	for {
		t, err := x.token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if _, more := t.(xml.StartElement); more {
			return errMore
		}
	}
}
