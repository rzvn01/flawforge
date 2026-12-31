package report

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"math"
	"reflect"
)

// jsonIn walks through JSON without keeping it. A value of an unexpected type counts as missing.
type jsonIn struct {
	d   *json.Decoder
	src *source
	b   *builder
}

func (x *jsonIn) token() (json.Token, error) {
	x.src.mark(mostEntry)
	return x.d.Token()
}

// into decodes the next value, which must be small.
func (x *jsonIn) into(v any) error {
	x.src.mark(mostValue)
	before := x.d.InputOffset()
	err := x.d.Decode(v)
	x.b.open += int(x.d.InputOffset() - before) // until the object or item around it ends
	if odd := new(json.UnmarshalTypeError); errors.As(err, &odd) {
		return nil
	}
	return err
}

// few is a list of which the first ones are enough. A million times nothing would take a hundred times as much memory as the
// text. An item of an unexpected type counts as empty, and another kind of value as no list.
type few[T any] []T

const mostFew = 1000

func (f *few[T]) UnmarshalJSON(data []byte) (err error) {
	*f, err = items[T](data, mostFew)
	return err
}

// solid is a list that is needed as a whole. Items without anything are in it once.
type solid[T any] []T

func (s *solid[T]) UnmarshalJSON(data []byte) (err error) {
	*s, err = items[T](data, math.MaxInt)
	return err
}

func items[T any](data []byte, most int) (out []T, err error) {
	if bytes.Count(data, []byte{','}) < mostFew {
		_ = json.Unmarshal(data, &out) // what it could read
		return out, nil
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if t, err := d.Token(); err != nil || t != json.Delim('[') {
		return nil, nil
	}
	begin := byte('{')
	if reflect.TypeFor[T]().Kind() == reflect.String {
		begin = '"'
	}
	empty := false
	var raw json.RawMessage
	for len(out) < most && d.More() {
		if err := d.Decode(&raw); err != nil {
			return nil, err
		}
		something := len(raw) > 2 && raw[0] == begin
		if !something && empty {
			continue
		}
		var one T
		if something {
			_ = json.Unmarshal(raw, &one) // what it could read
		}
		if most == math.MaxInt && reflect.ValueOf(&one).Elem().IsZero() {
			if empty {
				continue
			}
			empty = true
		}
		out = append(out, one)
	}
	return out, nil
}

// object calls each for every field. It has to read the value.
func (x *jsonIn) object(each func(name string) error) error {
	return x.walk('{', func() error {
		name, err := x.token()
		if err != nil {
			return err
		}
		return each(name.(string))
	})
}

// only reads these fields of an object and passes over the others, which can be larger than a value may be.
func (x *jsonIn) only(fields map[string]any) error {
	return x.object(func(name string) error {
		if to, needed := fields[name]; needed {
			return x.into(to)
		}
		return x.skip()
	})
}

// array calls each for every item. It has to read the item.
func (x *jsonIn) array(each func() error) error {
	return x.walk('[', func() error {
		if x.src.items++; x.src.items > mostWork {
			return errWork
		}
		return each()
	})
}

func (x *jsonIn) walk(open json.Delim, each func() error) error {
	t, err := x.token()
	if err != nil {
		return err
	}
	if d, nested := t.(json.Delim); d != open {
		if nested {
			return x.leave()
		}
		return nil
	}
	// What was read of an object is in use until it ends, and that of an item until the next one.
	before := x.b.open
	defer func() { x.b.open = before }()
	for x.d.More() {
		if err := cmp.Or(each(), x.b.full()); err != nil {
			return err
		}
		if open == '[' {
			x.b.open = before
		}
	}
	_, err = x.token()
	return err
}

func (x *jsonIn) skip() error {
	t, err := x.token()
	if _, nested := t.(json.Delim); err != nil || !nested {
		return err
	}
	return x.leave()
}

// leave reads up to the end of the object or array that just began.
func (x *jsonIn) leave() error {
	for depth := 1; depth > 0; {
		t, err := x.token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			if depth++; depth > mostDepth {
				return errDeep
			}
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
	}
	return nil
}

// jsonFormat reads the fields of a report in any order.
type jsonFormat interface {
	field(x *jsonIn, name string) error
	finish() error
}

func readJSON(in *bufio.Reader, src *source, b *builder) error {
	x := &jsonIn{json.NewDecoder(in), src, b}
	var err error
	if head, _ := in.Peek(1); head[0] == '[' {
		documents := 0
		err = x.array(func() error {
			documents++
			b.part++
			return document(x, b)
		})
		if err == nil && documents == 0 {
			return errUnknown
		}
	} else {
		err = document(x, b)
	}
	if err != nil {
		return err
	}
	if _, err := x.token(); err != io.EOF {
		return errMore
	}
	return nil
}

// document finds out the format by the first field only one of them has.
func document(x *jsonIn, b *builder) error {
	type field struct {
		name  string
		value json.RawMessage
	}
	var format jsonFormat
	var before []field
	err := x.object(func(name string) error {
		if format == nil {
			var err error
			if format, err = formatOf(name, b); err != nil {
				return err
			}
			if format == nil {
				if len(before) == 20 {
					return errUnknown
				}
				before = append(before, field{name: name})
				x.b.open += len(name)
				return x.into(&before[len(before)-1].value)
			}
			for _, f := range before {
				if err := format.field(&jsonIn{json.NewDecoder(bytes.NewReader(f.value)), x.src, b}, f.name); err != nil {
					return err
				}
			}
		}
		return format.field(x, name)
	})
	if err != nil {
		return err
	}
	if format == nil {
		return errUnknown
	}
	return format.finish()
}

func formatOf(name string, b *builder) (jsonFormat, error) {
	switch name {
	case "ArtifactName", "ArtifactType", "ArtifactID", "Results", "SchemaVersion", "ReportID", "Trivy", "ClusterName", "Resources":
		return &trivy{b: b}, nil
	case "matches", "ignoredMatches", "alertsByPackage", "descriptor":
		return &grype{b: b}, nil
	case "jsonVersion", "scannedCves", "SrcPackages":
		return &vuls{b: b}, nil
	case "bomFormat", "specVersion", "components", "vulnerabilities":
		return &cyclone{b: b}, nil
	case "apiVersion", "kind", "items":
		return &operator{b: b}, nil
	case "results", "experimental_config", "image_metadata":
		return &osv{b: b}, nil
	case "Target":
		return nil, fail("This report comes from a Trivy version before 0.20. Update Trivy and scan again.")
	case "artifacts", "artifactRelationships":
		return nil, fail("This is a package list of Syft, without vulnerabilities. Create a report with: grype sbom:FILE -o json")
	case "spdxVersion", "SPDXID":
		return nil, fail("This is an SPDX package list, without vulnerabilities. Create a report with: trivy sbom FILE --format json")
	case "runs":
		return &sarif{b: b}, nil
	case "@context":
		return nil, fail("This is an OpenVEX document, not a report of a scanner.")
	}
	return nil, nil
}
