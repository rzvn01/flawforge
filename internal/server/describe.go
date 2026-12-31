package server

import (
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// The description of the API as OpenAPI 3.1. It is made from the table in api.go and from the Go types of the bodies
// and answers, so it says what the program does. A test compares it with what the program really sends.

// describe answers with the description. Its version is that of the API: anybody can ask, also who may not know what is
// installed here.
func (s *Server) describe(*call) (any, error) {
	out := described()
	out["info"] = object{"title": "FlawForge", "version": "1", "license": object{"name": "Apache-2.0", "identifier": "Apache-2.0"},
		"description": "What the pages of FlawForge use themselves. Scripts send an API token: Authorization: Bearer <token>. A token that reads can ask for everything but tokens, accounts and settings; a token for reports can upload reports and nothing else. Changes come from people who are signed in. Every error is a problem (RFC 9457) with a sentence for people in detail. Times are RFC 3339 in UTC, days are such as 2027-01-31, and fixed values are words in small letters with hyphens."}
	return out, nil
}

// described makes everything but the version, once for all: the caller gets a copy of the top level.
func described() object {
	made := descriptionOnce()
	out := object{}
	for k, v := range made {
		out[k] = v
	}
	return out
}

var descriptionOnce = sync.OnceValue(func() object {
	d := &description{schemas: object{}, types: map[string]reflect.Type{}}
	problem := d.schema(of[problem](), reflect.StructTag(""))
	paths := object{}
	for path, methods := range api {
		if !strings.HasPrefix(path, v1+"/") {
			continue
		}
		at := object{}
		for method, e := range methods {
			at[strings.ToLower(method)] = d.operation(e)
		}
		paths[path] = at
	}
	return object{
		"openapi": "3.1.0", "servers": []object{object{"url": "/"}}, "paths": paths,
		"components": object{
			"schemas":   d.schemas,
			"responses": object{"Problem": object{"description": "What is wrong, for people in detail", "content": object{"application/problem+json": object{"schema": problem}}}},
			"securitySchemes": object{
				"token":   object{"type": "http", "scheme": "bearer", "description": "An API token from Settings, Access."},
				"session": object{"type": "apiKey", "in": "cookie", "name": "__Host-flawforge", "description": "Someone who is signed in, on a page of FlawForge."},
			},
		},
	}
})

type description struct {
	schemas object
	types   map[string]reflect.Type
}

var whoText = map[who]string{readers: "For everyone who is signed in", analysts: "For analysts and administrators", admins: "For administrators", accountAdmins: "For administrators, where FlawForge has accounts of its own", anybody: "For everyone"}

func (d *description) operation(e *entry) object {
	who, security, token := whoText[e.who], []object{object{"session": []string{}}}, object{"token": []string{}}
	if e.scripts {
		who, security = who+", and for a token for reports", append(security, token)
	} else if e.who == readers && !e.changes() {
		who, security = who+", and for a token that reads", append(security, token)
	} else if e.who == anybody {
		security = []object{}
	}
	out := object{"summary": e.about, "description": who + ".", "security": security, "operationId": operationID(e), "tags": []string{strings.Split(strings.TrimPrefix(e.path(), v1+"/"), "/")[0]}}

	params := []object{}
	for part := range strings.SplitSeq(e.path(), "/") {
		if name, ok := strings.CutPrefix(part, "{"); ok {
			name = strings.TrimSuffix(name, "}")
			about := map[string]string{"cve": "Such as CVE-2027-1234.", "id": "The id in the list.", "key": "The key in the list.", "username": "The user name."}[name]
			if strings.Contains(e.path(), "/hosts/{id}") || strings.Contains(e.path(), "/assets/{id}") {
				about = "The id in the list. When a proxy refuses an encoded slash, write ~1 for / and ~0 for ~."
			}
			params = append(params, object{"name": name, "in": "path", "required": true, "description": about, "schema": object{"type": "string"}})
		}
	}
	for i := range e.params {
		params = append(params, e.params[i].describe())
	}
	if len(params) > 0 {
		out["parameters"] = params
	}
	if e.takes != nil {
		out["requestBody"] = object{"required": true, "content": object{"application/json": object{"schema": d.schema(e.takes, "")}}}
	} else if e.upload {
		out["requestBody"] = object{"required": true, "content": object{"application/octet-stream": object{"schema": object{}}}}
	}

	status := e.status
	if status == 0 {
		status = http.StatusOK
	}
	good := object{"description": http.StatusText(status)}
	switch {
	case e.gives != nil:
		good["content"] = object{"application/json": object{"schema": d.schema(e.gives, "")}}
	case e.kind != "":
		kind, _, _ := strings.Cut(e.kind, ";")
		good["content"] = object{kind: object{"schema": object{}}}
	}
	if status == http.StatusCreated {
		good["headers"] = object{"Location": object{"description": "The address of what is new, when it is one thing.", "schema": object{"type": "string"}}}
	}
	answers := object{strconv.Itoa(status): good}
	for _, code := range e.errors() {
		answers[strconv.Itoa(code)] = object{"$ref": "#/components/responses/Problem"}
	}
	out["responses"] = answers
	return out
}

// errors are the statuses of what can go wrong.
func (e *entry) errors() []int {
	out := append([]int{http.StatusServiceUnavailable}, e.codes...)
	if e.who == anybody {
		return out
	}
	out = append(out, http.StatusUnauthorized, http.StatusForbidden, http.StatusBadRequest)
	if strings.Contains(e.path(), "{") || strings.HasPrefix(e.path(), v1+"/demo") || strings.HasSuffix(e.path(), "/test-message") {
		out = append(out, http.StatusNotFound)
	}
	if e.changes() {
		out = append(out, http.StatusTooManyRequests)
	}
	if e.takes != nil {
		out = append(out, http.StatusRequestEntityTooLarge)
	}
	return out
}

func operationID(e *entry) string {
	out := strings.ToLower(e.method())
	for word := range strings.FieldsFuncSeq(strings.TrimPrefix(e.path(), v1), func(r rune) bool { return !unicode.IsLetter(r) }) {
		out += upperFirst(word)
	}
	return out
}

func upperFirst(text string) string { return strings.ToUpper(text[:1]) + text[1:] }

func (p *param) describe() object {
	schema := object{"type": "string"}
	switch {
	case p.yes:
		schema = object{"type": "boolean"}
	case p.words != nil:
		schema["enum"] = p.words
	case p.day:
		schema["format"] = "date"
	case p.to > 0:
		schema = object{"type": "integer", "minimum": p.from, "maximum": p.to}
	}
	out := object{"name": p.name, "in": "query", "description": p.about, "schema": schema}
	if p.many {
		out["schema"], out["style"], out["explode"] = object{"type": "array", "items": schema}, "form", false
	}
	if p.needed {
		out["required"] = true
	}
	return out
}

// schema describes a type. Structs go to the components under their name.
func (d *description) schema(t reflect.Type, tag reflect.StructTag) object {
	switch t {
	case of[triage.Level]():
		return object{"type": "string", "enum": append(wordsOf(triage.Levels), strings.Fields(tag.Get("also"))...)}
	case of[triage.State]():
		return object{"type": "string", "enum": append(wordsOf(triage.States), strings.Fields(tag.Get("also"))...)}
	case of[triage.Status]():
		return object{"type": "string", "enum": wordsOf(app.Statuses)}
	case of[time.Time]():
		return object{"type": "string", "format": "date-time"}
	}
	switch t.Kind() {
	case reflect.Pointer:
		inner := d.schema(t.Elem(), tag)
		if kind, ok := inner["type"].(string); ok && inner["enum"] == nil {
			inner["type"] = []string{kind, "null"}
			return inner
		}
		return object{"anyOf": []object{inner, object{"type": "null"}}}
	case reflect.String:
		return object{"type": "string"}
	case reflect.Bool:
		return object{"type": "boolean"}
	case reflect.Int:
		return object{"type": "integer"}
	case reflect.Float64:
		return object{"type": "number"}
	case reflect.Array:
		return object{"type": "array", "items": d.schema(t.Elem(), ""), "minItems": t.Len(), "maxItems": t.Len()}
	case reflect.Slice:
		if t.Elem().Kind() == reflect.Uint8 {
			return object{} // JSON that is passed on
		}
		return object{"type": "array", "items": d.schema(t.Elem(), "")}
	case reflect.Map:
		return object{"type": "object", "additionalProperties": d.schema(t.Elem(), "")}
	case reflect.Struct:
		if t.Name() == "" {
			return d.fields(t)
		}
		name := nameOf(t)
		if d.types[name] == nil {
			d.types[name] = t
			d.schemas[name] = d.fields(t)
		} else if d.types[name] != t {
			panic("two types are called " + name)
		}
		return object{"$ref": "#/components/schemas/" + name}
	}
	panic("no schema for " + t.String())
}

// someOf describes a struct of which a request has only what changes, and null for what goes back.
func (d *description) someOf(t reflect.Type) object {
	properties := object{}
	for i := range t.NumField() {
		f := t.Field(i)
		inner := d.schema(f.Type, f.Tag)
		switch f.Type.Kind() {
		case reflect.Struct:
			inner = d.someOf(f.Type)
		case reflect.Slice:
			if f.Type.Elem().Kind() == reflect.Struct {
				inner = object{"type": "array", "items": d.someOf(f.Type.Elem())}
			}
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		properties[name] = object{"anyOf": []object{inner, object{"type": "null"}}}
	}
	return object{"type": "object", "properties": properties}
}

// nameOf makes Vulnerability of vulnerability, and HostWithList of a page with these.
func nameOf(t reflect.Type) string {
	name, inner, ok := strings.Cut(t.Name(), "[")
	if !ok {
		return upperFirst(name)
	}
	inner = strings.TrimSuffix(inner, "]")
	return upperFirst(inner[strings.LastIndex(inner, ".")+1:]) + "List"
}

// fields describes a struct as package json writes it: the fields of an embedded one belong to it, unless there is one
// with the same name further out.
func (d *description) fields(t reflect.Type) object {
	properties, required, known := object{}, []string{}, map[string]bool{}
	for level := []reflect.Type{t}; len(level) > 0; {
		var next []reflect.Type
		found := map[string]bool{}
		for _, t := range level {
			for i := range t.NumField() {
				f := t.Field(i)
				name, options, _ := strings.Cut(f.Tag.Get("json"), ",")
				inner := f.Type
				if inner.Kind() == reflect.Pointer {
					inner = inner.Elem()
				}
				if f.Anonymous && name == "" && inner.Kind() == reflect.Struct {
					next = append(next, inner)
					continue
				}
				if !f.IsExported() || name == "-" || name == "" || known[name] || found[name] {
					continue
				}
				found[name] = true
				if f.Type == of[*none]() {
					continue
				}
				schema := d.schema(f.Type, f.Tag)
				if f.Tag.Get("like") == "settings" {
					schema = d.someOf(of[config.Settings]())
				}
				if about := f.Tag.Get("about"); about != "" {
					schema["description"] = about
				}
				properties[name] = schema
				if !strings.Contains(options, "omit") {
					required = append(required, name)
				}
			}
		}
		for name := range found {
			known[name] = true
		}
		level = next
	}
	slices.Sort(required)
	return object{"type": "object", "properties": properties, "required": required}
}
