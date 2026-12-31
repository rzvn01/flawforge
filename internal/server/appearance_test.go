package server

import (
	"bytes"
	"image"
	"image/png"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/store"
)

// tagOf is the first tag of a page, which says how it looks.
func (p *person) tagOf(s *Server, path string) string {
	p.t.Helper()
	w := p.send(s, http.MethodGet, path, "", nil)
	_, after, _ := strings.Cut(w.Body.String(), "<html ")
	tag, _, _ := strings.Cut(after, ">")
	return tag
}

func has(t *testing.T, what, text string, wanted ...string) {
	t.Helper()
	for _, w := range wanted {
		if !strings.Contains(text, w) {
			t.Errorf("%s: no %s in %s", what, w, text)
		}
	}
}

func TestLooks(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "admin", "ben": "analyst", "rita": "reader"})
	s.dressSignIn()
	ana, rita, nobody := by["ana"], by["rita"], by["nobody"]
	has(t, "at the start", rita.tagOf(s, "/overview"), `data-look="flawforge"`, `data-mode="system"`, `data-density="compact"`)

	rita.v1(s, "PUT /me/appearance", object{"look": "contrast", "density": "comfortable"}, 200)
	has(t, "chosen", rita.tagOf(s, "/hosts"), `data-look="contrast"`, `data-mode="system"`, `data-density="comfortable"`, `data-chosen="look density"`)
	has(t, "of another person", by["ben"].tagOf(s, "/hosts"), `data-look="flawforge"`)
	has(t, "of strangers", nobody.tagOf(s, "/hosts"), `data-look="flawforge"`, `data-page="signin"`)
	for _, wrong := range []object{{"look": "pink"}, {"mode": ""}, {"density": "Compact"}, {"accent": "#000000"}} {
		if w := rita.send(s, "PUT", v1+"/me/appearance", "application/json", encodedFor(wrong)); w.Code != 400 {
			t.Errorf("%v: %d", wrong, w.Code)
		}
	}
	nobody.v1(s, "PUT /me/appearance", object{"look": "quiet"}, 401)
	by["token"].v1(s, "PUT /me/appearance", object{"look": "quiet"}, 403)

	// The layout, and the blocks of Overview.
	rita.v1(s, "PUT /me/appearance", object{"look": "contrast", "density": "comfortable", "layout": "workbench", "overview": "next:2 view=ab-1:1 figures:3"}, 200)
	has(t, "arranged", rita.tagOf(s, "/overview"), `data-layout="workbench"`, `data-overview="next:2 view=ab-1:1 figures:3"`, `data-chosen="look density layout overview"`)
	for _, wrong := range []string{"next", "next:4", "next:1 next:2", "nothing:1", "next:1  todo:1", "view=:1", `next:1"`, strings.Repeat("next:1 ", 31)} {
		rita.v1(s, "PUT /me/appearance", object{"overview": wrong}, 400)
	}
	rita.v1(s, "PUT /me/appearance", object{"overview": "-"}, 200)
	rita.v1(s, "PUT /me/appearance", object{"look": "contrast", "density": "comfortable"}, 200)
	for _, x := range []struct {
		overview string
		want     int
		says     string
	}{{"view=ab-1:1", 400, "belongs to one person"}, {"", 400, "Nothing changed"}, {"todo:1 next:3", 200, ""}, {"todo:1 next:3", 400, "Nothing changed"}, {"", 200, ""}} {
		before := s.db.Settings().N
		w := ana.send(s, "PATCH", v1+"/settings", "application/json", encodedFor(object{"values": object{"appearance": object{"overview": x.overview}}, "revision": before}))
		if w.Code != x.want || !strings.Contains(w.Body.String(), x.says) {
			t.Errorf("for all, %q: %d %s", x.overview, w.Code, w.Body)
		}
		if saved := s.db.Settings().N - before; saved != map[int]int{200: 1}[w.Code] { // the history has no line about nothing
			t.Errorf("for all, %q: %d lines in the history", x.overview, saved)
		}
	}

	// The administrator sets it for all, and nobody else can. What somebody chose stays.
	all := object{"values": object{"appearance": object{"look": "blue", "mode": "dark", "accent": "#0B5FA5", "organization": `Example "A" & Sons`}}, "revision": s.db.Settings().N}
	rita.v1(s, "PATCH /settings", all, 403)
	by["ben"].v1(s, "PATCH /settings", all, 403)
	ana.v1(s, "PATCH /settings", all, 200)
	named := `data-organization="Example &#34;A&#34; &amp; Sons"`
	has(t, "for all", by["ben"].tagOf(s, "/"), `data-look="blue"`, `data-mode="dark"`, `data-accent="#0b5fa5"`, named)
	has(t, "for strangers", nobody.tagOf(s, "/"), `data-look="blue"`, `data-mode="dark"`, named)
	has(t, "a wrong address", nobody.tagOf(s, "/nothing"), `data-look="blue"`)
	has(t, "chosen before", rita.tagOf(s, "/"), `data-look="contrast"`, `data-mode="dark"`)
	rita.v1(s, "PUT /me/appearance", object{"look": nil}, 200)
	has(t, "given back", rita.tagOf(s, "/"), `data-look="blue"`, `data-density="compact"`)

	for accent, want := range map[string]string{"#ffcc00": "1.5 to 1", "#767676": "", "#777777": "4.4 to 1", "red": "written like", "#0b5fa5;x": "written like"} {
		w := ana.send(s, "PATCH", v1+"/settings", "application/json", encodedFor(object{"values": object{"appearance": object{"accent": accent}}, "revision": s.db.Settings().N}))
		if (w.Code == 200) != (want == "") || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: %d %s", accent, w.Code, w.Body)
		}
	}
	for _, wrong := range []object{{"organization": "<b>"}, {"organization": strings.Repeat("x", 61)}, {"look": 1}, {"colour": "x"}, {"mode": "night"}} {
		ana.v1(s, "PATCH /settings", object{"values": object{"appearance": wrong}, "revision": s.db.Settings().N}, 400)
	}

	// An account of the same name later starts anew.
	rita.v1(s, "PUT /me/appearance", object{"look": "quiet"}, 200)
	ana.v1(s, "DELETE /users/rita", nil, 204)
	if l, err := s.db.Look(t.Context(), "local:rita"); l != nil || err != nil {
		t.Errorf("left behind: %v %v", l, err)
	}
}

func encodedFor(v any) []byte {
	data, _ := encoded(v)
	return data
}

const plainSVG = `<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 9 9"><style>.a{fill:url(#g)}</style><defs><linearGradient id="g"/></defs><path class="a" d="M0 0h9v9z" onclickk=""/><use xlink:href="#g"/></svg>`

func TestLogo(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "admin", "ben": "analyst"})
	s.dressSignIn()
	upload := func(who string, data []byte) (int, string) {
		w := by[who].send(s, "PUT", v1+"/settings/logo", "application/octet-stream", data)
		s.limits = limiter{}
		return w.Code, w.Body.String()
	}
	good := []byte(strings.Replace(plainSVG, ` onclickk=""`, "", 1))
	if code, _ := upload("ben", good); code != 403 {
		t.Errorf("an analyst: %d", code)
	}
	equal(t, "before", by["nobody"].send(s, "GET", logoPath, "", nil).Code, 404)
	if code, text := upload("ana", good); code != 200 {
		t.Fatal(code, text)
	}
	page := by["nobody"].send(s, "GET", "/", "", nil).Body.String()
	_, after, _ := strings.Cut(page, `<img src="`)
	address, _, _ := strings.Cut(after, `"`)
	w := by["nobody"].send(s, "GET", address, "", nil)
	equal(t, "for strangers", []any{w.Code, w.Header().Get("Content-Type"), w.Header().Get("X-Content-Type-Options"), w.Body.String() == string(good)}, "[200 image/svg+xml nosniff true]")
	if policy := w.Header().Values("Content-Security-Policy"); len(policy) != 1 || !strings.Contains(policy[0], "default-src 'none'") || !strings.HasSuffix(policy[0], "; sandbox") {
		t.Errorf("the logo could run something: %q", policy)
	}
	has(t, "in the app", by["ben"].tagOf(s, "/"), "data-logo=")

	inside := func(what string) []byte { return []byte(strings.Replace(string(good), "</svg>", what+"</svg>", 1)) }
	for name, data := range map[string][]byte{
		"script": inside(`<script>alert(1)</script>`), "on": inside(`<g onload="alert(1)"/>`), "ON": inside(`<g OnLoad="alert(1)"/>`), "link": inside(`<a href="#x"/>`), "href": inside(`<use href="javascript:alert(1)"/>`), "outside": inside(`<use xlink:href="https://example.org/x.svg#a"/>`),
		"html": inside(`<foreignObject><p xmlns="http://www.w3.org/1999/xhtml"/></foreignObject>`), "other language": inside(`<script xmlns="http://www.w3.org/1999/xhtml"/>`), "path of html": inside(`<path xmlns="http://www.w3.org/1999/xhtml"/>`), "animation": inside(`<set attributeName="href" to="javascript:alert(1)"/>`), "picture": inside(`<image href="#a"/>`),
		"parted by a comment": inside(`<style>a{b:ur<!-- x -->l(//x)}</style>`), "after an element": inside(`<style><title/>a{b:url(//x)}</style>`), "parted by CDATA": inside(`<style>a{b:ur<![CDATA[l(//x)}]]></style>`), "source": inside(`<style>a{b:src("//x")}</style>`),
		"import": inside(`<style>@import "https://example.org"</style>`), "address": inside(`<g style="fill:url( 'https://example.org')"/>`), "hidden": inside(`<g style="fill:u\72l(https://example.org)"/>`), "CDATA": inside(`<style><![CDATA[a{b:url(//x)}]]></style>`), "base": inside(`<g xml:base="https://example.org"/>`),
		"style sheet": []byte(`<?xml-stylesheet href="https://example.org"?>` + strings.TrimPrefix(string(good), `<?xml version="1.0"?>`)), "entity": []byte(`<!DOCTYPE svg [<!ENTITY x "y">]>` + strings.TrimPrefix(string(good), `<?xml version="1.0"?>`)), "two": append(bytes.Clone(good), `<svg xmlns="http://www.w3.org/2000/svg"/>`...),
		"no space": []byte(`<svg/>`), "page": []byte(`<html><body/></html>`), "nothing in it": []byte(" "), "cut": good[:len(good)-3], "damaged": []byte("\x89PNG\r\n\x1a\nxxxx"), "wide characters": []byte("\xff\xfe<\x00s\x00"), "too large": bytes.Repeat([]byte("x"), mostLogo+1), "unknown": []byte(plainSVG),
	} {
		code, text := upload("ana", data)
		if want := map[bool]int{true: 413, false: 400}[name == "too large"]; code != want {
			t.Errorf("%s: %d %s", name, code, text)
		}
	}

	var picture bytes.Buffer
	ok(t, png.Encode(&picture, image.NewGray(image.Rect(0, 0, 40, 20))))
	if code, text := upload("ana", picture.Bytes()); code != 200 {
		t.Fatal(code, text)
	}
	equal(t, "a picture", by["ben"].send(s, "GET", logoPath, "", nil).Header().Get("Content-Type"), "image/png")
	picture.Reset()
	ok(t, png.Encode(&picture, image.NewGray(image.Rect(0, 0, widestPNG+1, 1))))
	if code, _ := upload("ana", picture.Bytes()); code != 400 {
		t.Errorf("too wide: %d", code)
	}
	by["ana"].v1(s, "DELETE /settings/logo", nil, 204)
	equal(t, "removed", by["ben"].send(s, "GET", logoPath, "", nil).Code, 404)
	if strings.Contains(by["ben"].tagOf(s, "/"), "data-logo") {
		t.Error("the page still shows it")
	}
}

// What was chosen through one replica applies on the other.
func TestLooksOfReplicas(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1"}})
	c, file := liveSettings(t, x, map[string]string{"APPEARANCE": `{"look":"quiet"}`}), filepath.Join(t.TempDir(), "shared.sqlite")
	a, b := onFile(t, c, file, "a"), onFile(t, c, file, "b")
	readNow(t, a, "one")
	readNow(t, b, "one")
	me := &person{t: t}
	has(t, "configured", me.tagOf(b, "/"), `data-look="quiet"`)
	me.v1(a, "PUT /me/appearance", object{"mode": "dark"}, 200)
	has(t, "chosen elsewhere", me.tagOf(b, "/"), `data-mode="dark"`, `data-look="quiet"`)
	if w := me.send(a, "PUT", v1+"/settings/logo", "application/octet-stream", []byte(strings.Replace(plainSVG, ` onclickk=""`, "", 1))); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	me.v1(b, "GET /summary", nil, 200)
	equal(t, "the logo", me.send(b, "GET", logoPath, "", nil).Code, 200)

	// A database that does not answer keeps nobody from the page.
	page := string(a.dress(t.Context(), []byte(pageBegins+ownerPlace), "x"))
	has(t, "page", page, `data-look="quiet"`)
	ok(t, a.db.SaveLook(t.Context(), "x", store.Look{Look: "contrast"}))
	has(t, "own", string(a.dress(t.Context(), []byte(pageBegins), "x")), `data-look="contrast"`)
}
