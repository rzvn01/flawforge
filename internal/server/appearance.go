package server

import (
	"bytes"
	"context"
	"html"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
)

// How the pages look: everybody chooses for themselves, and what they leave open is as the administrator set it for all.
// The server writes it into the pages, so that they are right before the first script and the first answer.

// ownLook is what somebody chose. What is null is as for everybody.
type ownLook struct {
	Look     *string `json:"look,omitempty" about:"flawforge, blue, contrast or quiet."`
	Mode     *string `json:"mode,omitempty" about:"light, dark, or system for that of the computer."`
	Density  *string `json:"density,omitempty" about:"compact or comfortable."`
	Layout   *string `json:"layout,omitempty" about:"classic, dashboard or workbench."`
	Language *string `json:"language,omitempty" about:"auto for that of the browser, or a code such as de."`
	Overview *string `json:"overview,omitempty" about:"The blocks of Overview in their order, each with a width of 1 to 3, such as figures:3 next:2 todo:1. A dash: none."`
}

type currentLook struct {
	Own      ownLook           `json:"own"`
	Everyone config.Appearance `json:"everyone" about:"What the administrator set for everybody, also for the sign-in page."`
	Logo     *string           `json:"logo" about:"The address of the logo of the organization."`
}

func (s *Server) appearanceOf(ctx context.Context, actor string) (out currentLook, err error) {
	settings, _ := s.settings()
	out.Everyone, out.Logo = settings.Appearance, s.logoAddress(ctx)
	if actor != "" {
		var own *store.Look
		if own, err = s.db.Look(ctx, actor); own != nil {
			out.Own = ownLook{optional(own.Look), optional(own.Mode), optional(own.Density), optional(own.Layout), optional(own.Language), optional(own.Overview)}
		}
	}
	return out, err
}

func (s *Server) showLook(c *call) (any, error) { return s.appearanceOf(c.ctx(), c.user.Actor) }

func (s *Server) chooseLook(c *call) (any, error) {
	in, own := c.in.(*ownLook), store.Look{}
	for _, x := range []struct {
		name   string
		chosen *string
		words  []string
		to     *string
	}{{"look", in.Look, config.Looks, &own.Look}, {"mode", in.Mode, config.Modes, &own.Mode}, {"density", in.Density, config.Densities, &own.Density}, {"layout", in.Layout, config.Layouts, &own.Layout}, {"language", in.Language, config.Languages, &own.Language}} {
		if x.chosen == nil {
			continue
		}
		if !slices.Contains(x.words, *x.chosen) {
			return nil, errorf(bad, "%s is one of %s", x.name, strings.Join(x.words, ", "))
		}
		*x.to = *x.chosen
	}
	if in.Overview != nil {
		if err := config.CheckBlocks(*in.Overview); err != nil {
			return nil, errorf(bad, "%s", err)
		}
		own.Overview = *in.Overview
	}
	if err := s.db.SaveLook(c.ctx(), c.user.Actor, own); err != nil {
		return nil, err
	}
	return s.showLook(c)
}

const (
	pageBegins = `<html lang="en">`
	ownerPlace = `<!-- organization -->`
)

// dress writes into a page how it looks for somebody, or for strangers. A page opens also when that is not known.
func (s *Server) dress(ctx context.Context, page []byte, actor string) []byte {
	a, err := s.appearanceOf(ctx, actor)
	if err != nil {
		slog.Warn("The look of a page could not be read", failure(err)...)
	}
	var own []string
	pick := func(name string, chosen *string, everyone string) string {
		if chosen == nil {
			return everyone
		}
		own = append(own, name)
		return *chosen
	}
	attributes := [][2]string{{"look", pick("look", a.Own.Look, a.Everyone.Look)}, {"mode", pick("mode", a.Own.Mode, a.Everyone.Mode)}, {"density", pick("density", a.Own.Density, a.Everyone.Density)}, {"layout", pick("layout", a.Own.Layout, a.Everyone.Layout)}, {"language", pick("language", a.Own.Language, a.Everyone.Language)},
		{"overview", pick("overview", a.Own.Overview, a.Everyone.Overview)},
		{"chosen", strings.Join(own, " ")}, {"accent", a.Everyone.Accent}, {"organization", a.Everyone.Organization}}
	if a.Logo != nil {
		attributes = append(attributes, [2]string{"logo", *a.Logo})
	}
	if actor == "" {
		attributes = append(attributes, [2]string{"page", "signin"})
	}
	var tag strings.Builder
	tag.WriteString(strings.TrimSuffix(pageBegins, ">"))
	for _, x := range attributes {
		if x[1] != "" {
			tag.WriteString(` data-` + x[0] + `="` + html.EscapeString(x[1]) + `"`)
		}
	}
	page = bytes.Replace(page, []byte(pageBegins), []byte(tag.String()+">"), 1)
	return bytes.Replace(page, []byte(ownerPlace), []byte(ownerLine(a)), 1)
}

// dressSignIn does the same for the sign-in page, which package auth writes.
func (s *Server) dressSignIn() {
	s.auth.Dress = func(page string) string { return string(s.dress(s.quit, []byte(page), "")) }
}

// ownerLine is the organization on the sign-in page, which has no app to draw it.
func ownerLine(a currentLook) string {
	line := ""
	if a.Logo != nil {
		line = `<img src="` + html.EscapeString(*a.Logo) + `" alt="">`
	}
	if a.Everyone.Organization != "" {
		line += `<span>` + html.EscapeString(a.Everyone.Organization) + `</span>`
	}
	if line != "" {
		line = `<p class="organization">` + line + `</p>`
	}
	return line
}

// The logo is in the database for every replica. The history of the settings says when it changed.
const (
	logoSetting = "logo"
	logoBlob    = "brand:logo"
	logoPath    = "/brand/logo"
)

type logo struct {
	Kind string `json:"kind"`
	Data []byte `json:"data"`
}

// logos keeps the logo that was read last, or that there is none.
type logos struct {
	mu   sync.Mutex
	at   string
	logo *logo
}

func (s *Server) logo(ctx context.Context) (now *logo, at string, err error) {
	saves := s.db.Settings()
	if at = saves.Place(logoSetting); at == "" {
		return nil, "", nil
	}
	s.logos.mu.Lock()
	defer s.logos.mu.Unlock()
	if s.logos.at == at {
		return s.logos.logo, at, nil
	}
	read := &logo{}
	saved, err := s.db.LoadBlob(ctx, logoBlob, read)
	if err != nil {
		return nil, at, err
	}
	if saved.IsZero() {
		read = nil
	}
	s.logos.at, s.logos.logo = at, read
	return read, at, nil
}

func (s *Server) logoAddress(ctx context.Context) *string {
	l, at, err := s.logo(ctx)
	if err != nil {
		slog.Warn("The logo could not be read", failure(err)...)
	}
	if l == nil {
		return nil
	}
	return optional(logoPath + "?" + url.Values{"at": {at}}.Encode())
}

// serveLogo answers strangers too, because the sign-in page shows it. Whatever is in the file, it cannot run a script
// or load anything, also when somebody opens its address.
func (s *Server) serveLogo(w http.ResponseWriter, r *http.Request) {
	a := asAnswer(w)
	a.group = "static"
	if s.public != nil {
		a.WriteHeader(missing)
		return
	}
	l, at, err := s.logo(r.Context())
	if err != nil || l == nil {
		a.WriteHeader(missing)
		return
	}
	h := a.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; sandbox")
	h.Set("Content-Disposition", "inline")
	cache := "no-cache"
	if r.URL.Query().Get("at") == at {
		cache = "public, max-age=31536000, immutable" // another logo has another address
	}
	a.send(file{kind: l.Kind, cache: cache, data: l.Data}, http.StatusOK)
}

func (s *Server) uploadLogo(c *call) (any, error) {
	data, err := s.uploadUpTo(c, mostLogo, "The logo can have up to 100 KB")
	if err != nil {
		return nil, err
	}
	kind, err := logoKind(data)
	if err != nil {
		return nil, err
	}
	if err := s.auth.Still(c.ctx(), c.user); err != nil {
		return nil, err
	}
	if err := s.db.SaveBlob(c.ctx(), logoBlob, logo{kind, data}); err != nil {
		return nil, err
	}
	return s.logoChanged(c, "Logo uploaded")
}

func (s *Server) removeLogo(c *call) (any, error) {
	if err := s.db.DropBlob(c.ctx(), logoBlob); err != nil {
		return nil, err
	}
	_, err := s.logoChanged(c, "Logo removed")
	return nil, err
}

func (s *Server) logoChanged(c *call, msg string) (any, error) {
	if err := s.recordUpload(c, logoSetting); err != nil {
		return nil, err
	}
	s.note(c, msg)
	return s.showLook(c)
}
