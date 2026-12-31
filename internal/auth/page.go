package auth

import (
	_ "embed"
	"io"
	"net/http"
	"net/url"
	"strings"
)

//go:embed signin.html
var signinPage string

var pageStart, pageEnd, _ = strings.Cut(signinPage, "<!-- form -->")

var escape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;").Replace

// form is the part of the sign-in page that depends on the settings.
func (c *Config) form(message, next string) string {
	if next = "?next=" + url.QueryEscape(next); next == "?next=%2F" {
		next = ""
	}
	var b strings.Builder
	b.WriteString("<h1>Sign in</h1>")
	if message != "" {
		b.WriteString(`<div class="signin-error" role="alert">` + escape(message) + "</div>")
	}
	focus, button := " autofocus", "btn primary wide"
	if c.SSO {
		focus, button = "", "btn wide"
		b.WriteString(`<a class="btn primary wide" href="/login/sso` + next + `">Continue with ` + escape(c.name) + "</a>")
		if c.Local {
			b.WriteString(`<div class="divider"><span>or with a FlawForge account</span></div>`)
		}
	}
	if c.Local {
		b.WriteString(`<form method="post" action="/login` + next + `"><label>User name<input name="username" autocomplete="username" required maxlength="64"` + focus +
			`></label><label>Password<input name="password" type="password" autocomplete="current-password" required maxlength="200"></label><button class="` + button +
			`" type="submit">Sign in</button></form>`)
	}
	return b.String()
}

func (v *visit) page(message string, status int) error {
	page := pageStart + v.cfg.form(message, v.next()) + pageEnd
	if v.Dress != nil {
		page = v.Dress(page)
	}
	v.w.Header().Set("Content-Type", "text/html; charset=utf-8")
	v.w.Header().Set("Cache-Control", "no-store")
	v.w.WriteHeader(status)
	// The client may be gone; there is nobody left to tell.
	io.WriteString(v.w, page)
	return nil
}

func (v *visit) location(to string, status int) error {
	v.w.Header().Set("Location", to)
	v.w.WriteHeader(status)
	return nil
}

// The __Host- prefix makes browsers refuse this cookie from other hosts of the domain and without HTTPS.
const cookieName = "__Host-flawforge"

// setCookie with seconds below zero removes the cookie.
func (v *visit) setCookie(id string, seconds int) {
	http.SetCookie(v.w, &http.Cookie{Name: cookieName, Value: id, Path: "/", MaxAge: seconds, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}
