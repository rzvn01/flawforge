package auth

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// provider signs people in with the OpenID Connect authorization code flow.
type provider struct {
	*oidc.Provider
	oauth         oauth2.Config
	client        *http.Client
	issuer        string
	namesInAnswer bool // the provider adds its issuer to every answer
}

// smallAnswers cuts what the provider sends after 1 MB, because the library reads all of it into memory.
type smallAnswers struct{ http.RoundTripper }

func (s smallAnswers) RoundTrip(r *http.Request) (*http.Response, error) {
	answer, err := s.RoundTripper.RoundTrip(r)
	if err == nil {
		answer.Body = struct {
			io.Reader
			io.Closer
		}{io.LimitReader(answer.Body, 1<<20), answer.Body}
	}
	return answer, err
}

func discover(ctx context.Context, c *Config, origin string, client *http.Client) (*provider, error) {
	own := http.Client{}
	if client != nil {
		own = *client
	}
	own.Timeout = 30 * time.Second
	own.Transport = smallAnswers{cmp.Or(own.Transport, http.DefaultTransport)}
	// A redirect could carry the client secret or the code to another server.
	own.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ctx = oidc.ClientContext(ctx, &own)

	issuer := strings.TrimSuffix(c.issuer, "/.well-known/openid-configuration")
	found, err := oidc.NewProvider(ctx, issuer)
	// Some providers name themselves with a slash at the end, and people often leave it out.
	var other *oidc.IssuerMismatchError
	if errors.As(err, &other) && strings.TrimSuffix(other.Discovered, "/") == strings.TrimSuffix(issuer, "/") {
		found, err = oidc.NewProvider(ctx, other.Discovered)
	}
	if err != nil {
		return nil, fmt.Errorf("sign-in provider: %w", err)
	}
	var more struct {
		Issuer        string `json:"issuer"`
		Keys          string `json:"jwks_uri"`
		NamesInAnswer bool   `json:"authorization_response_iss_parameter_supported"`
	}
	if err := found.Claims(&more); err != nil {
		return nil, fmt.Errorf("sign-in provider: %w", err)
	}
	end := found.Endpoint()
	for _, address := range []string{end.AuthURL, end.TokenURL, more.Keys} {
		if !strings.HasPrefix(address, "https://") {
			return nil, errors.New("sign-in provider: an address without HTTPS")
		}
	}
	end.AuthStyle = oauth2.AuthStyleInParams
	return &provider{
		Provider:      found,
		oauth:         oauth2.Config{ClientID: c.clientID, ClientSecret: c.clientSecret, Endpoint: end, RedirectURL: origin + "/callback", Scopes: c.scopes},
		client:        &own,
		issuer:        more.Issuer,
		namesInAnswer: more.NamesInAnswer,
	}, nil
}

func (p *provider) start() (to string, c *Checks) {
	c = &Checks{State: random(32), Nonce: random(32), Verifier: oauth2.GenerateVerifier()}
	return p.oauth.AuthCodeURL(c.State, oidc.Nonce(c.Nonce), oauth2.S256ChallengeOption(c.Verifier)), c
}

// finish exchanges the code in the answer for an ID token and returns its claims.
func (p *provider) finish(ctx context.Context, answer url.Values, c *Checks, now func() time.Time) (map[string]any, time.Time, error) {
	refuse := func(why string) (map[string]any, time.Time, error) { return nil, time.Time{}, errors.New(why) }
	for _, name := range []string{"state", "iss", "code", "error"} {
		if len(answer[name]) > 1 {
			return refuse("a parameter was given twice")
		}
	}
	if c.State == "" || c.Nonce == "" || c.Verifier == "" || answer.Get("state") != c.State {
		return refuse("wrong state")
	}
	if iss := answer.Get("iss"); iss != p.issuer && (iss != "" || p.namesInAnswer) {
		return refuse("the answer is from another provider")
	}
	if answer.Get("error") != "" || answer.Get("code") == "" || answer.Has("id_token") || answer.Has("token") || answer.Has("response") {
		return refuse("no code")
	}
	ctx = oidc.ClientContext(ctx, p.client)
	tokens, err := p.oauth.Exchange(ctx, answer.Get("code"), oauth2.VerifierOption(c.Verifier))
	if err != nil {
		return nil, time.Time{}, err
	}
	// A new verifier each time reads the keys again, so a key that the provider withdrew is refused at once.
	raw, _ := tokens.Extra("id_token").(string)
	id, err := p.VerifierContext(ctx, &oidc.Config{ClientID: p.oauth.ClientID, Now: now}).Verify(ctx, raw)
	if err != nil {
		return nil, time.Time{}, err
	}
	var claims map[string]any
	if err := id.Claims(&claims); err != nil {
		return nil, time.Time{}, err
	}
	// The library leaves these to its caller.
	if id.Nonce != c.Nonce {
		return refuse("wrong nonce")
	}
	if id.Subject == "" || claims["iat"] == nil {
		return refuse("a claim is missing")
	}
	if len(id.Audience) > 1 && claims["azp"] != p.oauth.ClientID {
		return refuse("the token is for another client")
	}
	if from, ok := claims["nbf"].(float64); ok && from > float64(now().Unix()+30) {
		return refuse("the token is not valid yet")
	}
	return claims, id.Expiry, nil
}

// claimAt reads a claim by its dotted path, for providers that nest roles (realm_access.roles).
func claimAt(claims map[string]any, path string) any {
	var v any = claims
	for key := range strings.SplitSeq(path, ".") {
		m, _ := v.(map[string]any)
		v = m[key]
	}
	return v
}

func claimText(claims map[string]any, name string) string {
	text, _ := claims[name].(string)
	return text
}

// claimList reads a claim that is a list, or a text with spaces or commas between the values.
func claimList(v any) []string {
	out := []string{}
	switch v := v.(type) {
	case string:
		out = append(out, strings.FieldsFunc(v, func(r rune) bool { return r == ' ' || r == ',' })...)
	case []any:
		for _, x := range v {
			if text, _ := x.(string); text != "" {
				out = append(out, text)
			}
		}
	}
	return out
}
