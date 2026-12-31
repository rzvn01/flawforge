package connect

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"uuid"
)

// entra signs an app in with Microsoft Entra ID, without a person: https://learn.microsoft.com/en-us/entra/identity-platform/
// v2-oauth2-client-creds-grant-flow, and certificate-credentials for a certificate.
type entra struct {
	web                   *Web
	tenant, client, scope string
	secret                Secret

	mu    sync.Mutex
	token string
	until time.Time
}

var tenantName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])$`)

func entraTenant(s string) bool { return tenantName.MatchString(s) }

func newEntra(t Tools, address, tenant, client, scope string, secret Secret) (*entra, error) {
	w, err := t.Web(address)
	if err != nil {
		return nil, err
	}
	w.Explain = explainEntra
	return &entra{web: w, tenant: tenant, client: client, scope: scope, secret: secret}, nil
}

// entraErrors are those that somebody can do something about, by the numbers in reference-error-codes.
var entraErrors = map[int]Problem{
	7000215: {Text: "The client secret is wrong.", Do: "Give the value of the secret, not its ID."},
	7000222: {Text: "The client secret has expired.", Do: "Make a new one under Certificates & secrets of the app."},
	700027:  {Text: "The certificate is not one of the app.", Do: "Upload it under Certificates & secrets of the app, and check that it has not expired."},
	700016:  {Text: "This tenant has no app with this client ID.", Do: "Check the client ID and the tenant ID."},
	90002:   {Text: "There is no tenant with this ID.", Do: "Check it, and that the address belongs to the cloud of the tenant."},
	7000112: {Text: "The app is disabled.", Do: "Enable it in Microsoft Entra ID under Enterprise applications."},
	53003:   {Text: "A policy for conditional access does not let the app sign in.", Do: "Allow the address of FlawForge in it."},
	500011:  {Text: "This tenant has no Microsoft Defender for Endpoint.", Do: "Check the tenant ID."},
}

func explainEntra(status int, body []byte) *Problem {
	var answer struct {
		Codes []int `json:"error_codes"`
	}
	if status != http.StatusBadRequest && status != http.StatusUnauthorized {
		return nil
	}
	_ = json.Unmarshal(body, &answer)
	for _, code := range answer.Codes {
		if p, ok := entraErrors[code]; ok {
			p.Wait = true
			return &p
		}
	}
	return &Problem{Text: "Microsoft Entra ID did not let the app sign in.", Do: "Check the tenant ID, the client ID and the secret.", Wait: true}
}

// sign puts a token into a request. One is good for about an hour.
func (e *entra) sign(r *http.Request) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.token == "" || time.Until(e.until) < 5*time.Minute {
		if err := e.renew(r.Context()); err != nil {
			return err
		}
	}
	r.Header.Set("Authorization", "Bearer "+e.token)
	return nil
}

func (e *entra) renew(ctx context.Context) error {
	secret, err := e.secret.Read()
	if err != nil {
		return err
	}
	path := "/" + e.tenant + "/oauth2/v2.0/token"
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {e.client}, "scope": {e.scope}}
	if strings.Contains(secret, "-----BEGIN ") {
		proof, err := e.assertion(secret, e.web.base.String()+path)
		if err != nil {
			return err
		}
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", proof)
	} else {
		form.Set("client_secret", strings.TrimSpace(secret))
	}
	var got struct {
		Token string `json:"access_token"`
		Type  string `json:"token_type"`
		Lasts int    `json:"expires_in"`
	}
	asked := time.Now()
	if err := e.web.Form(ctx, path, form, 1<<20, answer(&got, "Microsoft Entra ID")); err != nil {
		return within("Sign-in at "+e.web.base.Host, err)
	}
	if !strings.EqualFold(got.Type, "Bearer") || !plain(got.Token, 64<<10) || got.Token == "" || strings.Contains(got.Token, " ") {
		return notOf("Microsoft Entra ID")
	}
	e.token, e.until = got.Token, asked.Add(time.Duration(got.Lasts)*time.Second)
	return nil
}

// assertion proves that the app has the key of a certificate. The secret is both as PEM text.
func (e *entra) assertion(pem, audience string) (string, error) {
	wrong := &Problem{Text: "The certificate cannot be used.", Do: "The file needs the certificate and its RSA key as PEM text, without a password.", Wait: true}
	pair, err := tls.X509KeyPair([]byte(pem), []byte(pem))
	if err != nil {
		return "", wrong
	}
	key, ok := pair.PrivateKey.(*rsa.PrivateKey)
	if !ok {
		return "", wrong
	}
	part := func(v any) string {
		data, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(data)
	}
	print := sha256.Sum256(pair.Certificate[0])
	now := time.Now()
	text := part(map[string]string{"alg": "PS256", "typ": "JWT", "x5t#S256": base64.RawURLEncoding.EncodeToString(print[:])}) + "." +
		part(map[string]any{"aud": audience, "iss": e.client, "sub": e.client, "jti": uuid.New().String(), "nbf": now.Add(-time.Minute).Unix(), "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()})
	sum := sha256.Sum256([]byte(text))
	signature, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if err != nil {
		return "", wrong
	}
	return text + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}
