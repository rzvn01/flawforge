package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"time"
)

// A sign-in that waits for the answer of the provider is kept in the browser and nowhere else: anybody can begin one,
// so a row for each would let strangers fill the database. The key comes from the client secret, which all replicas have.
const pendingCookie = "__Host-flawforge-signin"

// Browsers keep about 4,000 bytes of a cookie.
const mostPending = 3800

type pending struct {
	Checks
	Until int64 `json:"until"` // seconds since 1970
}

func sealer(clientSecret string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, []byte(clientSecret), nil, "flawforge sign-in", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (v *visit) keepPending(c *Checks) error {
	seal := func() (string, error) {
		text, err := json.Marshal(pending{*c, v.now().Add(stateLength).Unix()})
		nonce := make([]byte, v.sealer.NonceSize())
		rand.Read(nonce)
		return base64.RawURLEncoding.EncodeToString(v.sealer.Seal(nonce, nonce, text, []byte(pendingCookie))), err
	}
	text, err := seal()
	if len(text) > mostPending {
		c.Next = "/"
		text, err = seal()
	}
	if err == nil {
		v.setPending(text, int(stateLength.Seconds()))
	}
	return err
}

func (v *visit) setPending(text string, seconds int) {
	http.SetCookie(v.w, &http.Cookie{Name: pendingCookie, Value: text, Path: "/", MaxAge: seconds, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

// takePending returns what the browser kept, or nil, and has it forget that.
func (v *visit) takePending() *Checks {
	kept, err := v.r.Cookie(pendingCookie)
	if err != nil {
		return nil
	}
	v.setPending("", -1)
	raw, err := base64.RawURLEncoding.DecodeString(kept.Value)
	size := v.sealer.NonceSize()
	if err != nil || len(raw) < size {
		return nil
	}
	text, err := v.sealer.Open(nil, raw[:size], raw[size:], []byte(pendingCookie))
	var p pending
	if err != nil || json.Unmarshal(text, &p) != nil || !time.Unix(p.Until, 0).After(v.now()) {
		return nil
	}
	return &p.Checks
}
