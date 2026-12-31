package connect

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
)

// Secret is a password or token. It is read when it is needed, so a file can change, and it never shows itself.
type Secret struct {
	file string
	text string
}

func (Secret) String() string               { return "hidden" }
func (Secret) GoString() string             { return "hidden" }
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"hidden"`), nil }

// Given tells whether there is one.
func (s Secret) Given() bool { return s.file != "" || s.text != "" }

// Read returns the secret without the line break that editors put at the end of a file.
func (s Secret) Read() (string, error) {
	if s.file == "" {
		return s.text, nil
	}
	text, err := readSmall(s.file)
	if err != nil {
		return "", &Problem{Text: "The file with the password cannot be read: " + s.file, Do: "Check that it is mounted and that FlawForge may read it.", Err: err}
	}
	if text == "" {
		return "", &Problem{Text: "The file with the password is empty: " + s.file}
	}
	return text, nil
}

func readSmall(file string) (string, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 256<<10))
	return strings.TrimRight(string(data), "\r\n"), err
}

// SecretFile is a secret in a file that can change at any time.
func SecretFile(path string) Secret { return Secret{file: path} }

// Keys lock the secrets that administrators type on the page. The database never sees a key.
type Keys struct{ now, old cipher.AEAD }

// NewKeys takes the key in use and, while it is being changed, the one before. Both may be empty.
func NewKeys(now, old string) (*Keys, error) {
	k := &Keys{}
	var err error
	if k.now, err = lockOf(now); err != nil {
		return nil, err
	}
	k.old, err = lockOf(old)
	return k, err
}

var errKey = errors.New("it must be at least 32 random bytes as Base64 or hexadecimal digits, for example from: openssl rand -base64 32")

func lockOf(text string) (cipher.AEAD, error) {
	if text = strings.TrimSpace(text); text == "" {
		return nil, nil
	}
	raw, err := hex.DecodeString(text)
	for _, form := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if err != nil {
			raw, err = form.DecodeString(text)
		}
	}
	if err != nil || len(raw) < 32 {
		return nil, errKey
	}
	different := map[byte]bool{}
	for _, b := range raw {
		different[b] = true
	}
	if len(different) < 16 { // 32 random bytes have fewer about never
		return nil, errKey
	}
	key, err := hkdf.Key(sha256.New, raw, nil, "flawforge connections", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Ready tells whether there is a key.
func (k *Keys) Ready() bool { return k != nil && k.now != nil }

const sealed = "v1:"

// Seal locks a secret. It opens only together with the same bound, which says whose it is and where it may go.
func (k *Keys) Seal(secret, bound string) (string, error) {
	if !k.Ready() {
		return "", errors.New("there is no key")
	}
	nonce := make([]byte, k.now.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return sealed + base64.StdEncoding.EncodeToString(k.now.Seal(nonce, nonce, []byte(secret), []byte(bound))), nil
}

// Open returns a secret, and whether it was locked with the key before and should be locked again.
func (k *Keys) Open(text, bound string) (secret string, old bool, err error) {
	data, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(text, sealed))
	if err != nil || !strings.HasPrefix(text, sealed) {
		return "", false, errors.New("the stored password is damaged")
	}
	if k != nil {
		for i, lock := range []cipher.AEAD{k.now, k.old} {
			if lock == nil || len(data) < lock.NonceSize() {
				continue
			}
			n := lock.NonceSize()
			if out, err := lock.Open(nil, data[:n], data[n:], []byte(bound)); err == nil {
				return string(bytes.Clone(out)), i == 1, nil
			}
		}
	}
	return "", false, errors.New("the key does not fit")
}
