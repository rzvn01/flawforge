package connect

import (
	"strings"
	"testing"
)

// An address can carry a token, so the error about one that cannot be read repeats nothing of it.
func TestGuardedDoesNotRepeatTheAddress(t *testing.T) {
	for _, address := range []string{"https://siem.example.org/s3cr3t-%zz/in", "https://siem.example.org:s3cr3t/in", "https://user:s3cr3t@siem.example.org/\x7f", "://siem.example.org/s3cr3t"} {
		client, err := Guarded(address, nil)
		if err == nil || client != nil {
			t.Fatalf("%q: no error", address)
		}
		if text := err.Error(); strings.Contains(text, "s3cr3t") || strings.Contains(text, "example.org") || !strings.Contains(text, "not a valid URL") {
			t.Errorf("%q: the error is %q", address, text)
		}
	}
	if client, err := Guarded("https://siem.example.org/in?token=s3cr3t", nil); err != nil || client == nil {
		t.Error("an address that can be read:", err)
	}
}
