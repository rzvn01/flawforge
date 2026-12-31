package hostname

import (
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/testrace"
)

// A long name must not cost much time: the encoding grows with the square of the length of a label.
func TestALongNameIsQuick(t *testing.T) {
	began := time.Now()
	for _, r := range []string{"ü", "漢", "\U0010ffff"} {
		if name := ASCII(strings.Repeat(r, 300_000)); Valid(name) {
			t.Error("a label with 300,000 characters is valid")
		}
	}
	if took := time.Since(began); took > testrace.Time(5*time.Second) {
		t.Error("it took", took)
	}
	if got := ASCII("Müller.example"); got != "xn--mller-kva.example" || !Valid(got) {
		t.Error(got)
	}
}
