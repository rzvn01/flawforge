package assistant

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
)

const unusual = "(a name with unusual characters)"

// outside makes a text that somebody outside has written fit to be passed on: one line, short, and only what names of
// packages, versions and hosts are made of. It keeps sentences and links out; it is no protection against a short order.
func outside(text string) string {
	clean := strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsGraphic(r): // control characters, and those that turn a text around
			return -1
		}
		return r
	}, text)
	words := strings.Fields(clean)
	clean = strings.Join(words, " ")
	if clean == "" {
		return ""
	}
	if len(words) > 5 || strings.Contains(clean, "://") || strings.ContainsFunc(clean, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(" ._-+:/@~", r)
	}) {
		return unusual
	}
	if r := []rune(clean); len(r) > 80 {
		return string(r[:80]) + "..."
	}
	return clean
}

// outsideAll gives at most so many different ones, and how many are left out.
func outsideAll(list []string, most int) (out []string, more int) {
	out = []string{}
	for _, text := range list {
		if text = outside(text); text != "" && !slices.Contains(out, text) {
			if len(out) < most {
				out = append(out, text)
			} else {
				more++
			}
		}
	}
	return out, more
}

// limiter keeps a loop of an assistant from asking without end.
type limiter struct{ at []time.Time }

const (
	perMinute = 30
	perDay    = 1000
)

func (l *limiter) take(now time.Time) error {
	l.at = slices.DeleteFunc(l.at, func(t time.Time) bool { return now.Sub(t) >= 24*time.Hour })
	if len(l.at) >= perDay {
		return errors.New("1,000 questions in a day are the most. Ask the person to look at the pages of FlawForge")
	}
	if len(l.at) >= perMinute {
		if wait := time.Minute - now.Sub(l.at[len(l.at)-perMinute]); wait > 0 {
			return fmt.Errorf("too many questions: %d a minute are the most. Wait %d seconds", perMinute, int(wait.Seconds())+1)
		}
	}
	l.at = append(l.at, now)
	return nil
}
