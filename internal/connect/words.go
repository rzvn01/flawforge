package connect

// What several connectors to web services need.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	mostPages = 10_000
	mostRow   = 4 << 20  // bytes of one row of a list
	mostRows  = 200_000  // of one list, on all of its pages
	mostNames = 64 << 20 // bytes that FlawForge keeps of one list
)

var errTooMany = &Problem{Text: "The source lists more than FlawForge reads.", Do: "Name only a part of it in the settings."}

// room counts what is kept of a list. A source can have as many pages as it likes.
type room struct{ rows, bytes int }

func (r *room) take(texts ...string) error {
	r.rows++
	for _, text := range texts {
		r.bytes += len(text) + 64
	}
	if r.rows > mostRows || r.bytes > mostNames {
		return errTooMany
	}
	return nil
}

// lister reads JSON piece by piece. As a whole, a list of empty rows takes fifty times as much memory as its text.
type lister struct {
	d    *json.Decoder
	r    io.Reader
	left int // of this row
}

func (l *lister) Read(b []byte) (int, error) {
	if l.left <= 0 {
		return 0, errTooMany
	}
	n, err := l.r.Read(b[:min(len(b), l.left)])
	l.left -= n
	return n, err
}

func (l *lister) token() (json.Token, error) {
	l.left = mostRow
	return l.d.Token()
}

func (l *lister) into(v any) error {
	l.left = mostRow
	return l.d.Decode(v)
}

func (l *lister) skip() error {
	for depth := 0; ; {
		t, err := l.token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			if depth++; depth > 100 {
				return errOther
			}
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
}

var errOther = errors.New("not the expected JSON")

// begin reads the start of a list or an object. There can be null instead.
func (l *lister) begin(what json.Delim) (there bool, err error) {
	t, err := l.token()
	if err != nil || t == nil {
		return false, err
	}
	if t != what {
		return false, errOther
	}
	return true, nil
}

// rows calls each for every row of the list that comes next.
func rows[T any](l *lister, each func(*T) error) error {
	there, err := l.begin('[')
	if err != nil || !there {
		return err
	}
	for n := 0; l.d.More(); n++ {
		if n == mostRows {
			return errTooMany
		}
		row := new(T)
		if err := l.into(row); err != nil {
			return err
		}
		if err := each(row); err != nil {
			return err
		}
	}
	_, err = l.token()
	return err
}

// fields calls each for every field of an object. It has to read the value.
func (l *lister) fields(each func(name string) error) error {
	there, err := l.begin('{')
	if err != nil || !there {
		return cmp.Or(err, errOther)
	}
	for l.d.More() {
		name, err := l.token()
		if err != nil {
			return err
		}
		if err := each(name.(string)); err != nil {
			return err
		}
	}
	_, err = l.token()
	return err
}

// listing reads an answer that can be long.
func listing(who string, read func(*lister) error) func(io.Reader) error {
	return func(r io.Reader) error {
		l := &lister{r: r}
		l.d = json.NewDecoder(l)
		err := read(l)
		if p, ok := errors.AsType[*Problem](err); ok {
			return p
		}
		if err != nil {
			return notOf(who)
		}
		return nil
	}
}

func notOf(who string) *Problem {
	return &Problem{Text: "The answer is not one of " + who + ".", Do: "Check the address.", Err: errOther}
}

var versionNumber = regexp.MustCompile(`^v?[0-9]{1,5}(\.[0-9]{1,5}){0,3}`)

// answer reads JSON. When it is something else, the address leads elsewhere.
func answer(into any, who string) func(io.Reader) error {
	return func(r io.Reader) error {
		if err := json.NewDecoder(r).Decode(into); err != nil {
			return notOf(who)
		}
		return nil
	}
}

// fits tells whether a name is one of the wanted ones. Without any, all are.
func fits(wanted []string, name string) bool {
	return len(wanted) == 0 || slices.ContainsFunc(wanted, func(w string) bool {
		parts := strings.Split(strings.TrimSpace(w), "*")
		for i := range parts {
			parts[i] = regexp.QuoteMeta(parts[i])
		}
		ok, _ := regexp.MatchString("(?is)^"+strings.Join(parts, ".*")+"$", name)
		return ok
	})
}

// within is for errors that are about one part of the source only.
func within(name string, err error) error {
	if p, ok := errors.AsType[*Problem](err); ok {
		return &Problem{Text: name + ": " + p.Text, Do: p.Do, Wait: p.Wait, Err: p.Err}
	}
	return err
}

// closed tells whether only this part of the source cannot be read.
func closed(err error) bool {
	status := StatusOf(err)
	return status == http.StatusForbidden || status == http.StatusNotFound
}

// versionOnly keeps nothing but the number, because the rest could be anything.
func versionOnly(s string) string { return versionNumber.FindString(s[:min(len(s), 40)]) }

// pages asks for one page after the other until one has nothing new. A row that moves to another page meanwhile can come
// twice, or be missing until the next time. Key names a row, and is empty for one that does not count.
func pages[T any](ctx context.Context, w *Web, path, number string, q url.Values, who string, key func(*T) string, each func(*T) error) error {
	seen, kept := map[string]bool{}, room{}
	for page := 1; page <= mostPages; page++ {
		fresh := false
		q.Set(number, strconv.Itoa(page))
		err := w.Get(ctx, path, q, nil, MostList, listing(who, func(l *lister) error {
			return rows(l, func(row *T) error {
				k := key(row)
				if k == "" || seen[k] {
					return nil
				}
				seen[k], fresh = true, true
				return cmp.Or(kept.take(k), each(row))
			})
		}))
		if err != nil || !fresh {
			return err
		}
	}
	return errTooMany
}

// notes are sentences with numbers. Those with 0 are left out.
type notes []string

func (n *notes) say(count int, one, many string) {
	switch {
	case count == 1:
		*n = append(*n, one)
	case count > 1:
		*n = append(*n, fmt.Sprintf(many, count))
	}
}

func (n notes) text() string { return strings.Join(n, " ") }

func count(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

func clip(s string, most int) string { return strings.ToValidUTF8(s[:min(len(s), most)], "") }
