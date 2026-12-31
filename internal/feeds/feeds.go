// Package feeds reads two public lists: the known exploited vulnerabilities (KEV) and the chances of exploitation
// (EPSS). They are downloaded, read from a folder, or uploaded by an administrator.
package feeds

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/person"
)

const (
	KEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	// The same catalog for people: browsers save a CSV and open JSON as text.
	KEVCSVURL = "https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv"
	EPSSURL   = "https://epss.cyentia.com/epss_scores-current.csv.gz"

	downloadTime = 2 * time.Minute
)

// The same files at another address of their publishers, for networks in which the first one answers with an error.
var otherAddress = map[string]string{
	KEVURL:  "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
	EPSSURL: "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
}

// Origin says for everybody where a list comes from. The name of a mirror says something about the network that it is in.
func (p *Part) Origin() string {
	if strings.HasPrefix(p.From, "uploaded by ") {
		return p.From
	}
	for first, other := range otherAddress {
		if strings.HasPrefix(first, "https://"+p.From+"/") || strings.HasPrefix(other, "https://"+p.From+"/") {
			return p.From
		}
	}
	return "a mirror"
}

// OldAfter is the number of days from which on a list is old. New exploited vulnerabilities do not come every day.
var OldAfter = map[string]int{"kev": 21, "eukev": 45, "epss": 7}

// Day is the day of a list: of its newest entry, or when it was read if it does not say.
func (p *Part) Day() string {
	if p.Date != "" {
		return p.Date
	}
	return p.At[:min(len(time.DateOnly), len(p.At))]
}

// Old tells whether a list is too old to rely on.
func (p *Part) Old(now time.Time) bool {
	return p.Day() < now.UTC().AddDate(0, 0, -OldAfter[p.Kind]).Format(time.DateOnly)
}

var (
	kevFiles  = []string{"known_exploited_vulnerabilities.json", "known_exploited_vulnerabilities.json.gz"}
	euFiles   = []string{"eukev.json", "eukev.json.gz"}
	epssFiles = []string{"epss_scores-current.csv.gz", "epss_scores-current.csv"}
)

// Part is one of the two lists, with where it came from.
type Part struct {
	Kind      string // kev, eukev or epss
	Date      string // of the newest entry; empty when the list does not say
	Version   string
	From      string
	At        string // when it was read
	Exploited map[string]app.Exploit
	Chance    map[string]app.Probability
}

func (p *Part) read(from string) *Part {
	p.From, p.At = from, time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	return p
}

// Len is the number of CVEs in the list.
func (p *Part) Len() int {
	if p == nil {
		return 0
	}
	return len(p.Exploited) + len(p.Chance)
}

// The form in the database: the entries are pairs of a CVE and its value.
type stored struct {
	Kind    string `json:"kind"`
	Date    string `json:"date"`
	Version string `json:"version"`
	From    string `json:"from"`
	At      string `json:"at"`
	Entries any    `json:"entries"`
}

func (p *Part) MarshalJSON() ([]byte, error) {
	var entries any = pairs(p.Exploited)
	if p.Kind == "epss" {
		entries = pairs(p.Chance)
	}
	return json.Marshal(stored{p.Kind, p.Date, p.Version, p.From, p.At, entries})
}

func pairs[V any](m map[string]V) [][2]any {
	out := make([][2]any, 0, len(m))
	for _, id := range slices.Sorted(maps.Keys(m)) {
		out = append(out, [2]any{id, m[id]})
	}
	return out
}

func (p *Part) UnmarshalJSON(raw []byte) error {
	var entries []json.RawMessage
	s := stored{Entries: &entries}
	if err := json.Unmarshal(raw, &s); err != nil {
		return err
	}
	// Everybody reads where a list comes from, and that can be the person who uploaded it.
	*p = Part{Kind: s.Kind, Date: s.Date, Version: s.Version, From: person.Name(s.From), At: s.At}
	var err error
	if p.Kind == "epss" {
		p.Chance, err = unpair[app.Probability](entries)
	} else {
		p.Exploited, err = unpair[app.Exploit](entries)
	}
	return err
}

func unpair[V any](entries []json.RawMessage) (map[string]V, error) {
	out := make(map[string]V, len(entries))
	for _, raw := range entries {
		var id string
		var v V
		if err := json.Unmarshal(raw, &[]any{&id, &v}); err != nil {
			return nil, err
		}
		out[id] = v
	}
	return out, nil
}

// Replaces tells whether a list may take the place of the current one. An older list never replaces a newer one; a
// list without a date cannot be compared and is taken.
func (p *Part) Replaces(current *Part) bool {
	return current == nil || current.Date == "" || p.Date == "" || p.Date >= current.Date
}

// Feeds are the lists as the rest of the app reads them. Any can be missing; then its map is empty.
type Feeds struct {
	Exploited map[string]app.Exploit // on the list of CISA; see Known
	Chance    map[string]app.Probability
	KEV, EPSS *Part
	EU        *Part // nil when the settings do not ask for it
	Source    string
	Updated   string   // empty: never
	Notes     []string // downloads that failed although the list was found elsewhere
	Error     string   // why one of the lists is missing
}

// Join puts the lists together. Each may be nil.
func Join(kev, epss *Part, notes ...string) *Feeds {
	f := &Feeds{Exploited: map[string]app.Exploit{}, Chance: map[string]app.Probability{}, KEV: kev, EPSS: epss, Notes: append([]string{}, notes...)}
	var from []string
	if kev != nil {
		f.Exploited, f.Updated = kev.Exploited, kev.At
		from = append(from, "KEV "+kev.From)
	}
	if epss != nil {
		f.Chance, f.Updated = epss.Chance, max(f.Updated, epss.At)
		from = append(from, "EPSS "+epss.From)
	}
	f.Source = cmp.Or(strings.Join(from, ", "), "Not loaded")
	if kev != nil && epss != nil && kev.From == epss.From {
		f.Source = kev.From
	}
	return f
}

// Take returns the feeds with each of the given lists that is not older than the one in use.
func (f *Feeds) Take(parts []*Part, notes ...string) *Feeds {
	kev, epss, eu := f.KEV, f.EPSS, f.EU
	for _, p := range parts {
		switch {
		case p == nil:
		case p.Kind == "kev" && p.Replaces(kev):
			kev = p
		case p.Kind == "epss" && p.Replaces(epss):
			epss = p
		case p.Kind == "eukev" && p.Replaces(eu):
			eu = p
		}
	}
	next := Join(kev, epss, notes...)
	if next.EU = eu; eu != nil {
		next.Updated = max(next.Updated, eu.At)
	}
	return next
}

// Load downloads both lists, from another address of the publisher when the first one fails; a mirror that was set has
// none. A list that cannot be downloaded is read from the folder instead, if there is one. One
// list can fail without the other; only when all do is this an error. The list of the EU is read only when it counts.
func Load(ctx context.Context, c config.Feeds, lists string, client *http.Client) (*Feeds, error) {
	type result struct {
		part *Part
		note string
		err  error
	}
	get := func(address string, files []string, parse func([]byte) (*Part, error)) (r result) {
		if r.part, r.err = download(ctx, client, address, parse); r.err != nil && otherAddress[address] != "" {
			first := r.err
			if r.part, r.err = download(ctx, client, otherAddress[address], parse); r.err != nil {
				r.err = fmt.Errorf("%w, %w", first, r.err)
			} else {
				r.note = first.Error()
			}
		}
		if r.err != nil && c.Dir != "" {
			r.note = r.err.Error()
			r.part, r.err = local(c.Dir, files, parse)
		}
		return
	}
	var kev, epss, eu result
	var all sync.WaitGroup
	all.Go(func() { kev = get(cmp.Or(c.KEVURL, KEVURL), kevFiles, parseKEV) })
	all.Go(func() { epss = get(cmp.Or(c.EPSSURL, EPSSURL), epssFiles, parseEPSS) })
	if NeedsEU(lists) {
		all.Go(func() { eu = get(cmp.Or(c.EUURL, EUURL), euFiles, parseEU) })
	}
	all.Wait()
	if kev.err != nil && epss.err != nil && eu.part == nil {
		return nil, kev.err
	}
	var notes []string
	for _, note := range []string{kev.note, epss.note, eu.note} {
		if note != "" {
			notes = append(notes, note)
		}
	}
	f := Join(kev.part, epss.part, notes...)
	f.EU = eu.part
	var problems []string
	for _, err := range []error{kev.err, epss.err, eu.err} {
		if err != nil && !slices.Contains(problems, err.Error()) {
			problems = append(problems, err.Error())
		}
	}
	f.Error = strings.Join(problems, ", ")
	return f, nil
}

func download(ctx context.Context, client *http.Client, address string, parse func([]byte) (*Part, error)) (*Part, error) {
	u, err := config.ParseURL(address)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, downloadTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("not a valid URL")
	}
	follow := *client
	follow.CheckRedirect = encrypted
	res, err := follow.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %s", u.Host, config.Unreachable(err))
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return nil, fmt.Errorf("HTTP %d from %s", res.StatusCode, u.Host)
	}
	content, err := limited(res.Body, largest)
	if err != nil && err != errTooLarge {
		return nil, fmt.Errorf("%s: %s", u.Host, config.Unreachable(err))
	}
	return parsed(content, err, parse, u.Host)
}

// encrypted lets a download follow to where a list has moved, but not out of the encryption: nobody but the publisher can
// say where to go then, and services of the own network that answer without a certificate stay out of reach.
func encrypted(next *http.Request, before []*http.Request) error {
	first := before[0].URL
	if len(before) > 5 || next.URL.Scheme != "https" && (first.Scheme == "https" || next.URL.Host != first.Host) {
		return errors.New("a redirect that is not followed")
	}
	return nil
}

// local reads the first of the files that exists.
func local(dir string, files []string, parse func([]byte) (*Part, error)) (*Part, error) {
	for _, name := range files {
		file, err := os.Open(filepath.Join(dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		defer file.Close()
		content, err := limited(file, largest)
		return parsed(content, err, parse, "local file")
	}
	return nil, errors.New("No " + files[0] + " in " + dir)
}

func parsed(content []byte, err error, parse func([]byte) (*Part, error), from string) (*Part, error) {
	if err == nil {
		content, err = plain(content)
	}
	if err != nil {
		return nil, err
	}
	p, err := parse(content)
	if err != nil {
		return nil, err
	}
	return p.read(from), nil
}

// limited reads everything, but no more than a number of bytes.
func limited(r io.Reader, most int) ([]byte, error) {
	content, err := io.ReadAll(io.LimitReader(r, int64(most)+1))
	if err == nil && len(content) > most {
		err = errTooLarge
	}
	return content, err
}
