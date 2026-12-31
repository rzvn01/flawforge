// Package winkb knows which update of Windows brings a build: "10.0.19045.3930" comes with KB5034122. It reads this from
// the Security Update Guide of Microsoft, which has one document for each month (CVRF, as JSON). Only the builds and the
// numbers of their updates are taken from it.
package winkb

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
)

const (
	// URL is where the documents are. The month comes behind it: "2024-Jan".
	URL = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/"

	// Months is how far back the documents are read.
	Months = 36

	largest      = 32 << 20 // of one document; the one of January 2024 has about 2 MB
	mostBuilds   = 200      // in one document; a month brings about ten
	perRound     = 12       // documents in one go
	downloadTime = 2 * time.Minute
)

var (
	build  = regexp.MustCompile(`^10\.0\.[0-9]{5}\.[0-9]{1,5}$`)
	number = regexp.MustCompile(`^[0-9]{6,8}$`)

	errTooLarge   = errors.New("The document of Windows updates is too large")
	errIncomplete = errors.New("The document of Windows updates is incomplete")
)

// List has the builds of Windows 10, Windows 11 and Windows Server from 2016 on, with the number of the update that
// brings each: digits only. An empty number stands for a build that two different updates are named for.
type List struct {
	Builds map[string]string `json:"builds"`
	Months []string          `json:"months"` // the documents that were read
	At     string            `json:"at"`     // when the last one was read
}

// Update returns the number of the update that brings a build, such as "5034122". It is empty when the list does not
// have the build, or does not name one update for it: then the update is not known. Without windows, the text is no
// build of a Windows that gets cumulative updates, and nothing can be said.
func Update(builds map[string]string, version string) (kb string, windows bool) {
	if !build.MatchString(version) {
		return "", false
	}
	if kb = builds[version]; !number.MatchString(kb) {
		kb = ""
	}
	return kb, true
}

// Parse reads the builds of one document. What is no build of Windows with the number of an update is left out.
func Parse(content []byte) (map[string]string, error) {
	var doc struct {
		Vulnerability []struct {
			Remediations []struct {
				Description struct{ Value string }
				Type        int
				FixedBuild  string
			}
		}
	}
	if len(content) > largest {
		return nil, errTooLarge
	}
	if err := json.Unmarshal(content, &doc); err != nil || doc.Vulnerability == nil {
		return nil, errIncomplete
	}
	const vendorFix = 2
	out := map[string]string{}
	for _, v := range doc.Vulnerability {
		for _, r := range v.Remediations {
			if r.Type != vendorFix || !build.MatchString(r.FixedBuild) || !number.MatchString(r.Description.Value) {
				continue
			}
			add(out, r.FixedBuild, r.Description.Value)
			if len(out) > mostBuilds {
				return nil, errTooLarge
			}
		}
	}
	return out, nil
}

// add notes the update of a build. Two different ones for one build leave it without: nobody may guess.
func add(to map[string]string, build, kb string) {
	if old, ok := to[build]; ok && old != kb {
		kb = ""
	}
	to[build] = kb
}

// month names the document of a month.
func month(t time.Time) string { return t.UTC().Format("2006-Jan") }

// Load reads the documents of the last months that the list does not have yet, a few in one go, and those of this month
// and the one before again: updates still come into them. It returns the list with all that could be read, also beside
// an error. The list that was given stays as it is.
func Load(ctx context.Context, client *http.Client, address string, have *List, now time.Time) (*List, error) {
	next := &List{Builds: map[string]string{}}
	if have != nil {
		next.Builds, next.Months, next.At = maps.Clone(have.Builds), slices.Clone(have.Months), have.At
		if next.Builds == nil {
			next.Builds = map[string]string{}
		}
	}
	first := time.Date(now.UTC().Year(), now.UTC().Month(), 1, 0, 0, 0, 0, time.UTC)
	read := 0
	var missing error
	for back := range Months {
		id := month(first.AddDate(0, -back, 0))
		if back > 1 && slices.Contains(next.Months, id) {
			continue
		}
		if read++; read > perRound {
			break
		}
		builds, err := download(ctx, client, address, id)
		if errors.Is(err, errNone) {
			if back > 0 { // of this month, nothing may be published yet
				missing = cmp.Or(missing, err)
			}
			continue
		}
		if err != nil {
			return next, err
		}
		for b, kb := range builds {
			add(next.Builds, b, kb)
		}
		if !slices.Contains(next.Months, id) {
			next.Months = append(next.Months, id)
		}
		next.At = time.Now().UTC().Format(time.RFC3339)
	}
	return next, missing
}

var errNone = errors.New("no document")

func download(ctx context.Context, client *http.Client, address, id string) (map[string]string, error) {
	u, err := config.ParseURL(strings.TrimRight(address, "/") + "/" + id)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, downloadTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("not a valid URL")
	}
	req.Header.Set("Accept", "application/json") // without it the answer is XML
	follow := *client
	follow.CheckRedirect = func(next *http.Request, before []*http.Request) error {
		if len(before) > 5 || next.URL.Scheme != "https" && (before[0].URL.Scheme == "https" || next.URL.Host != before[0].URL.Host) {
			return errors.New("a redirect that is not followed")
		}
		return nil
	}
	res, err := follow.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %s", u.Host, config.Unreachable(err))
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%w for %s at %s", errNone, id, u.Host)
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return nil, fmt.Errorf("HTTP %d from %s", res.StatusCode, u.Host)
	}
	content, err := io.ReadAll(io.LimitReader(res.Body, largest+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %s", u.Host, config.Unreachable(err))
	}
	return Parse(content)
}
