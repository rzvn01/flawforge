package connect

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// crowdstrikeKind reads CrowdStrike Falcon Spotlight. It was written after what CrowdStrike publishes with its libraries
// (github.com/CrowdStrike/falconpy and gofalcon): POST /oauth2/token and GET /spotlight/combined/vulnerabilities/v1. It
// was not tried on a real tenant yet.
var crowdstrikeKind = &Kind{
	ID: "crowdstrike", Title: "CrowdStrike Falcon Spotlight", Scanner: "crowdstrike", Assets: []string{"host"}, About: "Reads the open vulnerabilities of the hosts from CrowdStrike Falcon Spotlight. What it does not list any more is never called fixed." + standIn,
	Every: 6 * time.Hour, Schemes: []string{"https"},
	Address: Field{Label: "Address of the API", Example: "https://api.crowdstrike.com", Hint: "Or that of your cloud: https://api.us-2.crowdstrike.com, https://api.eu-1.crowdstrike.com or https://api.laggar.gcw.crowdstrike.com."},
	User:    Field{Label: "Client ID", Needed: true, Hint: "Of an API client with the scope Vulnerabilities: Read, and nothing else."},
	Secret:  Field{Label: "Client secret", Needed: true},
	Check: func(c *Config) (wrong []Wrong) {
		u, err := url.Parse(c.Address)
		if err != nil || strings.Trim(u.Path, "/") != "" || !slices.Contains(falconHosts, strings.ToLower(u.Host)) {
			wrong = append(wrong, Wrong{fieldAddress, "must be one of the addresses of CrowdStrike, such as https://api.crowdstrike.com"})
		}
		if c.fingerprint != "" {
			wrong = append(wrong, Wrong{fieldFingerprint, "is not possible here: CrowdStrike changes its certificates"})
		}
		return wrong
	},
	Open: openFalcon,
}

// The secret goes to these only.
var falconHosts = []string{"api.crowdstrike.com", "api.us-2.crowdstrike.com", "api.eu-1.crowdstrike.com", "api.laggar.gcw.crowdstrike.com"}

const (
	falconList  = "/spotlight/combined/vulnerabilities/v1"
	falconPage  = 5000
	falconFlaws = 500_000
)

var errFalconLarge = &Problem{Text: "Spotlight lists more than FlawForge reads: at most 5,000 hosts and 500,000 open vulnerabilities."}

type falcon struct {
	web, sign *Web
	id        string
	secret    Secret

	mu    sync.Mutex
	token string
	until time.Time

	read  map[string]*falconHost // of this round, by agent ID
	order []string
}

type falconHost struct {
	name, system string
	changed      time.Time
	flaws        []falconFlaw
}

type falconFlaw struct {
	cve, severity, program string
	score                  float64
	suppressed             bool
}

type falconRow struct {
	Aid     string `json:"aid"`
	Status  string `json:"status"`
	Updated string `json:"updated_timestamp"`
	CVE     struct {
		ID       string  `json:"id"`
		Score    float64 `json:"base_score"`
		Severity string  `json:"severity"`
	} `json:"cve"`
	Host struct {
		Name string `json:"hostname"`
		OS   string `json:"os_version"`
	} `json:"host_info"`
	Apps []struct {
		Name string `json:"product_name_version"`
	} `json:"apps"`
	Suppression struct {
		Is bool `json:"is_suppressed"`
	} `json:"suppression_info"`
}

// falconBusy waits as long as CrowdStrike says: it names the time from which it may be asked again, in seconds since 1970.
func falconBusy(status int, header http.Header) time.Duration {
	at, err := strconv.ParseInt(header.Get("X-RateLimit-RetryAfter"), 10, 64)
	if status != http.StatusTooManyRequests || err != nil {
		return 0
	}
	return min(max(time.Until(time.Unix(at, 0)), 2*time.Second), time.Minute)
}

func openFalcon(c *Config, t Tools) (Connector, error) {
	if c.Username == "" || !c.Password.Given() {
		return nil, &Problem{Text: "It needs the client ID and the secret of an API client."}
	}
	api, err := t.Web(c.Address)
	if err != nil {
		return nil, err
	}
	sign, err := t.Web(c.Address)
	if err != nil {
		return nil, err
	}
	f := &falcon{web: api, sign: sign, id: c.Username, secret: c.Password}
	sign.Created, sign.Busy = true, falconBusy
	sign.Explain = func(status int, _ []byte) *Problem {
		if status == http.StatusBadRequest || status == http.StatusUnauthorized || status == http.StatusForbidden {
			return &Problem{Text: fmt.Sprintf("CrowdStrike did not let the API client sign in (%d).", status), Do: "Check the client ID, the secret, and that the address is that of your cloud.", Wait: true}
		}
		return nil
	}
	api.Sign, api.Busy = f.authorize, falconBusy
	api.Explain = func(status int, _ []byte) *Problem {
		if status == http.StatusUnauthorized {
			// The sign-in worked, so the token has ended before its time. The next request signs in again.
			f.mu.Lock()
			f.token = ""
			f.mu.Unlock()
			return &Problem{Text: "CrowdStrike did not accept the token of the sign-in any more (401).", Do: "It is tried again by itself."}
		}
		if status == http.StatusForbidden {
			return &Problem{Text: "The API client may not read the vulnerabilities (403).", Do: "Give it the scope Vulnerabilities: Read (spotlight-vulnerabilities:read).", Wait: true}
		}
		return nil
	}
	return f, nil
}

// authorize puts a token into a request. One is good for half an hour.
func (f *falcon) authorize(r *http.Request) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.token == "" || time.Until(f.until) < 5*time.Minute {
		secret, err := f.secret.Read()
		if err != nil {
			return err
		}
		var got struct {
			Token string `json:"access_token"`
			Lasts int    `json:"expires_in"`
		}
		asked := time.Now()
		if err := f.sign.Form(r.Context(), "/oauth2/token", url.Values{"client_id": {f.id}, "client_secret": {strings.TrimSpace(secret)}}, 1<<20, answer(&got, "CrowdStrike")); err != nil {
			return within("Sign-in", err)
		}
		if got.Token == "" || !plain(got.Token, 64<<10) || strings.Contains(got.Token, " ") {
			return notOf("CrowdStrike")
		}
		f.token, f.until = got.Token, asked.Add(time.Duration(min(max(got.Lasts, 0), 3600))*time.Second)
	}
	r.Header.Set("Authorization", "Bearer "+f.token)
	return nil
}

// ask reads one page of the list, and returns where the next one begins.
func (f *falcon) ask(ctx context.Context, limit int, after string, row func(*falconRow) error) (next string, err error) {
	q := url.Values{"filter": {"status:['open','reopen']"}, "facet": {"cve", "host_info"}, "limit": {strconv.Itoa(limit)}}
	if after != "" {
		q.Set("after", after)
	}
	known, failed := false, false
	err = f.web.Get(ctx, falconList, q, nil, MostReport, listing("CrowdStrike", func(l *lister) error {
		return l.fields(func(name string) error {
			switch name {
			case "resources":
				known = true
				return rows(l, row)
			case "errors":
				return rows(l, func(*json.RawMessage) error { failed = true; return nil })
			case "meta":
				var meta struct {
					Pagination struct {
						After string `json:"after"`
					} `json:"pagination"`
				}
				err := l.into(&meta)
				next = meta.Pagination.After
				return err
			}
			return l.skip()
		})
	}))
	switch {
	case err != nil:
		return "", err
	case failed:
		return "", &Problem{Text: "CrowdStrike answered with an error beside the list, so the list counts for nothing.", Do: "It is tried again by itself."}
	case !known:
		return "", notOf("CrowdStrike")
	}
	return next, nil
}

// load reads the whole list, once for each round. Without all of it, it counts for nothing.
func (f *falcon) load(ctx context.Context) error {
	if f.read != nil {
		return nil
	}
	hosts, order, n := map[string]*falconHost{}, []string{}, 0
	seen := map[string]bool{}
	after := ""
	for page := 0; ; page++ {
		if page == mostPages {
			return errFalconLarge
		}
		next, err := f.ask(ctx, falconPage, after, func(x *falconRow) error {
			// One that is closed or expired after all is not open, whatever was asked for.
			if x.Aid == "" || x.Status == "closed" || x.Status == "expired" {
				return nil
			}
			if n++; n > falconFlaws {
				return errFalconLarge
			}
			if !plain(x.Aid, 100) {
				return notOf("CrowdStrike") // an agent ID has 32 characters
			}
			h := hosts[x.Aid]
			if h == nil {
				if len(hosts) == mostMachines {
					return errFalconLarge
				}
				h = &falconHost{}
				hosts[x.Aid], order = h, append(order, x.Aid)
			}
			if h.name == "" {
				h.name, h.system = clip(x.Host.Name, mostText), clip(x.Host.OS, 100)
			}
			if at, err := time.Parse(time.RFC3339Nano, x.Updated); err == nil && at.After(h.changed) {
				h.changed = at.UTC()
			}
			flaw := falconFlaw{cve: clip(x.CVE.ID, 64), severity: clip(x.CVE.Severity, 20), score: x.CVE.Score, suppressed: x.Suppression.Is}
			// A finding needs a program. Without one, it is the system.
			for _, a := range x.Apps {
				if flaw.program = clip(a.Name, 500); flaw.program != "" {
					break
				}
			}
			if flaw.program == "" {
				flaw.program = "operating system"
			}
			h.flaws = append(h.flaws, flaw)
			return nil
		})
		if err != nil {
			return err
		}
		if next == "" {
			break
		}
		if seen[next] {
			return &Problem{Text: "CrowdStrike gave the same page again instead of the next one.", Do: "It is tried again by itself."}
		}
		seen[next], after = true, next
	}
	f.read, f.order = hosts, order
	return nil
}

// version is another one when something about the host has changed. The rows can come in another order each time.
func (h *falconHost) version() string {
	var sum uint64
	add := func(parts ...string) {
		x := fnv.New64a()
		for _, p := range parts {
			fmt.Fprintf(x, "%d %s", len(p), p)
		}
		sum += x.Sum64()
	}
	add(h.name, h.system)
	for _, x := range h.flaws {
		add(x.cve, x.severity, x.program, fmt.Sprint(x.score), strconv.FormatBool(x.suppressed))
	}
	return h.changed.Format(time.DateOnly) + " " + strconv.FormatUint(sum, 16)
}

func (f *falcon) List(ctx context.Context, _ string) (*Listing, error) {
	f.read = nil
	if err := f.load(ctx); err != nil {
		return nil, err
	}
	out := &Listing{}
	for _, id := range f.order {
		h := f.read[id]
		out.Units = append(out.Units, Unit{Key: id, Name: h.name, Version: h.version()})
	}
	return out, nil
}

func (f *falcon) Get(ctx context.Context, u *Unit) ([]report.Report, error) {
	if err := f.load(ctx); err != nil {
		return nil, err
	}
	h := f.read[u.Key]
	if h == nil {
		// A host without an open vulnerability is not in the list. That says nothing about why.
		return nil, ErrLater
	}
	x := report.NewFalconHost("falcon-"+u.Key, h.name, h.system, h.changed)
	for _, flaw := range h.flaws {
		x.Has(report.InMachine, flaw.program, "")
		about := ""
		if flaw.suppressed {
			about = "It is suppressed in Falcon."
		}
		if err := x.Flaw(report.Finding{CVE: flaw.cve, Package: flaw.program, Description: about}, flaw.severity, math.Round(flaw.score*10)/10); err != nil {
			return nil, err
		}
	}
	out, err := x.Report()
	if err != nil {
		return nil, err
	}
	return []report.Report{*out}, nil
}

// Done forgets the list. It is large, and the next round reads it again.
func (f *falcon) Done() { f.read, f.order = nil, nil }

func (f *falcon) Check(ctx context.Context) (string, error) {
	n := 0
	if _, err := f.ask(ctx, 1, "", func(*falconRow) error { n++; return nil }); err != nil {
		return "", err
	}
	if n == 0 {
		return "Works, but Spotlight lists no open vulnerability that this client may see.", nil
	}
	return "Works. The client may read the vulnerabilities.", nil
}
