package connect

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// fleetKind reads Fleet (fleetdm). What it relies on is described at https://fleetdm.com/docs/rest-api/rest-api: List
// hosts, Get host (its software, each with its vulnerabilities), Get current user and Get version, with the token of a
// user that has API access only. It was not tried on a real server yet.
var fleetKind = &Kind{
	ID: "fleet", Title: "Fleet", Scanner: "fleet", Assets: []string{"host"}, About: "Reads the hosts of Fleet and the vulnerabilities of their software, not those of the operating system itself. What it does not list any more is never called fixed." + standIn,
	Every: 6 * time.Hour, Schemes: []string{"https"},
	Address: Field{Label: "Address of Fleet", Example: "https://fleet.example.org"},
	Secret:  Field{Label: "API token", Needed: true, Hint: "Of a user of its own with API access only and the role Observer."},
	Options: []Field{
		{ID: "teams", Label: "Teams (fleets)", Type: "list", Hint: "Only hosts in these teams of Fleet, * for any characters. Empty: all that the user sees."},
		{ID: "days", Label: "Days to look back", Type: "number", Min: 1, Max: 3650, Example: strconv.Itoa(fleetDays), Hint: "Hosts that did not send their details since then are not read."},
	},
	Open: openFleet,
}

const (
	fleetDays    = 30
	fleetFresh   = 3 * 24 * time.Hour
	fleetPage    = 100
	mostSoftware = 20_000 // of one host
	fleetHosts   = "/api/v1/fleet/hosts"
)

var errFleetLarge = &Problem{Text: "Fleet lists more hosts than FlawForge reads: at most 5,000.", Do: "Name some teams in the settings."}

type fleet struct {
	web   *Web
	teams []string
	age   time.Duration
}

func openFleet(c *Config, t Tools) (Connector, error) {
	if !c.Password.Given() {
		return nil, &Problem{Text: "It needs an API token."}
	}
	w, err := t.Web(c.Address)
	if err != nil {
		return nil, err
	}
	w.Sign = func(r *http.Request) error {
		token, err := c.Password.Read()
		if err == nil {
			r.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
		}
		return err
	}
	w.Explain = func(status int, _ []byte) *Problem {
		if status == http.StatusUnauthorized {
			return &Problem{Text: "Fleet did not accept the API token (401).", Do: "Give the token of a user with API access only: it does not end by itself.", Wait: true}
		}
		return nil
	}
	days := cmp.Or(c.values.number("days"), fleetDays)
	return &fleet{web: w, teams: c.Items("teams"), age: time.Duration(days * float64(24*time.Hour))}, nil
}

type fleetHost struct {
	ID       int64  `json:"id"`
	Hostname string `json:"hostname"`
	Display  string `json:"display_name"`
	OS       string `json:"os_version"`
	Changed  string `json:"software_updated_at"`
	Seen     string `json:"detail_updated_at"`
	Team     string `json:"team_name"`
	Fleet    string `json:"fleet_name"` // what newer versions call it
}

func (h *fleetHost) name() string { return clip(cmp.Or(h.Hostname, h.Display), mostText) }

func (h *fleetHost) at() time.Time {
	t, _ := time.Parse(time.RFC3339Nano, h.Seen)
	return t.UTC()
}

type fleetSoftware struct {
	Name            string   `json:"name"`
	Version         string   `json:"version"`
	Paths           []string `json:"installed_paths"`
	Vulnerabilities []struct {
		CVE   string   `json:"cve"`
		Score *float64 `json:"cvss_score"`          // Fleet Premium only
		Fix   string   `json:"resolved_in_version"` // the same
	} `json:"vulnerabilities"`
}

// hosts asks for one page after the other until one is empty. Without all of them the list counts for nothing.
func (f *fleet) hosts(ctx context.Context, each func(*fleetHost) error) error {
	seen := map[int64]bool{}
	for page := 0; page < mostPages; page++ {
		rowsHere, fresh, known := 0, false, false
		q := url.Values{"page": {strconv.Itoa(page)}, "per_page": {strconv.Itoa(fleetPage)}, "order_key": {"id"}}
		if err := f.web.Get(ctx, fleetHosts, q, nil, MostList, listing("Fleet", func(l *lister) error {
			return l.fields(func(name string) error {
				if name != "hosts" {
					return l.skip()
				}
				known = true
				return rows(l, func(h *fleetHost) error {
					rowsHere++
					if h.ID <= 0 || seen[h.ID] {
						return nil
					}
					if len(seen) == mostRows {
						return errTooMany
					}
					seen[h.ID], fresh = true, true
					return each(h)
				})
			})
		})); err != nil {
			return err
		}
		switch {
		case !known:
			return notOf("Fleet")
		case rowsHere == 0:
			return nil
		case !fresh:
			return &Problem{Text: "Fleet gave the same hosts again instead of the next page.", Do: "It is tried again by itself."}
		}
	}
	return errTooMany
}

func (f *fleet) List(ctx context.Context, _ string) (*Listing, error) {
	out, silent := &Listing{}, 0
	now, kept := time.Now(), room{}
	err := f.hosts(ctx, func(h *fleetHost) error {
		if !fits(f.teams, cmp.Or(h.Fleet, h.Team)) {
			return nil
		}
		if now.Sub(h.at()) > f.age {
			silent++
			return nil
		}
		if len(out.Units) == mostMachines {
			return errFleetLarge
		}
		// New vulnerabilities come without a change of the host, so every host is read once a day.
		version := strings.Join([]string{now.UTC().Format(time.DateOnly), clip(h.Changed, 40), h.at().Format(time.DateOnly), strconv.FormatBool(now.Sub(h.at()) < fleetFresh), clip(h.OS, 100), h.name()}, " ")
		u := Unit{Key: strconv.FormatInt(h.ID, 10), Version: version, Name: h.name()}
		out.Units = append(out.Units, u)
		return kept.take(u.Key, u.Version, u.Name)
	})
	if err != nil {
		return nil, err
	}
	var notes notes
	notes.say(silent, "1 host did not send its details in the days to look back, so it is left out.", "%d hosts did not send their details in the days to look back, so they are left out.")
	out.Note = notes.text()
	return out, nil
}

func (f *fleet) Get(ctx context.Context, u *Unit) ([]report.Report, error) {
	id, err := strconv.ParseInt(u.Key, 10, 64)
	if err != nil || id <= 0 {
		return nil, ErrGone
	}
	var h fleetHost
	var software []*fleetSoftware
	listed, kept := false, room{}
	err = f.web.Get(ctx, fleetHosts+"/"+strconv.FormatInt(id, 10), nil, nil, MostReport, listing("Fleet", func(l *lister) error {
		return l.fields(func(name string) error {
			if name != "host" {
				return l.skip()
			}
			return l.fields(func(name string) error {
				var to any
				switch name {
				case "id":
					to = &h.ID
				case "hostname":
					to = &h.Hostname
				case "display_name":
					to = &h.Display
				case "os_version":
					to = &h.OS
				case "detail_updated_at":
					to = &h.Seen
				case "software":
					listed = true
					return rows(l, func(s *fleetSoftware) error {
						if len(software) == mostSoftware {
							return &Problem{Text: "One host has more programs than FlawForge reads."}
						}
						software = append(software, s)
						texts := []string{s.Name, s.Version}
						for _, v := range s.Vulnerabilities {
							texts = append(texts, v.CVE, v.Fix)
						}
						s.Paths = s.Paths[:min(len(s.Paths), 1)]
						return kept.take(append(texts, s.Paths...)...)
					})
				default:
					return l.skip()
				}
				return l.into(to)
			})
		})
	}))
	switch {
	case StatusOf(err) == http.StatusNotFound:
		return nil, ErrGone
	case err != nil:
		return nil, err
	case h.ID != id || !listed:
		return nil, notOf("Fleet")
	case len(software) == 0:
		return nil, ErrLater // every host has programs, so nothing is known about this one
	}
	x := report.NewFleetHost("fleet-"+u.Key, h.name(), clip(h.OS, 100), h.at(), time.Since(h.at()) < fleetFresh)
	for _, s := range software {
		name, version := clip(s.Name, 1000), clip(s.Version, 1000)
		if name == "" {
			continue
		}
		x.Has(report.InMachine, name, version)
		path := ""
		if len(s.Paths) > 0 {
			path = clip(s.Paths[0], 200)
		}
		for _, v := range s.Vulnerabilities {
			// Not as the version that repairs it: FlawForge would take a higher one for the proof.
			about, score := "", 0.0
			if v.Fix != "" {
				about = "Fleet names this version as the one with the fix: " + clip(v.Fix, 100) + "."
			}
			if v.Score != nil {
				score = *v.Score
			}
			if err := x.Flaw(report.Finding{CVE: v.CVE, Package: name, Installed: version, Where: path, Description: about}, "", score); err != nil {
				return nil, err
			}
		}
	}
	out, err := x.Report()
	if err != nil {
		return nil, err
	}
	return []report.Report{*out}, nil
}

func (f *fleet) Check(ctx context.Context) (string, error) {
	var me struct {
		User *struct {
			Role string `json:"global_role"`
		} `json:"user"`
	}
	if err := f.web.Get(ctx, "/api/v1/fleet/me", nil, nil, 1<<20, answer(&me, "Fleet")); err != nil {
		return "", err
	}
	if me.User == nil {
		return "", notOf("Fleet")
	}
	n, stop := 0, &Problem{Text: "one is enough"} // a Problem passes listing as it is
	if err := f.hosts(ctx, func(*fleetHost) error { n++; return stop }); err != nil && !errors.Is(err, stop) {
		if _, ok := errors.AsType[*Problem](err); ok && StatusOf(err) != 0 {
			return "", within("The list of hosts", err)
		}
		return "", err
	}
	said := "Works. The user may list the hosts."
	if n == 0 {
		said = "The token works, but Fleet lists no host that this user may see."
	}
	switch me.User.Role {
	case "admin", "maintainer", "gitops":
		said += " This user can change things in Fleet: one with the role Observer is enough."
	}
	return said, nil
}
