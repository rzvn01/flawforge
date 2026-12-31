package connect

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// nessusKind and tenableKind export finished scans as .nessus files. Both products have the same way to do that. For the
// cloud it is described at https://developer.tenable.com/reference/scans-export-request; the description for the own
// server is on that server itself at /api, and pyTenable follows it. Neither was tried on a real one yet.
var nessusKind = &Kind{
	ID: "nessus", Title: "Nessus", Scanner: "nessus", Assets: []string{"host"}, About: "Reads the last finished run of every scan on a Nessus Professional, Expert or Manager server." + standIn,
	Every: 2 * time.Hour, Schemes: []string{"https"},
	Address: Field{Label: "Address of Nessus", Example: "https://nessus.example.org:8834", Hint: "Nessus makes its certificate itself: give its fingerprint or its CA below. Nessus Essentials cannot export scans."},
	User:    Field{Label: "Access key", Needed: true, Hint: "In Nessus: Settings, My Account, API Keys."},
	Secret:  Field{Label: "Secret key", Needed: true},
	Options: nessusOptions,
	Open:    func(c *Config, t Tools) (Connector, error) { return openNessus(c, t, false) },
}

var tenableKind = &Kind{
	ID: "tenable", Title: "Tenable Vulnerability Management", Scanner: "nessus", Assets: []string{"host"}, About: "Reads the last finished run of every scan in Tenable Vulnerability Management, the cloud service." + standIn,
	Every: 4 * time.Hour, Schemes: []string{"https"},
	Address: Field{Label: "Address", Example: "https://cloud.tenable.com"},
	User:    Field{Label: "Access key", Needed: true, Hint: "Of a user of its own with the role Scan Operator and the permission Can View on the scans. Every program needs its own user there."},
	Secret:  Field{Label: "Secret key", Needed: true},
	Options: nessusOptions,
	Open:    func(c *Config, t Tools) (Connector, error) { return openNessus(c, t, true) },
}

const nessusDays = 90

var nessusOptions = []Field{
	{ID: "folders", Label: "Folders", Type: "list", Hint: "Only scans in these, * for any characters. Empty: all but the trash."},
	{ID: "scans", Label: "Scans", Type: "list", Hint: "Only scans with these names, * for any characters."},
	{ID: "days", Label: "Days to look back", Type: "number", Min: 1, Max: 3650, Example: strconv.Itoa(nessusDays), Hint: "Scans that did not finish a run since then are not fetched."},
}

func openNessus(c *Config, t Tools, cloud bool) (Connector, error) {
	if c.Username == "" || !c.Password.Given() {
		return nil, &Problem{Text: "It needs an access key and a secret key."}
	}
	w, err := t.Web(c.Address)
	if err != nil {
		return nil, err
	}
	w.Explain = explainNessus
	w.Sign = func(r *http.Request) error {
		secret, err := c.Password.Read()
		if err != nil {
			return err
		}
		r.Header.Set("X-ApiKeys", "accessKey="+c.Username+";secretKey="+strings.TrimSpace(secret))
		return nil
	}
	days := cmp.Or(c.values.number("days"), nessusDays)
	return &nessus{web: w, cloud: cloud, folders: c.Items("folders"), scans: c.Items("scans"), age: time.Duration(days * float64(24*time.Hour)), refused: map[string]bool{}}, nil
}

func explainNessus(status int, _ []byte) *Problem {
	switch status {
	case http.StatusUnauthorized:
		return &Problem{Text: "The access key or the secret key was refused (401).", Do: "Check both. Making new keys ends the ones before.", Wait: true}
	case http.StatusPreconditionFailed:
		return &Problem{Text: "The license of this server does not allow that (412).", Do: "Exports need Nessus Professional, Expert or Manager.", Wait: true}
	}
	return nil
}

var errEssentials = &Problem{Text: "This is Nessus Essentials, which cannot export scans.", Do: "Tenable allows exports with Nessus Professional, Expert and Manager only.", Wait: true}

type nessus struct {
	web            *Web
	cloud          bool
	folders, scans []string
	age            time.Duration

	listed, denied int // units, and those that may not be exported, in this round
	worked         bool
	refused        map[string]bool // scans that may not be exported, for the next note
}

type nessusScan struct {
	ID       int64
	Schedule string `json:"schedule_uuid"`
	Name     string
	Status   string
	Folder   int64 `json:"folder_id"`
	Changed  int64 `json:"last_modification_date"`
	Started  int64 `json:"creation_date"` // in the cloud, the start of the last run
}

// nessusRun is one run of a scan. The cloud and the server have different names for the same.
type nessusRun struct {
	ID      int64
	History int64 `json:"history_id"`
	Status  string
	Changed int64 `json:"last_modification_date"`
	Start   int64 `json:"time_start"`
	End     int64 `json:"time_end"`
}

var (
	nessusID   = regexp.MustCompile(`^[A-Za-z0-9-]{1,100}$`)
	nessusFile = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,300}$`)
)

func finished(status string) bool { return status == "completed" || status == "imported" }

// stamp names a run by its time: when it was started in the cloud, when it last changed on a server. The list of scans
// and the list of runs both have it.
func (n *nessus) stamp(changed, started int64) int64 {
	if n.cloud {
		return cmp.Or(started, changed)
	}
	return changed
}

// product asks a server what it is. The name of the version is not promised anywhere, so it may be missing.
func (n *nessus) product(ctx context.Context) (version string, err error) {
	if n.cloud {
		return "", nil
	}
	var about struct {
		Type    string `json:"nessus_type"`
		Version string `json:"server_version"`
	}
	err = n.web.Get(ctx, "/server/properties", nil, nil, 4<<20, answer(&about, "Nessus"))
	if err != nil && StatusOf(err) == 0 || StatusOf(err) == http.StatusUnauthorized {
		return "", err
	}
	if t := strings.ToLower(about.Type); strings.Contains(t, "essentials") || strings.Contains(t, "home") {
		return "", errEssentials
	}
	return versionOnly(about.Version), nil
}

// see returns the wanted scans.
func (n *nessus) see(ctx context.Context) (list []nessusScan, err error) {
	type nessusFolder struct {
		ID         int64
		Name, Type string
	}
	var scans []nessusScan
	folders, known, kept := map[int64]bool{}, false, room{} // whether it is wanted
	err = n.web.Get(ctx, "/scans", nil, nil, MostList, listing("Nessus", func(l *lister) error {
		return l.fields(func(name string) error {
			switch strings.ToLower(name) {
			case "folders":
				known = true
				return rows(l, func(f *nessusFolder) error {
					folders[f.ID] = f.Type != "trash" && f.Name != "" && fits(n.folders, f.Name)
					return kept.take()
				})
			case "scans":
				known = true
				return rows(l, func(s *nessusScan) error {
					if fits(n.scans, s.Name) {
						scans = append(scans, *s)
						return kept.take(s.Name, s.Schedule, s.Status)
					}
					return nil
				})
			case "timestamp":
				known = true
			}
			return l.skip()
		})
	}))
	if err != nil {
		return nil, err
	}
	if !known {
		return nil, notOf("Nessus")
	}
	seen := map[string]bool{}
	for _, s := range scans {
		wanted, listed := folders[s.Folder]
		if listed && !wanted || !listed && len(n.folders) > 0 || seen[n.key(&s)] {
			continue
		}
		seen[n.key(&s)] = true
		list = append(list, s)
	}
	return list, nil
}

// key is what the scan is asked by. In the cloud, the other one is recommended.
func (n *nessus) key(s *nessusScan) string {
	if n.cloud && nessusID.MatchString(s.Schedule) {
		return s.Schedule
	}
	return strconv.FormatInt(s.ID, 10)
}

// run finds the newest finished run of a scan, or nil.
func (n *nessus) run(ctx context.Context, key string) (best *nessusRun, err error) {
	path, q := "/scans/"+key, url.Values{}
	if n.cloud {
		path, q = path+"/history", url.Values{"limit": {"200"}, "sort": {"start_date:desc"}, "exclude_rollover": {"true"}}
	}
	for offset, page := 0, 0; page < 50; page++ {
		count := 0
		if n.cloud {
			q.Set("offset", strconv.Itoa(offset))
		}
		// On a server, all that is known about the scan comes with it.
		if err := n.web.Get(ctx, path, q, nil, MostReport, listing("Nessus", func(l *lister) error {
			return l.fields(func(name string) error {
				if !strings.EqualFold(name, "history") {
					return l.skip()
				}
				return rows(l, func(r *nessusRun) error {
					if count++; finished(r.Status) && (best == nil || n.stamp(r.Changed, r.Start) > n.stamp(best.Changed, best.Start)) {
						best = r
					}
					return nil
				})
			})
		})); err != nil {
			return nil, err
		}
		if offset += count; !n.cloud || best != nil || count == 0 {
			break
		}
	}
	return best, nil
}

func (n *nessus) List(ctx context.Context, _ string) (*Listing, error) {
	if _, err := n.product(ctx); err != nil {
		return nil, err
	}
	scans, err := n.see(ctx)
	if err != nil {
		return nil, err
	}
	out := &Listing{Unread: map[string]error{}}
	never, old := 0, 0
	for i := range scans {
		s := &scans[i]
		key, stamp := n.key(s), n.stamp(s.Changed, s.Started)
		switch {
		case s.Status == "empty":
			never++
			continue
		case !finished(s.Status):
			// It runs again, or its last run was stopped. The one before still counts.
			r, err := n.run(ctx, key)
			if StatusOf(err) == http.StatusNotFound {
				continue // deleted a moment ago
			}
			if StatusOf(err) == http.StatusForbidden {
				out.Unread[s.Name] = err
				continue
			}
			if err != nil {
				return nil, err
			}
			if r == nil {
				never++
				continue
			}
			stamp = n.stamp(r.Changed, r.Start)
		}
		if stamp > 0 && time.Since(time.Unix(stamp, 0)) > n.age {
			old++
			continue
		}
		out.Units = append(out.Units, Unit{Key: key, Version: strconv.FormatInt(stamp, 10), Name: s.Name, Scope: s.Name})
	}
	n.listed, n.denied, n.worked = len(out.Units), 0, false
	var notes notes
	maps.DeleteFunc(n.refused, func(key string, _ bool) bool {
		return !slices.ContainsFunc(out.Units, func(u Unit) bool { return u.Key == key })
	})
	notes.say(len(n.refused), "1 scan could not be exported the last time, because the account has no right to do so. It is tried again.", "%d scans could not be exported the last time, because the account has no right to do so. It is tried again.")
	notes.say(never, "1 scan has no finished run yet.", "%d scans have no finished run yet.")
	notes.say(old, "1 scan did not finish a run in the days to look back, so it is left out.", "%d scans did not finish a run in the days to look back, so they are left out.")
	out.Note = notes.text()
	return out, nil
}

// export has the server write a run into a file, and returns where the file is.
func (n *nessus) export(ctx context.Context, key string) (path string, err error) {
	r, err := n.run(ctx, key)
	if err != nil {
		return "", err
	}
	q := url.Values{}
	if r != nil { // imported scans and some of agents have no list of runs
		q.Set("history_id", strconv.FormatInt(cmp.Or(r.History, r.ID), 10))
	}
	var made struct{ File json.RawMessage } // a number on a server, a text in the cloud
	if err := n.web.Post(ctx, "/scans/"+key+"/export", q, map[string]string{"format": "nessus"}, 1<<20, answer(&made, "Nessus")); err != nil {
		return "", err
	}
	file := strings.Trim(string(made.File), `"`)
	if !nessusFile.MatchString(file) {
		return "", &Problem{Text: "The answer to the export is not one of Nessus.", Do: "Check the address."}
	}
	return "/scans/" + key + "/export/" + file, nil
}

func (n *nessus) Get(ctx context.Context, u *Unit) (list []report.Report, err error) {
	path, err := n.export(ctx, u.Key)
	switch StatusOf(err) {
	case http.StatusNotFound:
		return nil, ErrGone
	case http.StatusForbidden:
		// One scan can be closed while the others are fine. When none can be exported, it is the account.
		n.refused[u.Key] = true
		if n.denied++; !n.worked && n.denied >= min(3, n.listed) {
			return nil, n.noRight(err)
		}
		return nil, ErrLater
	}
	if err != nil {
		return nil, err
	}
	delete(n.refused, u.Key)
	n.worked = true
	if err := n.ready(ctx, path); err != nil {
		return nil, err
	}
	err = n.web.Get(ctx, path+"/download", nil, nil, MostReport, func(in io.Reader) (err error) {
		list, err = report.Parse(in, MostReport)
		return err
	})
	if StatusOf(err) == http.StatusNotFound {
		return nil, ErrGone
	}
	return list, err
}

func (n *nessus) noRight(err error) *Problem {
	if n.cloud {
		return &Problem{Whole: true, Text: "The account may not export scans (403).", Do: "Give its user the role Scan Operator, and Can View on the scans.", Err: err}
	}
	return &Problem{Whole: true, Text: "Nessus does not let this account export scans (403).", Do: "Nessus Essentials cannot export at all. With another license, the user needs the role Standard and must see the scans.", Err: err}
}

// ready waits until the file is written. That takes minutes for a large scan.
func (n *nessus) ready(ctx context.Context, path string) error {
	wait := time.Second
	for waited := time.Duration(0); waited < longest; waited += wait {
		var state struct{ Status string }
		if err := n.web.Get(ctx, path+"/status", nil, nil, 1<<20, answer(&state, "Nessus")); StatusOf(err) == http.StatusNotFound {
			return ErrGone
		} else if err != nil {
			return err
		}
		switch state.Status {
		case "ready":
			return nil
		case "error", "canceled":
			return &report.Error{Text: "Nessus could not write the export of this scan. It is tried again after its next run."}
		}
		if err := n.web.pause(ctx, wait); err != nil {
			return err
		}
		wait = min(wait*3/2, 20*time.Second)
	}
	return &Problem{Text: "Nessus did not finish an export in half an hour.", Do: "It is tried again by itself."}
}

func (n *nessus) Check(ctx context.Context) (string, error) {
	version, err := n.product(ctx)
	if err != nil {
		return "", err
	}
	scans, err := n.see(ctx)
	if err != nil {
		return "", err
	}
	name := "Nessus"
	if n.cloud {
		name = "Tenable Vulnerability Management"
	} else if version != "" {
		name += " " + version
	}
	if len(scans) == 0 {
		return "The keys work with " + name + ", but no scan fits. Share the scans with this user, or check the names in the settings.", nil
	}
	text := fmt.Sprintf("Works. %s, sees %s", name, count(len(scans), "scan"))
	i := slices.IndexFunc(scans, func(s nessusScan) bool { return finished(s.Status) })
	if i < 0 {
		return text + ". None is finished right now, so the right to export could not be tried.", nil
	}
	// Whether exports are allowed can only be found out with one. It is asked for, but not waited for.
	if _, err := n.export(ctx, n.key(&scans[i])); StatusOf(err) == http.StatusForbidden {
		return "", n.noRight(err)
	} else if err != nil {
		return "", err
	}
	return text + ", and may export them.", nil
}
