package feeds

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/rzvn01/flawforge/internal/app"
)

var (
	cveID      = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	kevHead    = regexp.MustCompile(`^\s*"?cveID`)
	scoreDate  = regexp.MustCompile(`score_date:([0-9-]+)`)
	errPartial = errors.New("The KEV file is incomplete. Download it again")
	errNoKEV   = errors.New("The KEV file holds no CVE. Download it again")
)

// text accepts any JSON value and keeps it as text, so that one odd entry does not spoil a whole list.
type text string

func (t *text) UnmarshalJSON(raw []byte) error {
	*t = text(raw)
	if raw[0] == '"' {
		return json.Unmarshal(raw, (*string)(t))
	}
	if s := string(raw); s == "null" || s == "false" || s == "0" {
		*t = ""
	}
	return nil
}

// kevList stops at a number no real list comes near. Small entries take far more memory than their text.
type kevList []kevEntry

func (l *kevList) UnmarshalJSON(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	if open, err := d.Token(); err != nil || open != json.Delim('[') {
		return errNoKEV
	}
	for d.More() {
		if len(*l) == mostExploited {
			return errTooLarge
		}
		var e kevEntry
		if err := d.Decode(&e); err != nil {
			return errNoKEV
		}
		*l = append(*l, e)
	}
	return nil
}

type kevEntry struct {
	CVE        text `json:"cveID"`
	Name       text `json:"vulnerabilityName"`
	Added      text `json:"dateAdded"`
	Due        text `json:"dueDate"`
	Ransomware text `json:"knownRansomwareCampaignUse"`
}

// parseKEV reads the list of known exploited vulnerabilities, as JSON or as CSV.
func parseKEV(content []byte) (*Part, error) {
	if len(content) > largestKEV {
		return nil, errTooLarge // its texts are in memory several times while it is read
	}
	var list kevList
	var version string
	if kevHead.Match(content) {
		var err error
		if list, err = kevFromCSV(string(content)); err != nil {
			return nil, err
		}
	} else {
		var catalog struct {
			Version         text            `json:"catalogVersion"`
			Count           json.RawMessage `json:"count"`
			Vulnerabilities json.RawMessage `json:"vulnerabilities"`
		}
		if err := json.Unmarshal(content, &catalog); err != nil {
			if broken := new(json.SyntaxError); errors.As(err, &broken) {
				return nil, fmt.Errorf("The KEV catalog is not valid JSON: %w", err)
			}
			return nil, errNoKEV
		}
		if err := list.UnmarshalJSON(catalog.Vulnerabilities); err != nil {
			return nil, err
		}
		if n, err := strconv.Atoi(string(catalog.Count)); err == nil && n != len(list) && len(list) > 0 {
			return nil, errPartial
		}
		version = string(catalog.Version)
	}
	p := &Part{Kind: "kev", Exploited: make(map[string]app.Exploit, len(list))}
	for _, v := range list {
		if !cveID.MatchString(string(v.CVE)) {
			continue
		}
		p.Exploited[string(v.CVE)] = app.Exploit{Added: string(v.Added), Due: string(v.Due), Ransomware: v.Ransomware == "Known", Name: start(string(v.Name), 200)}
	}
	if len(p.Exploited) == 0 {
		return nil, errNoKEV
	}
	// The newest entry dates the list, so the JSON and CSV versions can be compared. One with an odd date does not count.
	for _, e := range p.Exploited {
		if dates(e.Added) {
			p.Date = max(p.Date, e.Added)
		}
	}
	p.Version = cmp.Or(version, p.Date)
	return p, nil
}

// dates tells whether a list can have this date. One in the future would keep all later lists away.
func dates(day string) bool {
	at, err := time.Parse(time.DateOnly, day)
	return err == nil && at.Before(time.Now().UTC().AddDate(0, 0, 1))
}

// start returns the first characters of a text, counted as browsers do.
func start(s string, most int) string {
	n := 0
	for i, r := range s {
		if n += utf16.RuneLen(r); n > most {
			return s[:i]
		}
	}
	return s
}

// kevFromCSV reads the CSV version. It has no version or count: every row must be complete instead.
func kevFromCSV(content string) ([]kevEntry, error) {
	rows, err := csvRows(content)
	if err != nil {
		return nil, err
	}
	head := rows[0]
	var list []kevEntry
	for _, row := range rows[1:] {
		if len(row) != len(head) {
			return nil, errPartial
		}
		var e kevEntry
		for i, name := range head {
			switch cell := text(row[i]); name {
			case "cveID":
				e.CVE = cell
			case "vulnerabilityName":
				e.Name = cell
			case "dateAdded":
				e.Added = cell
			case "dueDate":
				e.Due = cell
			case "knownRansomwareCampaignUse":
				e.Ransomware = cell
			}
		}
		list = append(list, e)
	}
	return list, nil
}

// csvRows reads CSV with quoted cells, which may hold commas, doubled quotes and line breaks. encoding/csv skips
// empty lines and changes line breaks, so an incomplete file could pass.
func csvRows(content string) (rows [][]string, err error) {
	var row []string
	var cell []byte
	quoted := false
	next := func() {
		row, cell = append(row, string(cell)), cell[:0]
	}
	for i := 0; i < len(content); i++ {
		c := content[i]
		if len(rows) > mostExploited {
			return nil, errTooLarge
		}
		if len(row) > mostColumns {
			return nil, errPartial
		}
		switch {
		case quoted && c == '"' && i+1 < len(content) && content[i+1] == '"':
			cell = append(cell, c)
			i++
		case c == '"':
			quoted = !quoted
		case quoted:
			cell = append(cell, c)
		case c == ',':
			next()
		case c == '\n':
			next()
			rows, row = append(rows, row), nil
		case c != '\r':
			cell = append(cell, c)
		}
	}
	if quoted {
		return nil, errPartial
	}
	if len(cell) > 0 || len(row) > 0 {
		next()
		rows = append(rows, row)
	}
	return rows, nil
}

// parseEPSS reads the chances of exploitation.
func parseEPSS(content []byte) (*Part, error) {
	p := &Part{Kind: "epss", Chance: map[string]app.Probability{}}
	id, score, percentile := -1, -1, -1
	for line := range bytes.Lines(content) {
		row := strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r")
		if row == "" {
			continue
		}
		if row[0] == '#' {
			if m := scoreDate.FindStringSubmatch(row); m != nil {
				p.Date = ""
				if dates(m[1]) {
					p.Date = m[1]
				}
			}
			continue
		}
		cells := strings.SplitN(row, ",", 20)
		if id < 0 {
			for i, name := range cells {
				switch name {
				case "cve":
					id = i
				case "epss":
					score = i
				case "percentile":
					percentile = i
				}
			}
			if id < 0 || score < 0 || percentile < 0 {
				return nil, errors.New("Unknown EPSS columns")
			}
			continue
		}
		if len(cells) <= max(id, score, percentile) || !cveID.MatchString(cells[id]) {
			continue
		}
		s, ok := share(cells[score])
		q, fine := share(cells[percentile])
		if ok && fine {
			if len(p.Chance) == mostChances {
				return nil, errTooLarge
			}
			p.Chance[cells[id]] = app.Probability(math.Round(s*10000)*100000 + math.Round(q*10000))
		}
	}
	if len(p.Chance) < 1000 {
		return nil, errors.New("The EPSS file is incomplete. Download it again")
	}
	p.Version = p.Date
	return p, nil
}

// share reads a number from 0 to 1. An empty cell is 0.
func share(cell string) (float64, bool) {
	if cell == "" {
		return 0, true
	}
	n, err := strconv.ParseFloat(cell, 64)
	return n, err == nil && n >= 0 && n <= 1
}
