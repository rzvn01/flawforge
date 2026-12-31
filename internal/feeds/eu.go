package feeds

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/rzvn01/flawforge/internal/app"
)

// The EU has a list of its own (EU KEV). The CSIRTs of the member states and ENISA keep it: vulnerabilities whose
// exploitation they have confirmed, or their maker. It is much shorter than that of CISA and has no dates to fix by. The
// project may use it when it names the source, as ENISA allows for what it publishes.
const (
	EUURL = "https://raw.githubusercontent.com/enisaeu/CNW/main/eukev/eukev.json"
	// EUPage is the list for people.
	EUPage = "https://github.com/enisaeu/CNW/tree/main/eukev"
)

// Lists of known exploited vulnerabilities, as the settings name them.
const (
	CISA = "cisa"
	EU   = "eu"
	Both = "both"
)

// NeedsEU tells whether a choice of lists has the one of the EU in it.
func NeedsEU(lists string) bool { return lists == EU || lists == Both }

var errNoEU = errors.New("The EU list of exploited vulnerabilities holds no CVE. Download it again")

// words are one text or a list of texts: the list changed from one to the other once.
type words []string

func (w *words) UnmarshalJSON(raw []byte) error {
	if raw[0] != '[' {
		var one text
		err := one.UnmarshalJSON(raw)
		*w = words{string(one)}
		return err
	}
	var all []text
	if err := json.Unmarshal(raw, &all); err != nil {
		return err
	}
	for _, t := range all {
		*w = append(*w, string(t))
	}
	return nil
}

type euEntry struct {
	CVE        text  `json:"cveID"`
	Name       text  `json:"vulnerabilityName"`
	Vendor     text  `json:"vendorProject"`
	Product    text  `json:"product"`
	Reported   text  `json:"dateReported"`
	Exploiting words `json:"exploitationType"`
}

// parseEU reads the list of the EU.
func parseEU(content []byte) (*Part, error) {
	if len(content) > largestKEV {
		return nil, errTooLarge
	}
	var raw []json.RawMessage
	if err := json.Unmarshal(content, &raw); err != nil {
		return nil, errors.New("The EU list of exploited vulnerabilities is incomplete. Download it again")
	}
	if len(raw) > mostExploited {
		return nil, errTooLarge
	}
	p := &Part{Kind: "eukev", Exploited: make(map[string]app.Exploit, len(raw))}
	for _, one := range raw {
		var e euEntry
		if json.Unmarshal(one, &e) != nil || !cveID.MatchString(string(e.CVE)) {
			continue
		}
		x := app.Exploit{Name: start(string(e.Name), 200)}
		if x.Name == "" {
			x.Name = start(strings.TrimSpace(string(e.Vendor)+" "+string(e.Product)), 200)
		}
		if day := strings.ReplaceAll(string(e.Reported), "/", "-"); dates(day) {
			x.Added, p.Date = day, max(p.Date, day)
		}
		for _, how := range e.Exploiting {
			x.Ransomware = x.Ransomware || strings.EqualFold(how, "ransomware")
		}
		p.Exploited[string(e.CVE)] = x
	}
	// The list changes its form now and then. One that is mostly not understood must not look like a short one.
	if len(p.Exploited) == 0 || 2*len(p.Exploited) < len(raw) {
		return nil, errNoEU
	}
	p.Version = p.Date
	return p, nil
}

// Known returns the CVEs that are known to be exploited, by the lists that count. With the list of the EU among them,
// each says which list has it and since when.
func (f *Feeds) Known(lists string) map[string]app.Exploit {
	if !NeedsEU(lists) {
		return f.Exploited
	}
	out := map[string]app.Exploit{}
	add := func(list string, from map[string]app.Exploit) {
		for id, x := range from {
			on := []app.Listing{{List: list, Since: x.Added}}
			if known, ok := out[id]; ok {
				on = append(known.Lists, on...)
				x.Ransomware = x.Ransomware || known.Ransomware
				x.Name, x.Due = known.Name, known.Due
				if x.Added == "" || known.Added != "" && known.Added < x.Added {
					x.Added = known.Added
				}
			}
			x.Lists = on
			out[id] = x
		}
	}
	if lists == Both {
		add(CISA, f.Exploited)
	}
	if f.EU != nil {
		add(EU, f.EU.Exploited)
	}
	return out
}

// Missing names the lists that count and are not there.
func (f *Feeds) Missing(lists string) (out []string) {
	if lists != EU && len(f.Exploited) == 0 {
		out = append(out, CISA)
	}
	if NeedsEU(lists) && f.EU.Len() == 0 {
		out = append(out, EU)
	}
	return
}

// Guard returns every CVE that any list names, also one that does not count: what somebody exploits never leaves without a
// proof or a person, whatever the settings say about deadlines. It is empty when a list that counts is missing, because
// then nobody knows what is exploited.
func (f *Feeds) Guard(lists string) map[string]app.Exploit {
	if len(f.Missing(lists)) > 0 {
		return map[string]app.Exploit{}
	}
	if f.EU.Len() == 0 {
		return f.Exploited
	}
	return f.Known(Both)
}

// Oldest is when the list that counts and was read the longest ago was read. It is empty when one is missing or does not say.
func (f *Feeds) Oldest(lists string) string {
	if len(f.Missing(lists)) > 0 {
		return ""
	}
	at := f.Updated
	if lists != EU && f.KEV != nil {
		at = min(at, f.KEV.At)
	}
	if NeedsEU(lists) {
		at = min(at, f.EU.At)
	}
	return at
}
