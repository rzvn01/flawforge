package vex

import (
	"cmp"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/config"
)

type csafDocument struct {
	Document struct {
		Category  string `json:"category"`
		Version   string `json:"csaf_version"`
		Lang      string `json:"lang"`
		Title     string `json:"title"`
		Publisher struct {
			Category  string `json:"category"`
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"publisher"`
		Tracking struct {
			ID       string         `json:"id"`
			Status   string         `json:"status"`
			Version  string         `json:"version"`
			Initial  string         `json:"initial_release_date"`
			Current  string         `json:"current_release_date"`
			Revision []csafRevision `json:"revision_history"`
		} `json:"tracking"`
	} `json:"document"`
	Products struct {
		Names []csafProduct `json:"full_product_names"`
	} `json:"product_tree"`
	Vulnerabilities []*csafVulnerability `json:"vulnerabilities"`
}

type csafRevision struct {
	Date    string `json:"date"`
	Number  string `json:"number"`
	Summary string `json:"summary"`
}

type csafProduct struct {
	Name string `json:"name"`
	ID   string `json:"product_id"`
}

type csafVulnerability struct {
	CVE          string              `json:"cve,omitempty"`
	IDs          []csafID            `json:"ids,omitempty"`
	Notes        []csafNote          `json:"notes"`
	Status       map[string][]string `json:"product_status"`
	Flags        []csafFlag          `json:"flags,omitempty"`
	Threats      []csafDetail        `json:"threats,omitempty"`
	Remediations []csafDetail        `json:"remediations,omitempty"`
	taken        map[string]bool     // products with a status
}

type csafID struct {
	System string `json:"system_name"`
	Text   string `json:"text"`
}

type csafNote struct {
	Category string `json:"category"`
	Text     string `json:"text"`
}

type csafFlag struct {
	Label    string   `json:"label"`
	Date     string   `json:"date"`
	Products []string `json:"product_ids"`
}

type csafDetail struct {
	Category string   `json:"category"`
	Date     string   `json:"date"`
	Details  string   `json:"details"`
	Products []string `json:"product_ids"`
}

// The groups of a CSAF document are those of OpenVEX with the word known. Its flags have the names of our justifications.
var csafStatus = map[string]string{"under_investigation": "under_investigation", "affected": "known_affected", "not_affected": "known_not_affected"}

var csafCVE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// CSAF writes a CSAF 2.0 document of the profile VEX, and the name of its file, which the standard takes from its ID. Origin
// is the address of this installation: it stands for whoever says all this. A CVE is there once, with the decisions of all its
// hosts, and each host has one status for it.
func CSAF(items []app.Ruling, origin string, now time.Time) (data []byte, name string, err error) {
	if err := fits(items); err != nil {
		return nil, "", err
	}
	var doc csafDocument
	d := &doc.Document
	d.Category, d.Version, d.Lang, d.Title = "csaf_vex", "2.0", "en", "Decisions about vulnerabilities in force on "+now.UTC().Format(time.DateOnly)
	d.Publisher.Category, d.Publisher.Name, d.Publisher.Namespace = "user", "FlawForge", cmp.Or(origin, "https://flawforge.org")
	t := &d.Tracking
	t.ID, t.Status, t.Version, t.Initial, t.Current = "flawforge-vex-"+strings.TrimPrefix(documentID(), "urn:uuid:"), "final", "1", stamp(now), stamp(now)
	t.Revision = []csafRevision{{stamp(now), "1", "Written from the decisions in force"}}
	ids, by := map[string]string{}, map[string]*csafVulnerability{}
	for _, e := range items {
		status := csafStatus[openStatus[e.State]]
		if status == "" || len(e.Hosts) == 0 {
			continue
		}
		v := by[e.CVE]
		if v == nil {
			v = &csafVulnerability{Notes: []csafNote{{"summary", "What was decided about " + e.CVE + " on the hosts that have it."}}, Status: map[string][]string{}, taken: map[string]bool{}}
			if csafCVE.MatchString(e.CVE) {
				v.CVE = e.CVE
			} else {
				system, _, _ := strings.Cut(e.CVE, "-")
				v.IDs = []csafID{{system, e.CVE}}
			}
			by[e.CVE] = v
			doc.Vulnerabilities = append(doc.Vulnerabilities, v)
		}
		var on []string
		for _, h := range e.Hosts {
			id := ids[h.ID]
			if id == "" {
				id = "host:" + h.ID
				ids[h.ID] = id
				doc.Products.Names = append(doc.Products.Names, csafProduct{h.Name, id})
			}
			if !v.taken[id] {
				v.taken[id] = true
				on = append(on, id)
			}
		}
		if len(on) == 0 {
			continue
		}
		v.Status[status] = append(v.Status[status], on...)
		why := func(text string) string { return strings.TrimSuffix(text+": "+e.Reason, ": ") }
		switch e.State {
		case "Not affected", "False positive":
			if e.Justification != "" {
				v.Flags = append(v.Flags, csafFlag{e.Justification, e.At, on})
			}
			if e.Justification == "" || e.Reason != "" {
				text := map[bool]string{true: "Reported by mistake", false: "Assessed as not affected"}[e.State == "False positive"]
				v.Threats = append(v.Threats, csafDetail{"impact", e.At, why(text), on})
			}
		case "Remediation required":
			v.Remediations = append(v.Remediations, csafDetail{"vendor_fix", e.At, why("Remediation planned"), on})
		case "Fixed":
			v.Remediations = append(v.Remediations, csafDetail{"vendor_fix", e.At, why(unconfirmed), on})
		case "Risk accepted":
			v.Remediations = append(v.Remediations, csafDetail{"no_fix_planned", e.At, why("Risk accepted"), on})
		}
	}
	if len(doc.Vulnerabilities) == 0 {
		return nil, "", &app.Error{Status: http.StatusNotFound, Text: "No decision is in force, and a CSAF document needs one"}
	}
	data, err = config.EncodeJSON(doc, " ")
	return data, t.ID + ".json", err
}
