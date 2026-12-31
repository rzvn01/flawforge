// Package vex writes decisions as VEX (Vulnerability Exploitability eXchange) documents, made to be passed on. The
// note is part of a statement; owners and authors are not.
package vex

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/config"
)

// Decisions only apply to hosts a scan still reports, so "Marked fixed" is a claim that no scan has confirmed yet.
const unconfirmed = "Marked as fixed, not yet confirmed by a scan"

func documentID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// mostBytes is about what the hosts of all decisions may take in a document, which is made in memory.
const mostBytes = 150 << 20

func fits(items []app.Ruling) error {
	size := 0
	for _, e := range items {
		for _, h := range e.Hosts {
			size += 40 + len(h.ID)
			for i := range len(h.ID) {
				if c := h.ID[i]; c < '0' || c > 'z' {
					size += 2 // it is written as %20
				}
			}
		}
	}
	if size > mostBytes {
		return &app.Error{Status: http.StatusRequestEntityTooLarge, Text: "There are more decided findings than fit into one document"}
	}
	return nil
}

type openDocument struct {
	Context    string      `json:"@context"`
	ID         string      `json:"@id"`
	Author     string      `json:"author"`
	Timestamp  string      `json:"timestamp"`
	Version    int         `json:"version"`
	Statements []statement `json:"statements"`
}

type statement struct {
	Vulnerability struct {
		Name string `json:"name"`
	} `json:"vulnerability"`
	Products      []product `json:"products"`
	Status        string    `json:"status"`
	Timestamp     string    `json:"timestamp"`
	Justification string    `json:"justification,omitempty"`
	Impact        string    `json:"impact_statement,omitempty"`
	Action        string    `json:"action_statement,omitempty"`
}

type product struct {
	ID string `json:"@id"`
}

var openStatus = map[string]string{
	"Investigating":        "under_investigation",
	"Remediation required": "affected",
	"Risk accepted":        "affected",
	"Not affected":         "not_affected",
	"False positive":       "not_affected",
	"Fixed":                "affected",
}

// OpenVEX writes an OpenVEX 0.2.0 document. Its justifications have the names the app stores.
func OpenVEX(items []app.Ruling, now time.Time) ([]byte, error) {
	if err := fits(items); err != nil {
		return nil, err
	}
	ids := map[string]string{} // one text for each host, however many decisions there are
	doc := openDocument{Context: "https://openvex.dev/ns/v0.2.0", ID: documentID(), Author: "FlawForge", Timestamp: stamp(now), Version: 1, Statements: []statement{}}
	for _, e := range items {
		status := openStatus[e.State]
		if status == "" || len(e.Hosts) == 0 {
			continue
		}
		s := statement{Status: status, Timestamp: e.At}
		s.Vulnerability.Name = e.CVE
		for _, h := range e.Hosts {
			id := ids[h.ID]
			if id == "" {
				id = "urn:flawforge:host:" + config.EncodeComponent(h.ID)
				ids[h.ID] = id
			}
			s.Products = append(s.Products, product{id})
		}
		switch status {
		case "not_affected":
			// The standard asks for a reason: the chosen justification, or a statement in words.
			s.Justification, s.Impact = e.Justification, e.Reason
			if s.Justification == "" && s.Impact == "" {
				s.Impact = "Assessed as not affected"
				if e.State == "False positive" {
					s.Impact = "Reported by mistake"
				}
			}
		case "affected":
			s.Action = "Remediation planned"
			switch e.State {
			case "Fixed":
				s.Action = unconfirmed
			case "Risk accepted":
				s.Action = "Risk accepted"
			}
			if e.Reason != "" {
				s.Action += ": " + e.Reason
			}
		}
		doc.Statements = append(doc.Statements, s)
	}
	return config.EncodeJSON(doc, " ")
}

type cycloneDocument struct {
	Format   string `json:"bomFormat"`
	Spec     string `json:"specVersion"`
	Serial   string `json:"serialNumber"`
	Version  int    `json:"version"`
	Metadata struct {
		Timestamp string `json:"timestamp"`
		Tools     struct {
			Components []tool `json:"components"`
		} `json:"tools"`
	} `json:"metadata"`
	Components      []component     `json:"components"`
	Vulnerabilities []vulnerability `json:"vulnerabilities"`
}

type tool struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

type component struct {
	Type string `json:"type"`
	Ref  string `json:"bom-ref"`
	Name string `json:"name"`
}

type vulnerability struct {
	ID       string    `json:"id"`
	Analysis analysis  `json:"analysis"`
	Affects  []affects `json:"affects"`
}

type analysis struct {
	State         string   `json:"state"`
	Justification string   `json:"justification,omitempty"`
	Response      []string `json:"response,omitempty"`
	Detail        string   `json:"detail,omitempty"`
	FirstIssued   string   `json:"firstIssued"`
}

type affects struct {
	Ref string `json:"ref"`
}

var cycloneState = map[string]string{
	"Investigating":        "in_triage",
	"Remediation required": "exploitable",
	"Risk accepted":        "exploitable",
	"Not affected":         "not_affected",
	"False positive":       "false_positive",
	"Fixed":                "exploitable",
}

var cycloneReason = map[string]string{
	"component_not_present":                             "code_not_present",
	"vulnerable_code_not_present":                       "code_not_present",
	"vulnerable_code_not_in_execute_path":               "code_not_reachable",
	"vulnerable_code_cannot_be_controlled_by_adversary": "code_not_reachable",
	"inline_mitigations_already_exist":                  "protected_by_mitigating_control",
}

// CycloneDX writes a CycloneDX 1.5 document: hosts are components of the type "device", and each statement is a
// vulnerability with an analysis.
func CycloneDX(items []app.Ruling, now time.Time) ([]byte, error) {
	doc := cycloneDocument{Format: "CycloneDX", Spec: "1.5", Serial: documentID(), Version: 1, Components: []component{}, Vulnerabilities: []vulnerability{}}
	doc.Metadata.Timestamp, doc.Metadata.Tools.Components = stamp(now), []tool{{"application", "FlawForge"}}
	if err := fits(items); err != nil {
		return nil, err
	}
	refs := map[string]string{}
	for _, e := range items {
		if cycloneState[e.State] == "" || len(e.Hosts) == 0 {
			continue
		}
		v := vulnerability{ID: e.CVE, Analysis: analysis{State: cycloneState[e.State], FirstIssued: e.At}}
		for _, h := range e.Hosts {
			ref := refs[h.ID]
			if ref == "" {
				ref = "host:" + h.ID
				refs[h.ID] = ref
				doc.Components = append(doc.Components, component{"device", ref, h.Name})
			}
			v.Affects = append(v.Affects, affects{ref})
		}
		claim := ""
		switch e.State {
		case "Fixed":
			claim = unconfirmed
		case "Not affected":
			v.Analysis.Justification = cycloneReason[e.Justification]
		case "Risk accepted":
			v.Analysis.Response = []string{"will_not_fix"}
		case "Remediation required":
			v.Analysis.Response = []string{"update"}
		}
		for _, part := range []string{claim, app.Justifications[e.Justification], e.Reason} {
			if part != "" {
				v.Analysis.Detail = strings.TrimPrefix(v.Analysis.Detail+". "+part, ". ")
			}
		}
		doc.Vulnerabilities = append(doc.Vulnerabilities, v)
	}
	return config.EncodeJSON(doc, " ")
}
