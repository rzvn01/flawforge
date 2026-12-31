package vex

// Reading the VEX document of a vendor. The file is somebody else's: it is limited in size, depth and number, and what
// is not understood is left unmatched, never guessed.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// Limits of a file that is read.
const (
	MostFile       = 5 << 20
	mostDepth      = 32
	mostStatements = 2000
	mostProducts   = 10000
	mostText       = 2000
)

// Status says what the maker says, in the words of OpenVEX.
const (
	NotAffected = "not_affected"
	Affected    = "affected"
	Fixed       = "fixed"
	Unsure      = "under_investigation"
)

// Read is a document of a maker.
type Read struct {
	Format, Author string
	Statements     []Claim
}

// Claim is what a maker says about one vulnerability and some products.
type Claim struct {
	CVE, Status, Justification, Note string
	Products                         []Product
}

// Product is what a claim is about. Why says why it can never be matched.
type Product struct {
	Purl, Why string
}

var justifications = map[string]bool{"component_not_present": true, "vulnerable_code_not_present": true,
	"vulnerable_code_not_in_execute_path": true, "vulnerable_code_cannot_be_controlled_by_adversary": true, "inline_mitigations_already_exist": true}

// shallow tells whether the lists and objects of a file are not nested deeper than a VEX document needs.
func shallow(data []byte) bool {
	depth, quoted := 0, false
	for i := 0; i < len(data); i++ {
		switch c := data[i]; {
		case quoted && c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '{' || c == '[':
			if depth++; depth > mostDepth {
				return false
			}
		case c == '}' || c == ']':
			depth--
		}
	}
	return true
}

// text is a text of the file without control characters, cut to a limit.
func text(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return ' '
		}
		return r
	}, s))
	if r := []rune(s); len(r) > mostText {
		return string(r[:mostText])
	}
	return s
}

var (
	errTooMany = fmt.Errorf("The file has more than %d statements or %d products", mostStatements, mostProducts)
	errLong    = fmt.Errorf("A name in the file is longer than %d characters", mostText)
)

// Parse reads an OpenVEX or a CycloneDX document. The errors are for people.
func Parse(data []byte) (*Read, error) {
	if len(data) > MostFile {
		return nil, errors.New("The file is larger than 5 MB")
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if !shallow(data) {
		return nil, errors.New("The file is nested too deeply to be a VEX document")
	}
	var head struct {
		Context any    `json:"@context"`
		Format  string `json:"bomFormat"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return nil, errors.New("The file is not a JSON document")
	}
	var out *Read
	var err error
	switch context, _ := head.Context.(string); {
	case strings.HasPrefix(context, "https://openvex.dev/ns"):
		out, err = readOpen(data)
	case head.Format == "CycloneDX":
		out, err = readCyclone(data)
	default:
		return nil, errors.New("This is neither an OpenVEX nor a CycloneDX VEX document")
	}
	if err != nil {
		return nil, err
	}
	products := 0
	for i := range out.Statements {
		c := &out.Statements[i]
		products += len(c.Products)
		if len(c.CVE) > mostText {
			return nil, errLong
		}
		c.CVE, c.Note = strings.ToUpper(text(c.CVE)), text(c.Note)
		if !justifications[c.Justification] {
			c.Justification = ""
		}
		// Another status is none: nothing is done with it, and no text of the file is shown as one.
		if c.Status != NotAffected && c.Status != Affected && c.Status != Fixed && c.Status != Unsure {
			c.Status = ""
		}
		for k := range c.Products {
			p := &c.Products[k]
			if len(p.Purl) > mostText {
				return nil, errLong
			}
			p.Purl = text(p.Purl)
		}
	}
	if len(out.Statements) > mostStatements || products > mostProducts {
		return nil, errTooMany
	}
	if len(out.Statements) == 0 {
		return nil, errors.New("There is no statement in this file")
	}
	out.Author = text(out.Author)
	return out, nil
}

type openProduct struct {
	ID          string `json:"@id"`
	Identifiers struct {
		Purl string `json:"purl"`
	} `json:"identifiers"`
	Subcomponents []json.RawMessage `json:"subcomponents"`
}

func readOpen(data []byte) (*Read, error) {
	var doc struct {
		Author     string `json:"author"`
		Statements []struct {
			Vulnerability json.RawMessage `json:"vulnerability"`
			Products      []openProduct   `json:"products"`
			Status        string          `json:"status"`
			Justification string          `json:"justification"`
			Impact        string          `json:"impact_statement"`
			Action        string          `json:"action_statement"`
			Notes         string          `json:"status_notes"`
		} `json:"statements"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, errors.New("The file is not a valid OpenVEX document")
	}
	if len(doc.Statements) > mostStatements {
		return nil, errTooMany
	}
	out := &Read{Format: "OpenVEX", Author: doc.Author}
	for _, s := range doc.Statements {
		c := Claim{Status: s.Status, Justification: s.Justification}
		// An object in the current version, a text in the first one.
		var v struct{ Name string }
		if json.Unmarshal(s.Vulnerability, &v) != nil {
			json.Unmarshal(s.Vulnerability, &v.Name) // neither: there is no name, and it matches nothing
		}
		c.CVE = v.Name
		for _, note := range []string{s.Impact, s.Action, s.Notes} {
			if note != "" {
				c.Note = strings.TrimSpace(c.Note + " " + note)
			}
		}
		for _, p := range s.Products {
			one := Product{Purl: p.Identifiers.Purl}
			if one.Purl == "" {
				one.Purl = p.ID
			}
			if len(p.Subcomponents) > 0 {
				one.Why = "The statement is about a part of this product only"
			}
			c.Products = append(c.Products, one)
		}
		out.Statements = append(out.Statements, c)
	}
	return out, nil
}

type cycloneComponent struct {
	Ref        string             `json:"bom-ref"`
	Purl       string             `json:"purl"`
	Components []cycloneComponent `json:"components"`
}

var cycloneStatus = map[string]string{"not_affected": NotAffected, "false_positive": NotAffected, "resolved": Fixed,
	"resolved_with_pedigree": Fixed, "exploitable": Affected, "in_triage": Unsure}

var cycloneJustification = map[string]string{"code_not_present": "vulnerable_code_not_present", "code_not_reachable": "vulnerable_code_not_in_execute_path",
	"protected_by_mitigating_control": "inline_mitigations_already_exist", "protected_at_runtime": "inline_mitigations_already_exist",
	"protected_at_perimeter": "inline_mitigations_already_exist", "protected_by_compiler": "inline_mitigations_already_exist"}

func readCyclone(data []byte) (*Read, error) {
	var doc struct {
		Metadata struct {
			Supplier     struct{ Name string }   `json:"supplier"`
			Manufacturer struct{ Name string }   `json:"manufacturer"`
			Authors      []struct{ Name string } `json:"authors"`
		} `json:"metadata"`
		Components      []cycloneComponent `json:"components"`
		Vulnerabilities []struct {
			ID       string `json:"id"`
			Analysis struct {
				State         string `json:"state"`
				Justification string `json:"justification"`
				Detail        string `json:"detail"`
			} `json:"analysis"`
			Affects []struct {
				Ref      string            `json:"ref"`
				Versions []json.RawMessage `json:"versions"`
			} `json:"affects"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, errors.New("The file is not a valid CycloneDX document")
	}
	if len(doc.Vulnerabilities) > mostStatements {
		return nil, errTooMany
	}
	m := doc.Metadata
	out := &Read{Format: "CycloneDX VEX", Author: m.Supplier.Name}
	if out.Author == "" {
		out.Author = m.Manufacturer.Name
	}
	if out.Author == "" && len(m.Authors) > 0 {
		out.Author = m.Authors[0].Name
	}
	purls := map[string]string{}
	var walk func([]cycloneComponent)
	walk = func(list []cycloneComponent) {
		for _, c := range list {
			if c.Ref != "" && c.Purl != "" {
				purls[c.Ref] = c.Purl
			}
			walk(c.Components) // the depth of the file is limited
		}
	}
	walk(doc.Components)
	for _, v := range doc.Vulnerabilities {
		c := Claim{CVE: v.ID, Status: cycloneStatus[v.Analysis.State], Justification: cycloneJustification[v.Analysis.Justification], Note: v.Analysis.Detail}
		if c.Justification == "" && v.Analysis.Justification != "" {
			c.Note = strings.TrimSpace(v.Analysis.Justification + " " + c.Note)
		}
		for _, a := range v.Affects {
			one := Product{Purl: purls[a.Ref]}
			if one.Purl == "" {
				one.Purl = a.Ref
				if _, after, ok := strings.Cut(a.Ref, "#"); ok && strings.HasPrefix(a.Ref, "urn:cdx:") {
					one.Purl = after
					if p := purls[after]; p != "" {
						one.Purl = p
					}
				}
			}
			if len(a.Versions) > 0 {
				one.Why = "The statement is about a range of versions, which is not compared"
			}
			c.Products = append(c.Products, one)
		}
		out.Statements = append(out.Statements, c)
	}
	return out, nil
}
