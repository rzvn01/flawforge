package tickets

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rzvn01/flawforge/internal/connect"
)

// ServiceNow, made from the public documentation of the Table API. Description and work notes are plain text.
//
// ServiceNow leaves out a field that the account may not write, and a condition of a query that it does not understand.
// So what comes back is compared here again.

const mostSnowText = 4000 // characters of the description of a task, what is longer is cut off there

var serviceNowKind = &kind{connect.Kind{
	ID: "servicenow", Title: "ServiceNow", About: "Creates incidents, or records of another task table, and reads whether they are closed." + standIn,
	Address: connect.Field{Label: "Address of the instance", Example: "https://example.service-now.com"},
	User:    connect.Field{Label: "User name of the account", Needed: true, Example: "flawforge"},
	Secret:  connect.Field{Label: "Password", Needed: true, Hint: "Of an account for FlawForge alone, with web service access only, that may create, read and add work notes in this table."},
	Options: []connect.Field{{ID: "table", Label: "Table", Type: "text", Example: "incident", Hint: "Empty: incident. It has to be a task table."}},
	Check: func(c *connect.Config) (all []connect.Wrong) {
		if t := c.Text("table"); t != "" && !snowTable.MatchString(t) {
			all = append(all, wrong("table", "must be the name of a table, such as incident")...)
		}
		if strings.ContainsAny(c.Username, "^:\r\n") {
			all = append(all, wrong("username", "cannot have ^ or : in it")...)
		}
		return all
	},
}, openServiceNow}

var (
	snowTable = regexp.MustCompile(`^[a-z][a-z0-9_]{0,79}$`)
	snowID    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	// [code] makes a journal field show HTML.
	snowCode = regexp.MustCompile(`(?i)\[(\s*/?\s*code\s*)\]`)
)

type serviceNow struct {
	*web
	table, user string
}

func openServiceNow(c *connect.Config, t connect.Tools) (System, error) {
	if c.Username == "" {
		return nil, &connect.Problem{Text: "ServiceNow needs the user name of the account.", Do: "Type it."}
	}
	w, err := openWeb(c, t, c.Address, nil)
	if err != nil {
		return nil, err
	}
	// A password can have what no token has.
	w.sign = func(h http.Header) error {
		password, err := c.Password.Read()
		if err != nil {
			return err
		}
		r := http.Request{Header: h}
		r.SetBasicAuth(c.Username, strings.TrimRight(password, "\r\n"))
		return nil
	}
	return &serviceNow{w, cmp.Or(c.Text("table"), "incident"), c.Username}, nil
}

func (s *serviceNow) path(more string) string { return "/api/now/table/" + s.table + more }

// harmless takes away what ServiceNow reads as markup. @[ is a mention, and it goes first: in one pass the bracket of
// @[code] would belong to the mention, and the tag would stay.
func harmless(text string) string {
	return snowCode.ReplaceAllString(strings.ReplaceAll(text, "@[", "@ ["), "($1)")
}

func snowText(d []line) string { return harmless(plainText(d)) }

// description keeps the link and the mark at the end, which ServiceNow would cut off.
func description(t *Ticket) string {
	text := t.fitting(mostSnowText, snowText)
	if units(text) <= mostSnowText {
		return text
	}
	end := "\n\n" + t.Link + "\n" + mark(t.ID) + " " + t.Key
	for units(text)+units(end) > mostSnowText && text != "" {
		_, size := utf8.DecodeLastRuneInString(text)
		text = text[:len(text)-size]
	}
	return text + end
}

type snowRecord struct {
	ID          string `json:"sys_id"`
	Number      string `json:"number"`
	Description string `json:"description"`
	Correlation string `json:"correlation_id"`
	By          string `json:"sys_created_by"`
	Active      string `json:"active"`
}

func (s *serviceNow) made(id, number string) (*Made, bool) {
	if !snowID.MatchString(id) {
		return nil, false
	}
	address := s.base + "/nav_to.do?uri=" + url.QueryEscape(s.table+".do?sys_id="+id)
	if !plainName.MatchString(number) {
		number = ""
	}
	return &Made{Number: number, URL: &address, Ref: id}, true
}

func (s *serviceNow) list(ctx context.Context, query string) ([]snowRecord, error) {
	var said struct{ Result *[]snowRecord }
	err := s.ask(ctx, http.MethodGet, s.path(""), url.Values{"sysparm_query": {query}, "sysparm_limit": {"100"}, "sysparm_fields": {"sys_id,number,description,correlation_id,sys_created_by,active"}}, nil, &said)
	if err != nil {
		return nil, err
	}
	if said.Result == nil {
		return nil, &connect.Problem{Text: "The answer is not one of ServiceNow.", Do: "Check the address."}
	}
	return *said.Result, nil
}

func (s *serviceNow) Check(ctx context.Context) (string, error) {
	all, err := s.list(ctx, "ORDERBYDESCsys_created_on")
	if statusOf(err) == http.StatusBadRequest {
		return "", &connect.Problem{Text: "ServiceNow has no table " + s.table + " (400).", Do: "Check its name.", Err: err}
	}
	if err != nil {
		return "", err
	}
	if len(all) > 0 && !slices.ContainsFunc(all, func(r snowRecord) bool { return r.Active == "true" || r.Active == "false" }) {
		return "", &connect.Problem{Text: "The records of " + s.table + " do not say whether they are active, so FlawForge cannot tell whether one is closed.", Do: "Choose a task table, and let the account read its field active."}
	}
	return "FlawForge can read the table " + s.table + ". Whether it may write shows with the first ticket.", nil
}

func (s *serviceNow) Create(ctx context.Context, t *Ticket) (*Made, error) {
	body := map[string]string{"short_description": harmless(heading(t.Title, 160, false)), "description": description(t), "correlation_id": t.ID, "correlation_display": "FlawForge"}
	var said struct{ Result snowRecord }
	if err := s.ask(ctx, http.MethodPost, s.path(""), nil, body, &said); err != nil {
		return nil, noTicket(err, s.title)
	}
	m, ok := s.made(said.Result.ID, said.Result.Number)
	if !ok {
		return nil, noTicket(&connect.Problem{Text: "The answer has no ID of a record.", Err: &refusal{status: http.StatusCreated, unsure: true}}, s.title)
	}
	return m, nil
}

func (s *serviceNow) State(ctx context.Context, ref string) (*State, error) {
	if !snowID.MatchString(ref) {
		return nil, ErrGone
	}
	type value struct {
		Value string `json:"value"`
		Shown string `json:"display_value"`
	}
	var said struct {
		Result struct {
			ID     value `json:"sys_id"`
			Number value `json:"number"`
			State  value `json:"state"`
			Active value `json:"active"`
		}
	}
	err := s.ask(ctx, http.MethodGet, s.path("/"+ref), url.Values{"sysparm_display_value": {"all"}, "sysparm_fields": {"sys_id,number,state,active"}}, nil, &said)
	if statusOf(err) == http.StatusNotFound {
		// An account that lost its right to read gets the same. It sees no record at all then.
		all, err := s.list(ctx, "ORDERBYDESCsys_created_on")
		if err != nil {
			return nil, err
		}
		if len(all) == 0 {
			return nil, &connect.Problem{Text: "The account sees no record of the table " + s.table + ", so it is not known whether this one is gone.", Do: "Check the rights of the account."}
		}
		return nil, ErrGone
	}
	if err != nil {
		return nil, err
	}
	r := said.Result
	m, ok := s.made(r.ID.Value, r.Number.Value)
	if !ok || r.ID.Value != ref || r.Active.Value != "true" && r.Active.Value != "false" {
		return nil, &connect.Problem{Text: "ServiceNow does not say whether the record is closed.", Do: "Let the account read the field active of the table."}
	}
	open := r.Active.Value == "true"
	return &State{open, cmp.Or(word(r.State.Shown), map[bool]string{true: "Open", false: "Closed"}[open]), m.Number, m.URL}, nil
}

func (s *serviceNow) Comment(ctx context.Context, ref string, about *Fixed) error {
	if !snowID.MatchString(ref) {
		return ErrGone
	}
	err := s.ask(ctx, http.MethodPatch, s.path("/"+ref), url.Values{"sysparm_fields": {"sys_id"}}, map[string]string{"work_notes": snowText(about.document())}, nil)
	if statusOf(err) == http.StatusNotFound {
		return ErrGone
	}
	return err
}

// Find looks for the ID in its own field, and in the text for an account that may not write that field. No time is
// needed, and a query would take it in the time zone of the account.
func (s *serviceNow) Find(ctx context.Context, id string, _ time.Time) (*Made, error) {
	if strings.ContainsAny(id, "^\r\n") || id == "" {
		return nil, nil // no ticket has such an ID
	}
	all, err := s.list(ctx, "correlation_id="+id+"^ORdescriptionLIKE"+mark(id))
	if err != nil {
		return nil, err
	}
	for _, r := range all {
		if r.Correlation == id || strings.Contains(r.Description, mark(id)) {
			if m, ok := s.made(r.ID, r.Number); ok {
				return m, nil
			}
		}
	}
	if len(all) >= 100 {
		return nil, errFull
	}
	return nil, nil
}

func (s *serviceNow) Known(ctx context.Context, key string) (out []Known, err error) {
	all, err := s.list(ctx, "active=true^sys_created_by="+s.user+"^descriptionLIKE"+key)
	if err != nil {
		return nil, err
	}
	if len(all) >= 100 {
		return nil, fullProblem
	}
	for _, r := range all {
		if !strings.Contains(r.Description, key) || !strings.EqualFold(r.By, s.user) || r.Active == "false" {
			continue
		}
		m, ok := s.made(r.ID, r.Number)
		if !ok || r.Active != "true" {
			return nil, &connect.Problem{Text: "ServiceNow does not say whether a record is closed.", Do: "Let the account read the field active of the table."}
		}
		out = append(out, Known{*m, idIn(r.Description), false})
	}
	return out, nil
}
