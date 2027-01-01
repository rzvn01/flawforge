package app

import (
	"cmp"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rzvn01/flawforge/internal/columns"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Checks are the results of the configuration assessment for the hosts of an inventory. They never change either.
type Checks struct {
	inv   *triage.Inventory
	found *scan.Assessment
	rows  []*CheckRow
}

// CheckRow is one failed check in the list.
type CheckRow struct {
	Key        string   `json:"key"`
	Policy     string   `json:"policy"`
	PolicyName string   `json:"policyName"`
	ID         int      `json:"id"`
	Title      string   `json:"title"`
	Compliance []string `json:"compliance"`
	Hosts      int      `json:"hosts"`
	Assessed   int      `json:"assessed"` // hosts the policy was checked on

	on []int // positions of the hosts that fail it
}

// NewChecks finds the hosts behind the results. Without an assessment there are no checks.
func NewChecks(inv *triage.Inventory, found *scan.Assessment) *Checks {
	c := &Checks{inv: inv, found: found}
	if found == nil {
		return c
	}
	byKey, assessed := map[string][]int{}, map[string]int{}
	var order []string // of their first host
	for n := range inv.Hosts {
		for _, p := range c.policies(&inv.Hosts[n]) {
			assessed[p.Policy]++
			for _, key := range p.Failed {
				if byKey[key] == nil {
					order = append(order, key)
				}
				byKey[key] = append(byKey[key], n)
			}
		}
	}
	for _, key := range order {
		k, on := found.Checks[key], byKey[key]
		c.rows = append(c.rows, &CheckRow{Key: key, Policy: k.Policy, PolicyName: k.PolicyName, ID: k.ID, Title: k.Title, Compliance: k.Compliance, Hosts: len(on), Assessed: assessed[k.Policy], on: on})
	}
	slices.SortStableFunc(c.rows, func(a, b *CheckRow) int { return cmp.Or(b.Hosts-a.Hosts, triage.CompareText(a.Title, b.Title)) })
	return c
}

// policies returns the results of a host, of the first server that has some. Wazuh gives the ID of a removed agent to another
// one, whose results are not those of the removed host.
func (c *Checks) policies(h *triage.Host) []scan.Policy {
	if h.Agent != nil && h.Agent.Status == "removed" {
		return nil
	}
	for _, own := range c.inv.LivingIDs(h) {
		if found, ok := c.found.Agents[triage.AgentID(own)]; ok {
			return found
		}
	}
	return nil
}

// Count is the number of checks that fail somewhere.
func (c *Checks) Count() int { return len(c.rows) }

// Updated is when the results were read, or nil.
func (c *Checks) Updated() *string {
	if c.found == nil {
		return nil
	}
	text := c.found.Updated.UTC().Format(timeText)
	return &text
}

// Progress is how many hosts of how many are read, while the first reading is on its way. Otherwise both are 0.
func (c *Checks) Progress() (read, of int) {
	if c.found == nil || c.found.Of == 0 {
		return 0, 0
	}
	return len(c.found.Agents), c.found.Of
}

// Unread counts the hosts whose results could not be read last time, or were more than FlawForge reads, and those among
// them that have no earlier results either.
func (c *Checks) Unread() (hosts, unknown int) {
	for _, h := range c.UnreadHosts() {
		hosts++
		if !h.Earlier {
			unknown++
		}
	}
	return hosts, unknown
}

// UnreadHost is a host whose configuration checks could not be read last time.
type UnreadHost struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Earlier bool   `json:"earlier" about:"Its earlier results are still shown."`
}

// UnreadHosts lists the hosts that Unread counts, by name.
func (c *Checks) UnreadHosts() []UnreadHost {
	out := []UnreadHost{}
	if c.found == nil || len(c.found.Failed) == 0 {
		return out
	}
	failed := map[string]bool{}
	for _, id := range c.found.Failed {
		failed[id] = true
	}
	for n := range c.inv.Hosts {
		h := &c.inv.Hosts[n]
		if h.Agent == nil || h.Agent.Status == "removed" {
			continue
		}
		unread, fresh, earlier := false, false, false
		for _, own := range c.inv.LivingIDs(h) {
			id := triage.AgentID(own)
			_, has := c.found.Agents[id]
			unread, fresh, earlier = unread || failed[id], fresh || has && !failed[id], earlier || has
		}
		if unread && !fresh {
			out = append(out, UnreadHost{h.ID, h.Name, earlier})
		}
	}
	slices.SortFunc(out, func(a, b UnreadHost) int {
		return cmp.Or(triage.CompareText(a.Name, b.Name), strings.Compare(a.ID, b.ID))
	})
	return out
}

// Policies lists the sets of checks with failures, by name.
func (c *Checks) Policies() []Team {
	names := map[string]string{}
	for _, r := range c.rows {
		if names[r.Policy] == "" { // the check of the most hosts comes first
			names[r.Policy] = r.PolicyName
		}
	}
	return named(names)
}

func (c *Checks) filter(q url.Values) []*CheckRow {
	search, policy, rows := strings.ToLower(strings.TrimSpace(q.Get("q"))), q.Get("policy"), []*CheckRow{}
	for _, r := range c.rows {
		if (policy == "" || r.Policy == policy) && (contains(search, r.Title, r.PolicyName, number(r.ID)) || contains(search, r.Compliance...)) {
			rows = append(rows, r)
		}
	}
	return orderBy(columns.Narrow(rows, columnsOf(q, "sca"), checkSays), q, checkColumns)
}

// List answers the list of failed checks.
func (c *Checks) List(q url.Values) *List {
	rows := c.filter(q)
	return &List{Total: len(rows), Items: boxed(pageOf(rows, q, false))}
}

// Table is the list as rows of a spreadsheet.
func (c *Checks) Table(q url.Values) [][]string {
	out := [][]string{{"Should be", "Checklist", "Check ID", "Hosts to correct", "Rule"}}
	for _, r := range c.filter(q) {
		out = append(out, []string{shouldBe(r.Title), r.PolicyName, number(r.ID), number(r.Hosts), strings.Join(r.Compliance, "; ")})
	}
	return out
}

// shouldBe is how a setting should be. Most checklists begin each rule with "Ensure", which says nothing here.
func shouldBe(title string) string {
	text := strings.TrimSuffix(ensure.ReplaceAllString(title, ""), ".")
	if text == "" {
		return title
	}
	first, size := utf8.DecodeRuneInString(text)
	return string(unicode.ToUpper(first)) + text[size:]
}

var ensure = regexp.MustCompile(`(?i)^ensure (that )?`)

// CheckPage is one check with what to do about it and where.
type CheckPage struct {
	*CheckRow
	Description string      `json:"description"`
	Rationale   string      `json:"rationale"`
	Remediation string      `json:"remediation"`
	HostList    []CheckHost `json:"hostList"`
}

// CheckHost is a host that fails a check.
type CheckHost struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Group string `json:"group"`
	OS    string `json:"os"`
	Team  string `json:"team,omitempty" about:"The owner team, by name: whom to tell."`
}

// Page answers the panel of one check. TeamOf names the owner team of a host, or nobody.
func (c *Checks) Page(key string, teamOf func(id string) string) (*CheckPage, error) {
	i := slices.IndexFunc(c.rows, func(r *CheckRow) bool { return r.Key == key })
	if i < 0 {
		return nil, fail(notFound, "Unknown check")
	}
	k := c.found.Checks[key]
	page := &CheckPage{CheckRow: c.rows[i], Description: k.Description, Rationale: k.Rationale, Remediation: k.Remediation}
	for _, n := range c.rows[i].on {
		h := &c.inv.Hosts[n]
		page.HostList = append(page.HostList, CheckHost{h.ID, h.Name, h.Group, h.OS, teamOf(h.ID)})
	}
	slices.SortStableFunc(page.HostList, func(a, b CheckHost) int { return triage.CompareText(a.Name, b.Name) })
	return page, nil
}

// HostPolicy is the result of one set of checks on a host, with the titles of the failed ones.
type HostPolicy struct {
	scan.Policy
	Failed []FailedCheck `json:"failed"`
}

type FailedCheck struct {
	Key   string `json:"key"`
	Title string `json:"title"`
}

// OfHost returns the results of one host, nil when it was not assessed.
func (c *Checks) OfHost(id string) (out []HostPolicy) {
	n := c.inv.Host(id)
	if c.found == nil || n < 0 {
		return nil
	}
	for _, p := range c.policies(&c.inv.Hosts[n]) {
		row := HostPolicy{Policy: p, Failed: []FailedCheck{}}
		for _, key := range p.Failed {
			row.Failed = append(row.Failed, FailedCheck{key, cmp.Or(c.found.Checks[key].Title, key)})
		}
		out = append(out, row)
	}
	return out
}
