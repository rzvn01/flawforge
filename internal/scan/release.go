package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Wazuh 5 has the same findings and programs as Wazuh 4, in indexes with other names and fields and in other words. Only this
// file knows the differences. Everything else, and above all what counts as fixed, is the same for both.
//
// What stands here about Wazuh 5 is from its public source at the tag v5.0.0, read on 24 December 2026:
//   - fields and indexes: github.com/wazuh/wazuh-indexer-plugins, plugins/setup/src/main/resources/templates (states/vulnerabilities.json,
//     states/inventory-packages.json, streams/metrics-agents.json) and .../setup/index/AliasedIndex.java for the aliases,
//   - findings: github.com/wazuh/wazuh, src/wazuh_modules/vulnerability_scanner/src/scanOrchestrator/factory/eventDetailsBuilder.hpp,
//   - agents: framework/wazuh/core/indexer/metrics_snapshot.py in the same repository.
//
// It was tested with 5.0.0 (whose files still call it rc3), Linux hosts and records of Windows hosts, and for the rest with the stand-in in wazuhtest, which is made from the same files.

// form is where a release of Wazuh keeps things, and how it names them.
type form struct {
	release int
	id      string // the field with the ID of an agent
	name    string // and the one with its name
	// Indexes.
	findings, programs, agents string
}

// The indexes of Wazuh 5 are behind aliases. The name of the index itself has "-a" or "-b" at its end, and for a while after a
// change of its fields both can be there. So a pattern would read some records twice, or old ones.
const (
	findingsOf5 = "wazuh-states-vulnerabilities"
	programsOf5 = "wazuh-states-inventory-packages"
	agentsOf5   = "wazuh-metrics-agents"
	agentsOf4   = "wazuh-monitoring-*"
)

// formOf returns the form of a release. An index that somebody has set is used for both.
func (c *WazuhConfig) formOf(release int) *form {
	if release != 5 {
		return &form{4, "agent.id", "agent.name", c.Index, programIndex, c.AgentIndex}
	}
	f := &form{5, newField, "wazuh.agent.name", c.Index, programsOf5, c.AgentIndex}
	if c.Index == wazuhIndex+withoutBackup {
		f.findings = findingsOf5
	}
	if c.AgentIndex == agentsOf4 {
		f.agents = agentsOf5
	}
	return f
}

// turnTo begins to read another release. Only the loop that reads may call it. What was counted in the old form is asked anew.
func (w *Wazuh) turnTo(release int) {
	w.form = w.formOf(release)
	w.shown.Store(w.form)
	w.counted, w.alone = time.Time{}, false
}

// Knows takes over from an inventory which release the server has. It is for a replica that does not read itself.
func (w *Wazuh) Knows(inv *triage.Inventory) {
	if c := inv.Asked(); c != nil && c.Release > 0 && c.Release != w.shown.Load().release {
		w.shown.Store(w.formOf(c.Release))
	}
}

// inForm reads in the form that the server had last. When that fails because the server has the other one now, it reads once
// more in that one. A server is not asked which release it has: its records tell, and one with Wazuh 4 gets no other
// questions than before.
func (w *Wazuh) inForm(ctx context.Context, before *triage.Inventory, read func() (*triage.Inventory, error)) (inv *triage.Inventory, err error) {
	defer func() {
		if inv != nil && w.form.release == 5 {
			w.read5 = w.Now()
		}
	}()
	if before != nil && !w.recognised {
		if c := before.Asked(); c != nil && c.Release > 0 && c.Release != w.form.release {
			w.turnTo(c.Release)
		}
	}
	w.recognised = true
	try := func() (*triage.Inventory, error) {
		if err := w.supported(ctx); err != nil {
			return nil, err
		}
		return read()
	}
	was := w.form.release
	inv, err = try()
	other, sure := w.otherForm(err)
	if other == 0 || ctx.Err() != nil {
		return inv, err
	}
	w.turnTo(other)
	// Old indexes of Wazuh 4 can still be there, and what is missing in them would look removed. So a missing index alone does
	// not make it one with Wazuh 4 again.
	if !sure && !w.notedSince5(ctx, before) {
		w.turnTo(was)
		return inv, err
	}
	next, failed := try()
	if failed != nil && next == nil && (!sure || noIndex(failed) && !forbidden(failed)) {
		w.turnTo(was) // it was only a guess, or the records are not where that release has them
		return inv, err
	}
	slog.Info("Wazuh is read as another release than before. What was known stays, and leaves only by the usual rules.", "before", was, "now", other)
	return next, failed
}

// notedSince5 tells whether the dashboard of Wazuh 4 has noted an agent since the server was last read as Wazuh 5. Its notes
// from before the update are still there for a while.
func (w *Wazuh) notedSince5(ctx context.Context, before *triage.Inventory) bool {
	last := w.read5
	if before != nil && before.Updated.After(last) {
		last = before.Updated
	}
	window := w.AgentWindow
	if !last.IsZero() {
		window = max(0, min(window, w.Now().Sub(last)))
	}
	list, _ := w.agentsWithin(ctx, window)
	return list != nil
}

func noIndex(err error) bool { return errors.Is(err, ErrNoFindingsIndex) || errors.Is(err, errNoIndex) }

func forbidden(err error) bool {
	e, ok := errors.AsType[*StatusError](err)
	return ok && e.Code == http.StatusForbidden
}

// otherForm tells whether an error means that the server has another release than the one that was read, or 0. It is not sure
// when an index is only missing.
func (w *Wazuh) otherForm(err error) (release int, sure bool) {
	if why, ok := errors.AsType[*Unknown](err); ok && !why.Among {
		switch {
		case why.Release5 && w.form.release == 4:
			return 5, true
		case why.Release4 && w.form.release == 5:
			return 4, true
		}
	}
	if w.form.release == 5 && noIndex(err) {
		return 4, false
	}
	return 0, false
}

// Unsupported means that the server has a release of Wazuh 5 whose records FlawForge does not know. Read all the same, they
// would mean something else than they say.
type Unsupported struct{ What string }

// Short implements Refusal.
func (e *Unsupported) Short() string { return "This version of Wazuh is not supported yet." }

func (e *Unsupported) Error() string { return e.Short() + " " + e.What }

// What a finding and a program of Wazuh 5 need. Without one of the first ones nothing is read at all.
var (
	findingFields = []string{newField, "wazuh.agent.name", "host.os.full", "package.name", "package.version", "vulnerability.id", "vulnerability.severity",
		"vulnerability.category", "vulnerability.detected_at", "vulnerability.scanner.condition"}
	programFields = []string{newField, "package.name", "package.version", "package.type"}
)

// supported looks whether the indexes of Wazuh 5 have the fields that are read. It asks nothing of Wazuh 4.
func (w *Wazuh) supported(ctx context.Context) error {
	if w.form.release != 5 {
		return nil
	}
	for _, x := range []struct {
		index string
		needs []string
	}{{w.form.findings, findingFields}, {w.form.programs, programFields}} {
		got, err := w.fieldsOf(ctx, x.index, append([]string{"agent.id"}, x.needs...))
		if err != nil {
			if x.index == w.form.programs { // the user may not read the programs, which has a message of its own
				return ctx.Err()
			}
			return err
		}
		if got[newField] == nil && got["agent.id"] != nil {
			return &Unknown{Release4: true}
		}
		if len(got) == 0 {
			continue // there is no such index, or it has no field at all: the read says so
		}
		for _, field := range x.needs {
			if got[field] == nil {
				return &Unsupported{fmt.Sprintf("Its index %s has no field %s.", x.index, field)}
			}
		}
	}
	return nil
}

func (w *Wazuh) fieldsOf(ctx context.Context, index string, names []string) (map[string]json.RawMessage, error) {
	var got struct{ Fields map[string]json.RawMessage }
	err := w.send(ctx, http.MethodPost, "/"+index+"/_field_caps?fields="+url.QueryEscape(strings.Join(names, ",")), object{}, &got, time.Minute)
	return got.Fields, err
}

// conditions are the words of Wazuh 5 for the versions that have a flaw, and those of Wazuh 4 for the same. Both releases
// write them for the same five answers of the scanner: buildScannerCondition in eventDetailsBuilder.hpp of 5.0.0, and
// handleRequest in the file of the same name of 4.14.12.
var conditions = []struct {
	of5 *regexp.Regexp
	of4 string
}{
	{regexp.MustCompile(`^Fixed in (\S.*)$`), "Package less than "},
	{regexp.MustCompile(`^Affected up to (\S.*); no fixed version yet$`), "Package less than or equal to "},
	{regexp.MustCompile(`^Affected version (\S.*) only; no fixed version yet$`), "Package equal to "},
	{regexp.MustCompile(`^All versions affected; no fixed version yet$`), "Package default status"},
	{regexp.MustCompile(`^Unknown$`), "Unknown"},
}

// inWordsOf4 says a condition of Wazuh 5 in the words of Wazuh 4, which the rules know. A text that is none of these can name
// a limit that nobody would see. So it is an error, and nothing is read.
func inWordsOf4(text string) (string, error) {
	if text == "" {
		return "", nil // as with Wazuh 4: no limit is known
	}
	for _, c := range conditions {
		if m := c.of5.FindStringSubmatch(text); m != nil {
			return c.of4 + strings.Join(m[1:], ""), nil
		}
	}
	if len(text) > 100 {
		text = strings.ToValidUTF8(text[:100], "") + "…"
	}
	return "", &Unsupported{fmt.Sprintf("It says which versions have a flaw in words that FlawForge does not know: %q.", visible(text))}
}

// agentOf5 is an entry of wazuh-metrics-agents. Wazuh 5 does not say which kernel runs.
type agentOf5 struct {
	Wazuh struct {
		Agent struct {
			ID, Name, Status, Version string
			Groups                    texts
			LastSeen                  string `json:"last_seen"`
			Host                      struct {
				IP texts
				OS struct{ Name, Version string }
			}
		}
	}
}

func (a *agentOf5) asOf4() (out wazuhAgent) {
	x := &a.Wazuh.Agent
	out.ID, out.Name, out.Status, out.Version, out.Group, out.LastKeepAlive, out.IP = x.ID, x.Name, x.Status, x.Version, x.Groups, x.LastSeen, first(x.Host.IP)
	out.OS.Name, out.OS.Version = x.Host.OS.Name, x.Host.OS.Version
	return out
}

// listedAgent reads an entry about an agent in either form.
type listedAgent struct{ wazuhAgent }

func (a *listedAgent) UnmarshalJSON(data []byte) error {
	var five agentOf5
	if err := json.Unmarshal(data, &five); err == nil && five.Wazuh.Agent.ID != "" {
		a.wazuhAgent = five.asOf4()
		return nil
	}
	return json.Unmarshal(data, &a.wazuhAgent)
}

// agentQuery asks for the entries about the agents, the newest first.
func (w *Wazuh) agentQuery(window time.Duration) object {
	at, fields := "timestamp", []string{"id", "name", "group", "status", "lastKeepAlive", "ip", "version", "os.name", "os.version", "os.platform", "os.uname"}
	if w.form.release == 5 {
		at, fields = "@timestamp", []string{newField, "wazuh.agent.name", "wazuh.agent.groups", "wazuh.agent.status", "wazuh.agent.last_seen", "wazuh.agent.version", "wazuh.agent.host.ip", "wazuh.agent.host.os.name", "wazuh.agent.host.os.version"}
	}
	return object{
		"size":    5000,
		"sort":    []object{{at: "desc"}},
		"_source": fields,
		"query":   object{"range": object{at: object{"gte": fmt.Sprintf("now-%dm", int(window.Minutes()))}}},
	}
}

// source names the agent and other fields of a whole record.
func (f *form) source(more ...string) []string {
	if f.release == 5 {
		more = append(more, "host.os.full", "vulnerability.category")
	}
	return append([]string{f.id, f.name}, more...)
}

// columns are the fields of a finding.
func (f *form) columns() []string {
	if f.release != 5 {
		return wazuhColumns
	}
	out := slices.Clone(wazuhColumns)
	out[slices.Index(out, "agent.id")], out[slices.Index(out, "agent.name")] = f.id, f.name
	return out
}

// as4 puts a finding of Wazuh 5 into the form of Wazuh 4.
func (row *wazuhRow) as4() error {
	row.AgentID, row.AgentName = row.NewID, row.NewName
	text, err := inWordsOf4(first(row.Condition))
	if err != nil {
		return err
	}
	row.Condition = []string{text}
	// Of a flaw of the system, Wazuh 4 gives the package the full name of the system, and Wazuh 5 the name without the version.
	if full := strings.TrimSpace(first(row.OSFull)); strings.EqualFold(first(row.Category), "OS") && full != "" {
		row.Package = []string{full}
	}
	return nil
}

// as4 does the same for a whole record.
func (r *wazuhRecord) as4() error {
	r.Agent = r.Wazuh.Agent
	text, err := inWordsOf4(r.Vulnerability.Scanner.Condition)
	if err != nil {
		return err
	}
	r.Vulnerability.Scanner.Condition = text
	if full := strings.TrimSpace(r.Host.OS.Full); strings.EqualFold(r.Vulnerability.Category, "OS") && full != "" {
		r.Package.Name = full
	}
	return nil
}

var agentVersion = regexp.MustCompile(`(\d+)\.(\d+)\.(\d+)$`)

// Version says for people which Wazuh an inventory is from, or nothing when that is not known: the release that its records
// show, and the highest version of its agents. That of the server is at least as high; the indexer does not name it.
func Version(inv *triage.Inventory) (text string, release int) {
	c := inv.Asked()
	if c == nil || c.Release == 0 {
		return "", 0
	}
	text = fmt.Sprintf("Wazuh %d", c.Release)
	var highest []int
	for n := range inv.Hosts {
		a := inv.Hosts[n].Agent
		if a == nil || a.Status == "removed" {
			continue
		}
		m := agentVersion.FindStringSubmatch(a.Version)
		if m == nil {
			continue
		}
		var now []int
		for _, digits := range m[1:] {
			x, err := strconv.Atoi(digits)
			if err != nil {
				break
			}
			now = append(now, x)
		}
		if len(now) == 3 && slices.Compare(now, highest) > 0 {
			highest = now
		}
	}
	if highest != nil {
		text += fmt.Sprintf(", agents up to %d.%d.%d", highest[0], highest[1], highest[2])
	}
	return text, c.Release
}
