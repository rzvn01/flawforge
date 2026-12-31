// Package config reads the settings of the server: the environment variables, checked all at once at the start, and
// the ones an administrator can change in the app.
package config

import (
	"cmp"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/connect"
	"github.com/rzvn01/flawforge/internal/store"
)

// Names lists every environment variable the server reads.
var Names = []string{
	"MODE", "PORT", "METRICS_PORT", "PUBLIC_ORIGIN", "APP_VERSION", "TRUST_PROXY", "DATABASE_URL",
	"REPORT_DAYS", "CONNECTIONS", "CONNECTIONS_FILE", "CONNECTIONS_EDIT", "CONNECTIONS_ALLOW", "CONNECTIONS_KEY", "CONNECTIONS_KEY_FILE", "CONNECTIONS_KEY_OLD", "CONNECTIONS_KEY_OLD_FILE", "INDEXER_URL", "INDEXER_USERNAME", "INDEXER_PASSWORD", "WAZUH_INDEX", "WAZUH_MONITORING_INDEX", "AGENT_STATUS",
	"AGENT_STATUS_MINUTES", "STALE_DAYS", "WAZUH_DASHBOARD_URL", "WAZUH_API_URL", "WAZUH_API_USERNAME", "WAZUH_API_PASSWORD",
	"SCA_HOURS", "WAZUH_API_RATE", "WAZUH_API_FINGERPRINT", "WAZUH_API_ALLOW_WRITE_USER",
	"FIX_VERIFY_DAYS", "FIX_CONFIRM_HOURS", "QUIET_DAYS", "HISTORY_DAYS", "HISTORY_LINES_A_DAY", "REFRESH_MINUTES", "LISTEN_MINUTES", "ASSET_GROUPS", "HOST_GROUPS",
	"AUTH", "OIDC_ISSUER", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "ENTRA_TENANT", "ENTRA_CLIENT", "ENTRA_SECRET",
	"OIDC_NAME", "OIDC_SCOPES", "OIDC_ROLES_CLAIM", "OIDC_GROUPS_CLAIM", "OIDC_ID_CLAIM", "OIDC_DEFAULT_ROLE",
	"SESSION_HOURS", "TOKEN_MAKER_DAYS", "ROLES_READER", "ROLES_TEAM_READER", "ROLES_TEAM_ANALYST", "ROLES_ANALYST", "ROLES_ADMIN", "ADMIN_USERNAME", "ADMIN_PASSWORD",
	"DEFAULT_EXPIRY_DAYS", "MAX_EXPIRY_DAYS", "NOTICE", "OWNER_GROUPS", "HOST_OWNERS", "HOST_CONTEXT", "SLA", "NOTIFY", "APPROVAL", "REASON_REQUIRED", "QUIET_DAYS", "SUPPORT_MONTHS", "SCAN_DAYS", "HOST_SUPPORT", "TEAM_READER_NOTES", "APPEARANCE", "DEADLINE_RULES", "ASK_EXCEPTIONS",
	"TICKET_SYSTEMS",
	"SMTP_URL", "SMTP_FROM", "NOTIFY_WEBHOOK_URL", "NOTIFY_WEBHOOK_FORMAT", "EVENTS", "EVENTS_TOKEN", "EVENTS_TOKEN_FILE",
	"FEEDS", "FEED_HOURS", "KEV_URL", "EPSS_URL", "EU_KEV_URL", "FEEDS_DIR", "WINDOWS_UPDATES", "WINDOWS_UPDATES_URL", "EXTRA_CA_CERTS",
	"DEMO_DB", "BENCHMARK", "DEMO_ADMIN", "DEMO_TEAM_READER", "DEMO_ORIGIN",
}

// Config is everything the environment says. It holds passwords: never log it.
type Config struct {
	Live        bool
	Port        int
	MetricsPort int    // 0: off
	Origin      string // as browsers send it, without a slash at the end
	Version     string // empty: the built-in one
	TrustProxy  int
	DatabaseURL string
	ExtraCA     string // PEM file, see Roots

	Connections Connections

	Indexer      Indexer
	WazuhAPI     WazuhAPI
	DashboardURL string
	StaleDays    int
	ReportDays   int           // after which the report of another scanner is old
	Refresh      time.Duration // between two full reads of Wazuh
	Listen       time.Duration // between two looks at what changed, 0 for none
	AssetGroups  map[string]string
	HostGroups   []HostGroup

	FixVerifyDays int
	FixConfirm    time.Duration
	HistoryDays   int
	HistoryLines  int // that the reports about one asset can add on a day

	SignIn  *auth.Config
	Feeds   Feeds
	Desks   []*connect.Entry // ticket systems, see package tickets
	Mail    Mail
	Webhook Webhook
	Events  Events
	Demo    Demo
	// The baseline for what administrators can change. Settings.With makes the values in force from it.
	Settings Settings

	session   float64 // hours
	makerDays int     // see auth.Config.TokenMakerDays
}

// Connections are the other scanners that FlawForge asks.
type Connections struct {
	List  []*connect.Entry
	Edit  bool          // administrators may add and change some on the page
	Keys  *connect.Keys // for the passwords they type
	Allow connect.Allow // where those may go
}

// Indexer is where the findings of Wazuh are read from. URL is empty when Wazuh is not used.
type Indexer struct {
	URL, Username, Password string
	Index, MonitoringIndex  string
	AgentStatus             bool
	AgentStatusWithin       time.Duration
}

// WazuhAPI is the server API for the configuration assessment. URL is empty when it is not used.
type WazuhAPI struct {
	URL, Username, Password string
	Fingerprint             string
	AllowWriteUser          bool
	Every                   time.Duration
	RequestsPerMinute       float64
}

// HostGroup puts the hosts whose name matches into a group.
type HostGroup struct {
	Match string `json:"match"`
	Group string `json:"group"`
}

// Feeds says where the lists of exploited vulnerabilities come from.
type Feeds struct {
	Off             bool
	KEVURL, EPSSURL string // empty: the public ones
	EUURL           string // the same for the list of the EU
	Dir             string // read when a download fails
	Windows         bool   // the list of Windows updates is downloaded too, see package winkb
	WindowsURL      string // empty: the public one
	Every           time.Duration
}

// Mail is the mail server. URL is empty when there is none.
type Mail struct{ URL, From string }

// Webhook is the chat channel. Format is json, teams or slack.
type Webhook struct{ URL, Format string }

// Demo are the settings of the demo mode.
type Demo struct {
	File      string
	Benchmark bool
	Admin     bool
	// The demo user sees only the hosts of the own team.
	TeamReader bool
	Public     bool // for everybody on the internet, at Config.Origin
}

// Whitespace as browsers see it. \s alone knows only the ASCII part.
const space = `\s\v\p{Z}\x{feff}`

var (
	httpsAddress = regexp.MustCompile(`^https://[^/` + space + `]+(/[^` + space + `]*)?$`)
	webAddress   = regexp.MustCompile(`^https?://[^` + space + `]+$`)
	mailServer   = regexp.MustCompile(`^smtps?://[^` + space + `]+$`)
	sender       = regexp.MustCompile(`^[^@` + space + `]+@[^@` + space + `]+$|<[^@` + space + `]+@[^@` + space + `]+>$`)
	indexPattern = regexp.MustCompile(`^[\w.*,-]+$`)
	fingerprint  = regexp.MustCompile(`(?i)^([0-9a-f]{2}:?){31}[0-9a-f]{2}$`)
)

type loader struct {
	env      func(string) string
	problems []string
}

func (l *loader) fail(format string, args ...any) {
	l.problems = append(l.problems, fmt.Sprintf(format, args...))
}

func (l *loader) has(name string) bool { return l.env(name) != "" }

func (l *loader) or(name, byDefault string) string { return cmp.Or(l.env(name), byDefault) }

func (l *loader) number(name string, byDefault, lowest, highest float64) float64 {
	return l.checked(name, "a number", byDefault, lowest, highest, func(float64) bool { return true })
}

func (l *loader) whole(name string, byDefault, lowest, highest int) int {
	return int(l.checked(name, "a whole number", float64(byDefault), float64(lowest), float64(highest), isWhole))
}

func (l *loader) checked(name, kind string, byDefault, lowest, highest float64, ok func(float64) bool) float64 {
	if !l.has(name) {
		return byDefault
	}
	n := number(l.env(name))
	// Written this way round so that "not a number" fails too.
	if !(n >= lowest && n <= highest) || !ok(n) {
		l.fail(`%s must be %s from %v to %v (got "%s")`, name, kind, lowest, highest, l.env(name))
		return byDefault
	}
	return n
}

func isWhole(n float64) bool { return n == math.Trunc(n) }

// number reads a number, or returns NaN. Nothing but spaces counts as 0.
func number(text string) float64 {
	text = trim(text)
	if text == "" {
		return 0
	}
	// ParseFloat also knows "infinity", "nan", hexadecimal numbers and underscores.
	if strings.Trim(text, "0123456789.eE+-") == "" {
		if n, err := strconv.ParseFloat(text, 64); err == nil {
			return n
		}
	}
	return math.NaN()
}

func (l *loader) oneOf(name string, values ...string) {
	if l.has(name) && !slices.Contains(values, l.env(name)) {
		l.fail(`%s must be %s (got "%s")`, name, strings.Join(values, " or "), l.env(name))
	}
}

// json reads a JSON value. The shape is what the message says when the value has another one.
func (l *loader) json(name string, into any, shape string, ok func() bool) {
	if !l.has(name) {
		return
	}
	raw := []byte(l.env(name))
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		l.fail("%s is not valid JSON: %v", name, err)
	} else if json.Unmarshal(raw, into) != nil || !ok() {
		l.fail("%s must be %s", name, shape)
	}
}

// Load reads the configuration. The problems are readable sentences that name the variable, all of them at once; the
// configuration is only usable when there are none.
func Load(env func(string) string) (*Config, []string) {
	l := &loader{env: env}
	c := &Config{Live: env("MODE") == "live", Version: env("APP_VERSION")}
	l.common(c)
	before := len(l.problems)
	l.live(c)
	if !c.Live {
		// The demo reads the same variables, but wrong ones do not matter there.
		l.problems = l.problems[:before]
		c.Origin = "http://127.0.0.1:" + strconv.Itoa(c.Port)
	}
	if l.has("DEMO_ORIGIN") {
		l.publicDemo(c)
	}
	l.settings(c)
	if c.Live {
		l.signIn(c)
	}
	return c, l.problems
}

// publicDemo prepares a demo that everybody can open. It sends nothing and keeps nothing.
func (l *loader) publicDemo(c *Config) {
	if c.Live {
		l.fail("DEMO_ORIGIN is for MODE=demo only")
		return
	}
	c.Demo.Public, c.Demo.Admin, c.Demo.File = true, true, ":memory:"
	c.TrustProxy = l.whole("TRUST_PROXY", 0, 0, 5)
	if u := l.url("DEMO_ORIGIN", "https", "http"); u != nil {
		c.Origin = origin(u)
		// Browsers keep the cookie of the demo without HTTPS on the same computer only.
		if u.Scheme == "http" && u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost" {
			l.fail("DEMO_ORIGIN must start with https://")
		}
		if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			l.fail("DEMO_ORIGIN must be scheme, host and optional port only, without a path")
		}
	}
	for _, name := range []string{"SMTP_URL", "NOTIFY_WEBHOOK_URL", "EVENTS", "TICKET_SYSTEMS", "DEMO_DB", "BENCHMARK"} {
		if l.has(name) {
			l.fail("%s cannot be used with DEMO_ORIGIN: the public demo sends nothing and keeps nothing", name)
		}
	}
	// Every visitor is an administrator and sees the settings.
	for _, name := range []string{"DATABASE_URL", "INDEXER_URL", "WAZUH_API_URL", "WAZUH_DASHBOARD_URL", "OIDC_ISSUER", "ENTRA_TENANT", "ADMIN_PASSWORD", "NOTIFY", "CONNECTIONS", "CONNECTIONS_FILE"} {
		if l.has(name) {
			l.fail("%s belongs to a real installation and cannot be used with DEMO_ORIGIN, which lets everyone in", name)
		}
	}
}

func (l *loader) common(c *Config) {
	l.oneOf("MODE", "live", "demo")
	before, metrics := len(l.problems), 0
	if c.Live || l.has("DEMO_ORIGIN") {
		metrics = 9464
	}
	c.Port = l.whole("PORT", 4317, 1, 65535)
	c.MetricsPort = l.whole("METRICS_PORT", metrics, 0, 65535)
	if len(l.problems) == before && c.MetricsPort == c.Port {
		l.fail("METRICS_PORT must differ from PORT")
	}
	if c.ExtraCA = l.env("EXTRA_CA_CERTS"); c.ExtraCA != "" {
		if s, err := os.Stat(c.ExtraCA); err != nil || !s.Mode().IsRegular() {
			l.fail("EXTRA_CA_CERTS points to %s, which is not a readable file", c.ExtraCA)
		} else if _, err := Roots(c.ExtraCA); err != nil {
			l.fail("EXTRA_CA_CERTS: %v", err)
		}
	}
	c.StaleDays = l.whole("STALE_DAYS", 7, 1, 365)
	c.ReportDays = l.whole("REPORT_DAYS", 30, 1, 3650)
	c.FixVerifyDays = l.whole("FIX_VERIFY_DAYS", 7, 1, 90)
	c.FixConfirm = span(l.number("FIX_CONFIRM_HOURS", 24, 0, 720), time.Hour)
	c.HistoryDays = l.whole("HISTORY_DAYS", 730, 90, 3650)
	c.HistoryLines = l.whole("HISTORY_LINES_A_DAY", 100000, 1000, 10000000)
	c.DashboardURL = l.env("WAZUH_DASHBOARD_URL")
	if c.DashboardURL != "" && !httpsAddress.MatchString(c.DashboardURL) {
		l.fail("WAZUH_DASHBOARD_URL must be an https:// address")
	}
	l.channels(c)
	l.oneOf("APPROVAL", approvals...)
	l.tickets(c)
	c.Demo = Demo{File: "demo.sqlite", Benchmark: l.env("BENCHMARK") == "1", Admin: l.env("DEMO_ADMIN") != "0", TeamReader: l.env("DEMO_TEAM_READER") == "1"}
	if c.Demo.Benchmark {
		c.Demo.File = "scale-5m.sqlite"
	}
	c.Demo.File = l.or("DEMO_DB", c.Demo.File)
}

func span(n float64, unit time.Duration) time.Duration {
	return time.Duration(math.Round(n * float64(unit)))
}

// The addresses here can carry passwords, so the messages never repeat them.
func (l *loader) channels(c *Config) {
	c.Mail = Mail{l.env("SMTP_URL"), l.env("SMTP_FROM")}
	c.Webhook = Webhook{l.env("NOTIFY_WEBHOOK_URL"), l.or("NOTIFY_WEBHOOK_FORMAT", "json")}
	if c.Mail.URL != "" {
		if !mailServer.MatchString(c.Mail.URL) {
			l.fail("SMTP_URL must start with smtp:// or smtps://")
		} else if _, err := ParseURL(c.Mail.URL); err != nil {
			l.fail("SMTP_URL is not a valid URL. Write / as %%2F, # as %%23 and ? as %%3F in the password")
		}
		if !sender.MatchString(c.Mail.From) {
			l.fail("SMTP_URL needs SMTP_FROM, the sender address")
		}
	}
	if c.Webhook.URL != "" {
		if u, err := ParseURL(c.Webhook.URL); err != nil || u.Scheme != "https" || !webAddress.MatchString(c.Webhook.URL) {
			l.fail("NOTIFY_WEBHOOK_URL must be an https:// address")
		}
	}
	if u, err := ParseURL(c.Webhook.URL); err == nil && u.User != nil {
		l.fail("NOTIFY_WEBHOOK_URL must not contain a user name or password")
	}
	l.oneOf("NOTIFY_WEBHOOK_FORMAT", "json", "teams", "slack", "discord", "googlechat", "ntfy", "gotify", "telegram")
	l.webhookParts(c.Webhook)
}

func (l *loader) tickets(c *Config) {
	if !l.has("TICKET_SYSTEMS") {
		return
	}
	var problems []string
	c.Desks, problems = connect.LoadDesks([]byte(l.env("TICKET_SYSTEMS")), l.env)
	for _, p := range problems {
		l.fail("TICKET_SYSTEMS: %s", p)
	}
}

func (l *loader) live(c *Config) {
	if !l.has("PUBLIC_ORIGIN") {
		l.fail("PUBLIC_ORIGIN is required: the HTTPS address users open, for example https://flawforge.example.com")
	} else if u := l.url("PUBLIC_ORIGIN", "https"); u != nil {
		// A slash at the end or the default port is fine; a path is not.
		c.Origin = origin(u)
		if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			l.fail("PUBLIC_ORIGIN must be scheme, host and optional port only, without a path (use %s)", c.Origin)
		}
	}
	if !l.has("DATABASE_URL") {
		l.fail("DATABASE_URL is required, for example postgresql://user:password@host:5432/flawforge?sslmode=verify-full")
	} else if u := l.url("DATABASE_URL", "postgres", "postgresql"); u != nil {
		c.DatabaseURL = u.String()
		if store.Undecided(c.DatabaseURL) {
			l.fail("DATABASE_URL leads to another computer and needs an sslmode: verify-full or require (both check the certificate and the host name), no-verify (takes any certificate), or disable (no TLS, for a network that nobody else can reach)")
		}
	}
	x := &c.Indexer
	x.Username, x.Password = l.env("INDEXER_USERNAME"), l.env("INDEXER_PASSWORD")
	x.Index, x.MonitoringIndex = l.or("WAZUH_INDEX", "wazuh-states-vulnerabilities-*"), l.or("WAZUH_MONITORING_INDEX", "wazuh-monitoring-*")
	if !l.has("INDEXER_URL") {
		for _, name := range []string{"INDEXER_USERNAME", "INDEXER_PASSWORD", "WAZUH_API_URL"} {
			if l.has(name) {
				l.fail("%s needs INDEXER_URL: the Wazuh indexer address, for example https://wazuh-indexer:9200", name)
			}
		}
	} else if u := l.url("INDEXER_URL", "https"); u != nil {
		x.URL = u.String()
		if u.User != nil {
			l.fail("INDEXER_URL must not contain credentials; use INDEXER_USERNAME and INDEXER_PASSWORD")
		}
	}
	if l.has("INDEXER_URL") && (x.Username == "" || x.Password == "") {
		l.fail("INDEXER_URL needs INDEXER_USERNAME and INDEXER_PASSWORD (a read-only Wazuh indexer user)")
	}
	for _, name := range []string{"WAZUH_INDEX", "WAZUH_MONITORING_INDEX"} {
		if l.has(name) && !indexPattern.MatchString(l.env(name)) {
			l.fail("%s may use letters, digits, _ . - * and commas only", name)
		}
	}
	l.oneOf("AGENT_STATUS", "on", "off")
	x.AgentStatus = l.env("AGENT_STATUS") != "off"

	a := &c.WazuhAPI
	*a = WazuhAPI{URL: l.env("WAZUH_API_URL"), Username: l.env("WAZUH_API_USERNAME"), Password: l.env("WAZUH_API_PASSWORD"), Fingerprint: l.env("WAZUH_API_FINGERPRINT"), AllowWriteUser: l.env("WAZUH_API_ALLOW_WRITE_USER") == "yes"}
	a.Every = span(l.number("SCA_HOURS", 12, 1, 168), time.Hour)
	a.RequestsPerMinute = l.number("WAZUH_API_RATE", 100, 1, 6000)
	l.oneOf("WAZUH_API_ALLOW_WRITE_USER", "yes", "no")
	if a.Fingerprint != "" && !fingerprint.MatchString(a.Fingerprint) {
		l.fail("WAZUH_API_FINGERPRINT must be the SHA-256 fingerprint of the Wazuh API certificate (64 hex digits, colons allowed)")
	}
	if a.URL == "" && (a.Username != "" || a.Password != "") {
		l.fail("WAZUH_API_USERNAME and WAZUH_API_PASSWORD need WAZUH_API_URL")
	}
	if a.URL != "" && !httpsAddress.MatchString(a.URL) {
		l.fail("WAZUH_API_URL must be an https:// address")
	}
	if a.URL != "" && (a.Username == "" || a.Password == "") {
		l.fail("WAZUH_API_URL needs WAZUH_API_USERNAME and WAZUH_API_PASSWORD (a read-only Wazuh API user)")
	}

	l.connections(c)
	l.events(c)
	l.oneOf("FEEDS", "on", "off")
	c.TrustProxy = l.whole("TRUST_PROXY", 0, 0, 5)
	c.Refresh = span(l.number("REFRESH_MINUTES", 1440, 10, 1440), time.Minute)
	c.Listen = span(l.number("LISTEN_MINUTES", 15, 0, 1440), time.Minute)
	x.AgentStatusWithin = span(l.number("AGENT_STATUS_MINUTES", 90, 20, 10080), time.Minute)
	c.Feeds = Feeds{Off: l.env("FEEDS") == "off", KEVURL: trim(l.env("KEV_URL")), EPSSURL: trim(l.env("EPSS_URL")), EUURL: trim(l.env("EU_KEV_URL")), Dir: l.env("FEEDS_DIR")}
	c.Feeds.Every = span(l.number("FEED_HOURS", 24, 1, 720), time.Hour)
	l.oneOf("WINDOWS_UPDATES", "on", "off")
	if c.Feeds.Windows = !c.Feeds.Off && l.env("WINDOWS_UPDATES") == "on"; c.Feeds.Windows && l.has("WINDOWS_UPDATES_URL") {
		l.url("WINDOWS_UPDATES_URL", "https", "http")
		c.Feeds.WindowsURL = trim(l.env("WINDOWS_UPDATES_URL"))
	}
	c.session = l.number("SESSION_HOURS", 8, 1, 24)
	c.makerDays = l.whole("TOKEN_MAKER_DAYS", 90, 1, 730)
	for _, name := range []string{"KEV_URL", "EPSS_URL", "EU_KEV_URL"} {
		if !c.Feeds.Off && l.has(name) {
			l.url(name, "https", "http")
		}
	}
	l.json("ASSET_GROUPS", &c.AssetGroups, `a JSON object of host name to group name, for example {"web-01":"Web servers"}`, func() bool {
		for _, group := range c.AssetGroups {
			if group == "" {
				return false
			}
		}
		return c.AssetGroups != nil
	})
	l.json("HOST_GROUPS", &c.HostGroups, `a JSON list of {"match":"<host name, * = any characters>","group":"<group>"}`, func() bool {
		return c.HostGroups != nil && !slices.ContainsFunc(c.HostGroups, func(g HostGroup) bool { return g.Match == "" || g.Group == "" })
	})
}

// connections reads which other scanners to ask, and what administrators may change of that.
func (l *loader) connections(c *Config) {
	x := &c.Connections
	l.oneOf("CONNECTIONS_EDIT", "on", "off")
	x.Edit = l.env("CONNECTIONS_EDIT") != "off"
	var err error
	if x.Allow, err = connect.ParseAllow(l.env("CONNECTIONS_ALLOW")); err != nil {
		l.fail("CONNECTIONS_ALLOW: %v", err)
	}
	now, old := l.key("CONNECTIONS_KEY"), l.key("CONNECTIONS_KEY_OLD")
	if x.Keys, err = connect.NewKeys(now, ""); err != nil {
		l.fail("CONNECTIONS_KEY: %v", err)
	} else if x.Keys, err = connect.NewKeys(now, old); err != nil {
		l.fail("CONNECTIONS_KEY_OLD: %v", err)
	}
	name, data := "CONNECTIONS", []byte(l.env("CONNECTIONS"))
	if file := l.env("CONNECTIONS_FILE"); file != "" {
		if len(data) > 0 {
			l.fail("Set CONNECTIONS or CONNECTIONS_FILE, not both")
			return
		}
		name = "CONNECTIONS_FILE"
		if data, err = os.ReadFile(file); err != nil {
			l.fail("CONNECTIONS_FILE cannot be read: %v", err)
			return
		}
	}
	if len(data) == 0 {
		return
	}
	list, problems := connect.Load(data, l.env)
	for _, p := range problems {
		l.fail("%s: %s", name, p)
	}
	servers := 0
	for _, e := range list {
		if e.Kind == nil || !e.Kind.Asked {
			continue
		}
		if servers++; servers == connect.MostServers+1 {
			l.fail("%s: at most %d further Wazuh servers are possible", name, connect.MostServers)
		}
		if l.env("INDEXER_URL") == "" {
			l.fail("%s: connection %s: the first Wazuh server has to stand in INDEXER_URL", name, e.Name())
		}
		if strings.EqualFold(e.Name(), connect.WazuhID) {
			l.fail("%s: connection %s: the first Wazuh server is called like that, so choose another name", name, e.Name())
		}
	}
	x.List = list
}

// key reads a key from a variable or from the file that the variable with _FILE names.
func (l *loader) key(name string) string {
	file := l.env(name + "_FILE")
	if file == "" || l.has(name) {
		return l.env(name)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		l.fail("%s_FILE cannot be read: %v", name, err)
	}
	return string(data)
}

// settings reads the baseline of what administrators can change. The demo brings its own teams and hosts.
func (l *loader) settings(c *Config) {
	c.Settings = Standard()
	names := [][2]string{{"SLA", "sla"}, {"OWNER_GROUPS", "owners"}, {"HOST_OWNERS", "hostOwners"}, {"HOST_CONTEXT", "hostContext"}, {"NOTIFY", "notify"}, {"HOST_SUPPORT", "support"}, {"DEADLINE_RULES", "deadlineRules"}}
	if !c.Live {
		names = [][2]string{names[0], names[4]}
	}
	given := map[string]any{"notice": l.env("NOTICE"), "approval": l.or("APPROVAL", "off"), "defaultExpiryDays": number(l.or("DEFAULT_EXPIRY_DAYS", "30")), "maxExpiryDays": number(l.or("MAX_EXPIRY_DAYS", "365")), "quietDays": number(l.or("QUIET_DAYS", "30")), "supportMonths": number(l.or("SUPPORT_MONTHS", "6")), "scanDays": number(l.or("SCAN_DAYS", "14"))}
	// Without it, the server says what counts, see settleReason there.
	if reason := l.env("REASON_REQUIRED"); reason != "" {
		given["reasonRequired"] = reason
	}
	if notes := l.env("TEAM_READER_NOTES"); notes != "" {
		given["teamReaderNotes"] = notes
	}
	if ask := l.env("ASK_EXCEPTIONS"); ask != "" {
		given["askExceptions"] = ask
	}
	before := len(l.problems)
	for _, n := range names {
		var value any
		l.json(n[0], &value, "JSON", func() bool {
			given[n[1]] = value
			switch value.(type) {
			case map[string]any, []any:
				if err := checkKeys(n[1], value); err != nil {
					l.fail("%s: %v", n[0], err)
				}
				return true
			}
			return false
		})
	}
	var appearance map[string]any
	l.json("APPEARANCE", &appearance, "JSON", func() bool { return true })
	if appearance != nil {
		if err := c.Settings.set("appearance", appearance); err != nil {
			l.fail("APPEARANCE: %v", err)
		}
	}
	if len(l.problems) > before {
		return
	}
	err := c.Settings.setAll(given)
	if err == nil {
		_, err = c.Settings.With(nil)
	}
	if err != nil {
		l.fail("Settings from SLA, OWNER_GROUPS, HOST_OWNERS, HOST_CONTEXT, NOTIFY, APPROVAL, REASON_REQUIRED, QUIET_DAYS, DEFAULT_EXPIRY_DAYS, MAX_EXPIRY_DAYS or NOTICE: %v", err)
	}
}

func (l *loader) signIn(c *Config) {
	var err error
	c.SignIn, err = auth.ReadConfig(func(name string) string {
		// These three have been checked and reported already.
		switch name {
		case "SESSION_HOURS":
			return strconv.FormatFloat(c.session, 'f', -1, 64)
		case "TOKEN_MAKER_DAYS":
			return strconv.Itoa(c.makerDays)
		case "TRUST_PROXY":
			return strconv.Itoa(c.TrustProxy)
		}
		return l.env(name)
	})
	if err != nil {
		l.fail("Sign-in: %v", err)
	}
	if l.has("ADMIN_USERNAME") != l.has("ADMIN_PASSWORD") {
		l.fail("Set both ADMIN_USERNAME and ADMIN_PASSWORD, or neither")
	} else if l.has("ADMIN_USERNAME") {
		name := strings.ToLower(trim(l.env("ADMIN_USERNAME")))
		if !auth.ValidUsername(name) {
			l.fail("ADMIN_USERNAME may use letters, digits and . _ @ - (up to 64)")
		}
		if problem := auth.PasswordProblem(l.env("ADMIN_PASSWORD"), name); problem != "" {
			l.fail("ADMIN_PASSWORD: %s", problem)
		}
	}
}
