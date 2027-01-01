package config

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// golden.json holds the expected results.
type result struct {
	Given Overrides
	Value json.RawMessage
	Error string
}

var golden = func() (g struct {
	Names    []string
	Problems []struct {
		Env      map[string]string
		Problems []string
	}
	Base                Settings
	Settings, Effective []result
	Addresses           [][2]any
}) {
	raw, err := os.ReadFile("testdata/golden.json")
	if err == nil {
		err = json.Unmarshal(raw, &g)
	}
	if err != nil {
		panic(err)
	}
	return
}()

func load(env map[string]string) (*Config, []string) {
	return Load(func(name string) string { return env[name] })
}

var live = map[string]string{
	"MODE": "live", "PUBLIC_ORIGIN": "https://flawforge.example.com", "DATABASE_URL": "postgresql://ff:secret@127.0.0.1:1/flawforge",
	"INDEXER_URL": "https://127.0.0.1:9", "INDEXER_USERNAME": "reader", "INDEXER_PASSWORD": "secret", "AUTH": "local",
}

func liveWith(more ...string) map[string]string {
	env := map[string]string{}
	for k, v := range live {
		env[k] = v
	}
	for i := 0; i < len(more); i += 2 {
		env[more[i]] = more[i+1]
	}
	return env
}

func TestSameProblems(t *testing.T) {
	// Each language describes broken JSON in its own words.
	cut := func(problems []string) (out []string) {
		for _, p := range problems {
			head, _, _ := strings.Cut(p, "is not valid JSON:")
			out = append(out, head)
		}
		return
	}
	for _, c := range golden.Problems {
		env := map[string]string{}
		for k, v := range c.Env {
			if live[k] != v {
				env[k] = v
			}
		}
		if _, got := load(c.Env); !slices.Equal(cut(got), cut(c.Problems)) {
			t.Errorf("%q\n got  %q\n want %q", env, got, c.Problems)
		}
	}
	for _, name := range golden.Names {
		if !slices.Contains(Names, name) {
			t.Errorf("%s is missing in Names", name)
		}
	}
}

func same(t *testing.T, given Overrides, got any, err error, want result) {
	t.Helper()
	text := ""
	if err != nil {
		text = err.Error()
	}
	if text != want.Error {
		t.Errorf("%.200s: got error %q, want %q", given, text, want.Error)
	}
	if want.Error != "" || err != nil {
		return
	}
	raw, _ := json.Marshal(got)
	var a, b any
	json.Unmarshal(raw, &a)
	json.Unmarshal(want.Value, &b)
	// The expected values are from before this setting.
	if m, ok := a.(map[string]any); ok && m["reasonRequired"] == "" {
		delete(m, "reasonRequired")
	}
	if m, ok := a.(map[string]any); ok && m["notify"] != nil && m["support"] == nil {
		delete(m, "support")
		delete(m, "supportMonths")
		delete(m, "scanDays")
	}
	if all, ok := a.(map[string]any); ok {
		delete(all, "appearance") // the recorded version had none
	}
	if !reflect.DeepEqual(a, b) {
		t.Errorf("%.200s\n got  %s\n want %s", given, raw, want.Value)
	}
}

// Hosts can be given to a team one by one, so there can be many rules.
func TestMostHostRules(t *testing.T) {
	for n, fits := range map[int]bool{501: true, 5000: true, 5001: false} {
		rules := make([]any, n)
		for i := range rules {
			rules[i] = map[string]any{"match": "host-" + strconv.Itoa(i), "team": "g"}
		}
		s := Settings{}
		if err := s.set("hostOwners", rules); (err == nil) != fits {
			t.Errorf("%d rules: %v", n, err)
		}
	}
}

func TestSameSettings(t *testing.T) {
	for _, c := range golden.Settings {
		for key, raw := range c.Given {
			if key == "colour" {
				_, err := Standard().Change(nil, c.Given)
				same(t, c.Given, nil, err, c)
				continue
			}
			var v any
			json.Unmarshal(raw, &v)
			if list, ok := v.([]any); ok && len(list) == 501 {
				continue // recorded when 500 rules were the most, see TestMostHostRules
			}
			s := Settings{}
			err := s.set(key, v)
			same(t, c.Given, map[string]any{key: s.field(key)}, err, c)
		}
	}
	for _, c := range golden.Effective {
		got, err := golden.Base.With(c.Given)
		same(t, c.Given, got, err, c)
	}
	for _, a := range golden.Addresses {
		if Address(a[0].(string)) != a[1] {
			t.Errorf("address %q", a[0])
		}
	}
}

func TestValues(t *testing.T) {
	c, problems := load(liveWith("PUBLIC_ORIGIN", " https://Triage.Example.org:443/ ", "DATABASE_URL", "postgres://ff:a^b%zz%40#@db/x?sslmode=verify-full\n", "INDEXER_URL", "https://wazuh:9200\n",
		"REFRESH_MINUTES", "10.5", "FIX_CONFIRM_HOURS", "0.5", "OWNER_GROUPS", `{"g":"Team"}`, "HOST_OWNERS", `[{"match":"a","team":"gone"}]`, "SLA", `{"days":{"Critical":10}}`,
		"HOST_GROUPS", `[{"match":"web-*","group":"Web"}]`, "ROLES_ADMIN", "boss, chief", "ENTRA_TENANT", "x"))
	if len(problems) != 1 || problems[0] != "DATABASE_URL is not a valid URL" {
		// A # ends the address, in browsers too.
		t.Fatal(problems)
	}
	c, problems = load(liveWith("PUBLIC_ORIGIN", " https://Triage.Example.org:443/ ", "DATABASE_URL", "postgres://ff:a^b%zz%40@db/x?sslmode=verify-full\n", "INDEXER_URL", "https://wazuh:9200\n",
		"REFRESH_MINUTES", "10.5", "FIX_CONFIRM_HOURS", "0.5", "OWNER_GROUPS", `{"g":"Team"}`, "HOST_OWNERS", `[{"match":"a","team":"gone"}]`, "SLA", `{"days":{"Critical":10}}`,
		"HOST_GROUPS", `[{"match":"web-*","group":"Web"}]`, "ROLES_ADMIN", "boss, chief"))
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	is := func(name string, got, want any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}
	is("origin", c.Origin, "https://triage.example.org")
	is("database", c.DatabaseURL, "postgres://ff:a%5Eb%25zz%40@db/x?sslmode=verify-full")
	u, _ := ParseURL(c.DatabaseURL)
	password, _ := u.User.Password()
	is("password", password, "a^b%zz@")
	is("indexer", c.Indexer.URL, "https://wazuh:9200")
	is("refresh", []time.Duration{c.Refresh, c.Listen}, []time.Duration{10*time.Minute + 30*time.Second, 15 * time.Minute})
	is("confirm", c.FixConfirm, 30*time.Minute)
	is("metrics", c.MetricsPort, 9464)
	is("groups", c.HostGroups, []HostGroup{{"web-*", "Web"}})
	is("sign-in", []bool{c.SignIn.Local, c.SignIn.SSO}, []bool{true, false})
	is("baseline keeps every rule", len(c.Settings.HostOwners), 1)
	s, _ := c.Settings.With(nil)
	is("in force", len(s.HostOwners), 0)
	is("deadline", s.SLA.Days["Critical"], 10)

	c, problems = load(map[string]string{"OWNER_GROUPS": "{oops", "REFRESH_MINUTES": "x"})
	is("demo problems", len(problems), 0)
	is("demo", []any{c.Live, c.Port, c.MetricsPort, c.Origin, c.Refresh, c.Demo.File, c.Demo.Admin}, []any{false, 4317, 0, "http://127.0.0.1:4317", 24 * time.Hour, "demo.sqlite", true})
	_, problems = load(map[string]string{"SLA": `{"kev":0}`})
	is("the deadlines matter in the demo too", len(problems), 1)
	_, problems = load(liveWith("PORT", "9464"))
	is("the standard metrics port counts", problems, []string{"METRICS_PORT must differ from PORT"})
	for given, want := range map[string]int{"": 90, "1": 1, "730": 730} {
		c, problems = load(liveWith("TOKEN_MAKER_DAYS", given))
		is("the days of token makers", []any{c.SignIn.TokenMakerDays, len(problems)}, []any{want, 0})
	}
	for _, wrong := range []string{"0", "731", "1.5", "x"} {
		_, problems = load(liveWith("TOKEN_MAKER_DAYS", wrong))
		is("wrong days of token makers", problems, []string{`TOKEN_MAKER_DAYS must be a whole number from 1 to 730 (got "` + wrong + `")`})
	}
}

// Whoever forgets the mode would send the password and all findings to any server that says it is the database.
func TestDatabaseOnAnotherComputerNeedsAMode(t *testing.T) {
	t.Setenv("PGSSLMODE", "")
	for address, fine := range map[string]bool{
		"postgresql://ff:hush@db.example.org:5432/x":                false,
		"postgresql://ff:hush@192.0.2.7/x":                          false,
		"postgresql://ff:hush@db.example.org/x?sslmode=":            false,
		"postgresql://ff:hush@db.example.org/x?application_name=ff": false,
		"postgresql://ff:hush@db.example.org/x?uselibpqcompat=true": false,
		"postgresql://ff:hush@localhost,db.example.org/x":           false,
		"postgresql://ff:hush@localhost/x?host=db.example.org":      false,
		"postgresql://ff:hush@db.example.org/x?sslmode=verify-full": true,
		"postgresql://ff:hush@db.example.org/x?sslmode=require":     true,
		"postgresql://ff:hush@db.example.org/x?sslmode=prefer":      true,
		"postgresql://ff:hush@db.example.org/x?sslmode=allow":       true,
		"postgresql://ff:hush@db.example.org/x?sslmode=no-verify":   true,
		"postgresql://ff:hush@db.example.org/x?sslmode=disable":     true,
		"postgresql://ff:hush@db.example.org/x?ssl=true":            true,
		"postgresql://ff:hush@localhost:5432/x":                     true,
		"postgresql://ff:hush@LocalHost/x":                          true,
		"postgresql://ff:hush@127.0.0.1/x":                          true,
		"postgresql://ff:hush@[::1]:5432/x":                         true,
		"postgresql://ff:hush@/x?host=/run/postgresql":              true,
	} {
		_, problems := load(liveWith("DATABASE_URL", address))
		text := strings.Join(problems, "\n")
		if fine != (text == "") || len(problems) > 1 || strings.Contains(text, "hush") {
			t.Errorf("%s: %q", address, problems)
		}
		for _, word := range []string{"DATABASE_URL", "sslmode", "verify-full", "require", "disable"} {
			if !fine && !strings.Contains(text, word) {
				t.Errorf("%s: %q does not name %s", address, text, word)
			}
		}
	}
}

func TestNoSecrets(t *testing.T) {
	_, problems := load(liveWith("SMTP_URL", "mail://u:hush@x", "NOTIFY_WEBHOOK_URL", "http://u:hush@x", "DATABASE_URL", "x://u:hush@y:zz", "INDEXER_URL", "https://u:hush@y", "TICKET_SYSTEMS", `[{"name":"Desk","kind":"webhook","address":"https://u:hush@x"}]`))
	if text := strings.Join(problems, " "); len(problems) < 6 || strings.Contains(text, "hush") {
		t.Error(problems)
	}
}

func TestExtraCA(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	good, empty := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "empty.pem")
	os.WriteFile(good, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600)
	os.WriteFile(empty, []byte("nothing"), 0o600)
	c, problems := load(liveWith("EXTRA_CA_CERTS", good))
	if len(problems) > 0 || c.ExtraCA != good {
		t.Error(c.ExtraCA, problems)
	}
	if _, problems = load(liveWith("EXTRA_CA_CERTS", empty)); len(problems) != 1 || !strings.HasPrefix(problems[0], "EXTRA_CA_CERTS") {
		t.Error(problems)
	}
	roots, err := Roots(good)
	if err != nil {
		t.Fatal(err)
	}
	client := func(roots *x509.CertPool) *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	}
	if _, err := client(roots).Get(server.URL); err != nil {
		t.Error("trusted:", err)
	}
	roots, _ = Roots("")
	if _, err := client(roots).Get(server.URL + "/hush"); err == nil {
		t.Error("an unknown certificate was accepted")
	} else if text := Unreachable(err); strings.Contains(text, "hush") {
		t.Error(text)
	}
}

func TestChange(t *testing.T) {
	base := golden.Base
	change := func(saved Overrides, values string) (Overrides, error) {
		var v map[string]json.RawMessage
		if err := json.Unmarshal([]byte(values), &v); err != nil {
			t.Fatal(err)
		}
		return base.Change(saved, v)
	}
	saved, err := change(nil, `{"notice":" Maintenance ","maxExpiryDays":90,"owners":{"h":"Other","g":"Team"},"notify":{"weekday":"off"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := json.Marshal(saved); string(got) != `{"maxExpiryDays":90,"notice":"Maintenance","notify":{"enabled":false,"hour":6,"dueDays":3,"weekday":null,"recipients":[]}}` {
		t.Errorf("owners as configured are not kept: %s", got)
	}
	before, _ := base.With(nil)
	after, err := base.With(saved)
	if err != nil || !slices.Equal(Changed(before, after), []string{"maxExpiryDays", "notice", "notify"}) {
		t.Error(Changed(before, after), err)
	}
	next, err := change(saved, `{"notice":null,"notify":null,"maxExpiryDays":180}`)
	if err != nil || len(next) != 0 || len(saved) != 3 {
		t.Error(next, saved, err)
	}
	for values, want := range map[string]string{
		`{"colour":1}`: "Unknown setting colour",
		`{"hostOwners":[{"match":"x","team":"nobody"}]}`:                         "Teams: Each default owner rule needs an existing owner team",
		`{"sla":{"days":{"High":-1}}}`:                                           "General: Deadlines must be whole days from 1 to 3650",
		`{"hostOwners":[{"match":"x","team":"new"}],"owners":{"new":"","g":""}}`: "Teams: Each owner team needs a group claim value and a name of up to 120 characters",
		`{"owners":{"none":"Nobody"}}`:                                           "Teams: Each owner team needs a group claim value and a name of up to 120 characters", // means no team
	} {
		if _, err := change(nil, values); err == nil || err.Error() != want {
			t.Errorf("%s: %v", values, err)
		}
	}
	if next, err = change(nil, `{"hostOwners":[{"match":"x","team":"new"}],"owners":{"new":"New"}}`); err != nil || len(next) != 2 {
		t.Error("a rule for a team added at the same time:", next, err)
	}
}

func TestUnknownKeys(t *testing.T) {
	// The value, and what the message says about it: the key, and the keys there are.
	for name, cases := range map[string]map[string]string{
		"SLA": {
			`{"critical":7,"high":14}`:       `The deadlines have no "critical", only days, kev, criticalShare and exploitedLists`,
			`{"KEV":7}`:                      `The deadlines have no "KEV", only days, kev, criticalShare and exploitedLists`,
			`{"days":{"Critical":7,"P1":3}}`: `The days have no "P1", only Critical, High, Medium, Low and Unknown`,
			`{"days":[7]}`:                   `The days have to be an object with Critical, High, Medium, Low and Unknown`,
			`[]`:                             `The deadlines have to be an object with days, kev, criticalShare and exploitedLists`,
		},
		"NOTIFY": {
			`{"enable":true}`:   `The notifications have no "enable", only enabled, hour, dueDays, weekday, recipients, newFindings, monthDay and monthlyRecipients`,
			`[]`:                `The notifications have to be an object with enabled, hour, dueDays, weekday, recipients, newFindings, monthDay and monthlyRecipients`,
			`{"enabled":"yes"}`: `"enabled" has to be true or false`,
			`{"recipients":[{"team":"all","emails":["a@example.org"],"onyl":"weekly"}]}`: `The recipients have no "onyl", only team, emails and only`,
			`{"monthlyRecipients":[{"team":"all","email":["a@example.org"]}]}`:           `The recipients have no "email", only team, emails and only`,
		},
	} {
		key, tab := "sla", "General: "
		if name == "NOTIFY" {
			key, tab = "notify", "Notifications: "
		}
		for value, want := range cases {
			if _, problems := load(liveWith(name, value)); !slices.Equal(problems, []string{name + ": " + want}) {
				t.Errorf("%s=%s starts with the problems %q", name, value, problems)
			}
			if _, err := Standard().Change(nil, map[string]json.RawMessage{key: json.RawMessage(value)}); err == nil || err.Error() != tab+want {
				t.Errorf("%s %s entered in the app: %v", key, value, err)
			}
		}
	}
	// With several wrong ones, all of them are named at once.
	if _, problems := load(liveWith("SLA", `{"KEV":7}`, "NOTIFY", `{"enable":true}`)); len(problems) != 2 {
		t.Error(problems)
	}
	// Everything that there is, in both spellings of the severities.
	full := map[string]string{
		"SLA":    `{"days":{"critical":7,"High":14,"medium":60,"Low":120,"unknown":120},"kev":3,"criticalShare":40,"exploitedLists":"both"}`,
		"NOTIFY": `{"enabled":true,"hour":7,"weekday":"off","dueDays":5,"newFindings":"high","monthDay":2,"recipients":[{"team":"all","emails":["a@example.org"],"only":"weekly"}],"monthlyRecipients":[{"team":"all","emails":["b@example.org"]}]}`,
	}
	c, problems := load(liveWith("SLA", full["SLA"], "NOTIFY", full["NOTIFY"]))
	if len(problems) > 0 || c.Settings.SLA.Days["Critical"] != 7 || c.Settings.Notify.MonthlyTo[0].Emails[0] != "b@example.org" {
		t.Fatal(c.Settings, problems)
	}
	// What the app saved is read again, and can be entered again as it is given out.
	saved, err := Standard().Change(nil, map[string]json.RawMessage{"sla": json.RawMessage(full["SLA"]), "notify": json.RawMessage(full["NOTIFY"])})
	if err != nil {
		t.Fatal(err)
	}
	again, err := Standard().Change(nil, saved)
	if after, wrong := Standard().With(saved); err != nil || wrong != nil || !reflect.DeepEqual(again, saved) || !reflect.DeepEqual(after.Notify, c.Settings.Notify) || !reflect.DeepEqual(after.SLA, c.Settings.SLA) {
		t.Error(after, again, err, wrong)
	}
	// A saved value of a newer version keeps what this one knows, also when something else is changed.
	saved = Overrides{"sla": json.RawMessage(`{"kev":4,"later":[1]}`), "notify": json.RawMessage(`{"hour":9,"later":1}`)}
	if saved, err = Standard().Change(saved, map[string]json.RawMessage{"notice": json.RawMessage(`"Hello"`)}); err != nil {
		t.Fatal(err)
	}
	if after, err := Standard().With(saved); err != nil || after.SLA.KEV != 4 || after.Notify.Hour != 9 {
		t.Error(after, err)
	}
}

func TestHostRules(t *testing.T) {
	facts := func(env string) []triage.FactRule {
		c, problems := load(liveWith("HOST_CONTEXT", env))
		if len(problems) > 0 {
			t.Fatal(problems)
		}
		return c.Settings.HostContext
	}
	rules := facts(`[{"match":"web-01","control":"Behind the WAF"},{"match":"web-*","critical":true,"control":"Isolated VLAN"},{"match":"Frontends","window":"Sunday"}]`)
	is := func(host triage.Host, want triage.Facts) {
		t.Helper()
		if got := triage.FactsOf(rules, &host); got != want {
			t.Errorf("%s: got %v, want %v", host.Name, got, want)
		}
	}
	is(triage.Host{Name: "WEB-01", Group: "Frontends"}, triage.Facts{Critical: true, Control: "Behind the WAF", Window: "Sunday"})
	is(triage.Host{Name: "web-02", Group: "x"}, triage.Facts{Critical: true, Control: "Isolated VLAN"})
	is(triage.Host{Name: "db", Group: "x"}, triage.Facts{})

	owners := []triage.TeamRule{{Match: "SRV*", Team: "srv"}, {Match: "Kiosks", Team: "ot"}, {Match: "*-lab-*", Team: "lab"}}
	for _, c := range []struct{ name, group, want string }{{"SRV00600", "Kiosks", "srv"}, {"PC1", "kiosks", "ot"}, {"eu-LAB-07", "X", "lab"}, {"other", "X", ""}} {
		if got := triage.TeamOf(owners, &triage.Host{Name: c.name, Group: c.group}); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}

	at := time.Date(2026, 12, 22, 23, 30, 0, 0, time.UTC) // a Tuesday
	for _, c := range []struct {
		window string
		at     time.Time
		want   string
	}{
		{"tuesday", at, "2026-12-22"}, {"Sunday", at, "2026-12-27"}, {"2nd Sunday", at, "2027-01-10"}, {"last Friday", at, "2026-12-25"},
		{"last Monday", at.AddDate(0, 0, 7), "2027-01-25"}, {"2026-12-22", at, "2026-12-22"}, {"2026-12-21", at, ""},
	} {
		if got := triage.NextWindow(c.window, c.at); got != c.want {
			t.Errorf("%s: got %s, want %s", c.window, got, c.want)
		}
	}
}

func TestEncode(t *testing.T) {
	if got := EncodeComponent("a b+c&d=é/(x)!*'~"); got != "a%20b%2Bc%26d%3D%C3%A9%2F(x)!*'~" {
		t.Error(got)
	}
	if got, err := EncodeJSON(map[string]string{"a": "<b> & c"}, ""); err != nil || string(got) != `{"a":"<b> & c"}` {
		t.Error(string(got), err)
	}
}

// The problems end up in the log, so an address with a password in it must not be repeated.
func TestProblemsTellNoPassword(t *testing.T) {
	for _, name := range []string{"PUBLIC_ORIGIN", "DATABASE_URL", "INDEXER_URL", "WAZUH_API_URL", "WAZUH_DASHBOARD_URL", "SMTP_URL", "NOTIFY_WEBHOOK_URL", "OIDC_ISSUER", "KEV_URL", "EPSS_URL", "EU_KEV_URL"} {
		for _, address := range []string{"http://user:hunter2-secret@host.example.org", "ftp://user:hunter2-secret@host.example.org", "https://user:hunter2-secret@host.example.org:x/", "user:hunter2-secret@host"} {
			env := map[string]string{"MODE": "live", name: address}
			_, problems := Load(func(key string) string { return env[key] })
			if text := strings.Join(problems, " "); strings.Contains(text, "hunter2") {
				t.Errorf("%s=%s: %s", name, address, text)
			}
		}
	}
}

// Earlier versions allowed a team with the ID "none". Refusing it when the settings are loaded would cost all of them, and
// the second person for approvals with them.
func TestSavedSettingsOfAnEarlierVersion(t *testing.T) {
	saved := Overrides{"owners": json.RawMessage(`{"none":"Nobody"}`), "approval": json.RawMessage(`"admin"`)}
	if now, err := Standard().With(saved); err != nil || now.Approval != "admin" {
		t.Errorf("approval %q: %v", now.Approval, err)
	}
	if _, err := Standard().Change(saved, map[string]json.RawMessage{"notice": json.RawMessage(`"x"`)}); err != nil {
		t.Error(err)
	}
}

// Docker Compose gives a container only what its file names. Without this line most settings in .env have no effect.
func TestComposePassesEverySetting(t *testing.T) {
	file, err := os.ReadFile("../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	if text := strings.ReplaceAll(string(file), "\r", ""); !strings.Contains(text, "\n    env_file:\n      - path: .env\n") {
		t.Error("docker-compose.yml does not hand the settings in .env to FlawForge")
	}
}

func TestMailAddressWithSpecialCharacters(t *testing.T) {
	for address, want := range map[string]string{
		"smtp://me@example.org:a:b/c@d#e@mail.example.org:587":       "%2F",
		"mail.example.org:587":                                       "must start with",
		"smtp://me%40example.org:a:b%2Fc@d%23e@mail.example.org:587": "",
	} {
		_, problems := load(map[string]string{"SMTP_URL": address, "SMTP_FROM": "me@example.org"})
		if got := strings.Join(problems, "\n"); (want == "") != (got == "") || !strings.Contains(got, want) || strings.Contains(got, "a:b") {
			t.Errorf("%s: %q", address, got)
		}
	}
}

func TestAppearance(t *testing.T) {
	c, problems := load(liveWith("APPEARANCE", `{"look":"blue","accent":"#0B5FA5"}`))
	if want := (Appearance{Look: "blue", Mode: "system", Density: "compact", Layout: "classic", Language: "auto", Accent: "#0b5fa5"}); len(problems) > 0 || c.Settings.Appearance != want {
		t.Errorf("%v %v", c, problems)
	}
	for _, wrong := range []string{`{"look":"pink"}`, `[]`, `"blue"`, `{"look":1}`, `{"accent":"#ffcc00"}`, `{"language":"xx"}`, `{"logo":"x"}`} {
		if _, problems := load(liveWith("APPEARANCE", wrong)); len(problems) != 1 || !strings.HasPrefix(problems[0], "APPEARANCE") {
			t.Errorf("%s: %v", wrong, problems)
		}
	}
}

// Notes for team readers are hidden unless somebody shows them, also when the configuration shows them and somebody in the
// app does not want that.
func TestTeamReaderNotes(t *testing.T) {
	for _, c := range []struct{ base, change, want string }{{"", `"shown"`, "shown"}, {"shown", `"hidden"`, ""}, {"shown", "null", "shown"}, {"", `"hidden"`, ""}} {
		s := Standard()
		s.TeamReaderNotes = c.base
		saved, err := s.Change(nil, map[string]json.RawMessage{"teamReaderNotes": json.RawMessage(c.change)})
		if err != nil {
			t.Fatal(err)
		}
		now, err := s.With(saved)
		if err != nil || now.TeamReaderNotes != c.want {
			t.Errorf("%+v: %q, %v", c, now.TeamReaderNotes, err)
		}
	}
	if _, err := Standard().Change(nil, map[string]json.RawMessage{"teamReaderNotes": json.RawMessage("true")}); err == nil {
		t.Error("anything is taken")
	}
}
