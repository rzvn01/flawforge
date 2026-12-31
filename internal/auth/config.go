package auth

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Error is a problem the person can do something about, with the HTTP status that fits it.
type Error struct {
	Status int
	Text   string
}

func (e *Error) Error() string { return e.Text }

func invalid(text string) *Error { return &Error{http.StatusBadRequest, text} }

// Config is how people sign in: an OIDC provider, local accounts, or both.
type Config struct {
	SSO, Local bool
	// TokenMakerDays is how long the API tokens of somebody from single sign-on work after the last sign-in of this person.
	TokenMakerDays int

	issuer, clientID, clientSecret      string
	tenant                              string // Microsoft Entra only
	name                                string // of the provider, on the sign-in page
	scopes                              []string
	rolesClaim, groupsClaim, actorClaim string
	defaultRole                         string
	admin, analyst, reader              []string
	teamReader                          []string      // see TeamReader; nobody unless it is set
	teamAnalyst                         []string      // the same for TeamAnalyst
	length                              time.Duration // of a session
	proxies                             int
	firstUser, firstPassword            string
}

var tenantID = regexp.MustCompile(`^[a-f0-9-]{36}$`)

// ReadConfig reads the sign-in settings from the environment.
func ReadConfig(env func(string) string) (*Config, error) {
	list := func(key, fallback string) (out []string) {
		for part := range strings.SplitSeq(cmp.Or(env(key), fallback), ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
		return
	}
	c := &Config{
		issuer:        env("OIDC_ISSUER"),
		clientID:      cmp.Or(env("OIDC_CLIENT_ID"), env("ENTRA_CLIENT")),
		clientSecret:  cmp.Or(env("OIDC_CLIENT_SECRET"), env("ENTRA_SECRET")),
		tenant:        strings.ToLower(env("ENTRA_TENANT")),
		name:          cmp.Or(env("OIDC_NAME"), "single sign-on"),
		scopes:        strings.Fields(cmp.Or(env("OIDC_SCOPES"), "openid profile email")),
		rolesClaim:    cmp.Or(env("OIDC_ROLES_CLAIM"), "roles"),
		groupsClaim:   cmp.Or(env("OIDC_GROUPS_CLAIM"), "groups"),
		actorClaim:    cmp.Or(env("OIDC_ID_CLAIM"), "sub"),
		defaultRole:   env("OIDC_DEFAULT_ROLE"),
		admin:         list("ROLES_ADMIN", "Triage.Admin"),
		analyst:       list("ROLES_ANALYST", "Triage.Analyst"),
		reader:        list("ROLES_READER", "Triage.Reader"),
		teamReader:    list("ROLES_TEAM_READER", ""),
		teamAnalyst:   list("ROLES_TEAM_ANALYST", ""),
		firstUser:     username(env("ADMIN_USERNAME")),
		firstPassword: env("ADMIN_PASSWORD"),
	}
	if c.tenant != "" {
		c.issuer = "https://login.microsoftonline.com/" + c.tenant + "/v2.0"
		c.name = cmp.Or(env("OIDC_NAME"), "Microsoft")
		c.actorClaim = cmp.Or(env("OIDC_ID_CLAIM"), "oid")
	}
	usual := "local"
	if c.issuer != "" {
		usual = "oidc"
	}
	modes := list("AUTH", usual)
	if len(modes) == 0 || slices.ContainsFunc(modes, func(m string) bool { return m != "oidc" && m != "local" }) {
		return nil, invalid("AUTH must be oidc, local or oidc,local")
	}
	c.SSO, c.Local = slices.Contains(modes, "oidc"), slices.Contains(modes, "local")
	if c.SSO {
		if c.tenant != "" && !tenantID.MatchString(c.tenant) {
			return nil, invalid("ENTRA_TENANT must be the directory (tenant) ID")
		}
		if !strings.HasPrefix(c.issuer, "https://") {
			return nil, invalid("Set OIDC_ISSUER to the HTTPS issuer URL of the sign-in provider")
		}
		if c.clientID == "" || c.clientSecret == "" {
			return nil, invalid("Set the OIDC client ID and secret")
		}
		if !slices.Contains(c.scopes, "openid") {
			return nil, invalid("OIDC_SCOPES must have openid in it, separated by spaces. Without it, the provider does not say who signs in")
		}
	}
	if !slices.Contains([]string{"", "reader", "analyst", "admin"}, c.defaultRole) {
		return nil, invalid("OIDC_DEFAULT_ROLE must be reader, analyst or admin")
	}
	hours, err := strconv.ParseFloat(cmp.Or(env("SESSION_HOURS"), "8"), 64)
	if err != nil || math.IsNaN(hours) {
		return nil, invalid("SESSION_HOURS must be a number from 1 to 24")
	}
	c.length = time.Duration(min(24, max(1, hours)) * float64(time.Hour)).Truncate(time.Second)
	if c.TokenMakerDays, err = strconv.Atoi(cmp.Or(env("TOKEN_MAKER_DAYS"), "90")); err != nil || c.TokenMakerDays < 1 || c.TokenMakerDays > 730 {
		return nil, invalid("TOKEN_MAKER_DAYS must be a whole number from 1 to 730")
	}
	if c.proxies, err = strconv.Atoi(cmp.Or(env("TRUST_PROXY"), "0")); err != nil || c.proxies < 0 {
		return nil, invalid("TRUST_PROXY must be the number of proxies in front")
	}
	return c, nil
}

// role is the highest role that the names from the token give, or none. Then the default role counts, if there is one.
func (c *Config) role(names []string) string {
	has := func(wanted []string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return slices.Contains(wanted, n) })
	}
	switch {
	case has(c.admin):
		return "admin"
	case has(c.analyst):
		return "analyst"
	case has(c.reader):
		return "reader"
	case has(c.teamAnalyst):
		return TeamAnalyst
	case has(c.teamReader): // the lowest one, so with another role somebody sees everything
		return TeamReader
	}
	return ""
}

// TeamReaders tells whether somebody from the provider can have the role team-reader.
func (c *Config) TeamReaders() bool { return c.SSO && len(c.teamReader)+len(c.teamAnalyst) > 0 }

// accepts tells whether the way in which somebody signed in is still switched on, with the same rules.
func (c *Config) accepts(s *Session) bool {
	if s.User.Local {
		return c.Local
	}
	return c.SSO && s.Rules == c.rules()
}

// rules is a mark of everything that decides who somebody from the provider is and what that person may do. The roles for own
// teams are part of it only where they are set: with other rules everybody signs in again, and a version that brings a role
// must not ask for that where nobody has it.
func (c *Config) rules() string {
	all := []any{c.issuer, c.tenant, c.clientID, c.actorClaim, c.rolesClaim, c.groupsClaim, c.reader, c.analyst, c.admin, c.defaultRole}
	if len(c.teamReader) > 0 {
		all = append(all, c.teamReader)
	}
	if len(c.teamAnalyst) > 0 {
		all = append(all, "team analyst", c.teamAnalyst)
	}
	sum := sha256.Sum256(fmt.Appendf(nil, "%q", all))
	return hex.EncodeToString(sum[:8])
}
