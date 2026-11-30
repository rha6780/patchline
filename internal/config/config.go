package config

import (
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Config holds runtime settings. Values come from PATCHLINE_* environment
// variables; every field has a default so the binary runs with no setup.
type Config struct {
	// Addr is the HTTP listen address (PATCHLINE_ADDR).
	Addr string
	// DatabasePath is the SQLite database file (PATCHLINE_DB_PATH).
	DatabasePath string
	// LogLevel is debug, info, warn or error (PATCHLINE_LOG_LEVEL).
	LogLevel slog.Level
	// LogFormat is text or json (PATCHLINE_LOG_FORMAT).
	LogFormat string
	// ShutdownTimeout bounds graceful shutdown (PATCHLINE_SHUTDOWN_TIMEOUT).
	ShutdownTimeout time.Duration

	// InventoryPath is a YAML file or a directory of YAML files
	// (PATCHLINE_INVENTORY_PATH). Empty means no inventory.
	InventoryPath string
	// WebhookToken is the shared secret webhook senders must present
	// (PATCHLINE_WEBHOOK_TOKEN). Empty disables the check.
	WebhookToken string
	// DependencyTrackURL is the Dependency-Track API server base URL
	// (PATCHLINE_DT_URL). Empty disables fetching findings on BOM_PROCESSED.
	DependencyTrackURL string
	// DependencyTrackAPIKey authenticates to Dependency-Track (PATCHLINE_DT_API_KEY).
	DependencyTrackAPIKey string
	// DependencyTrackReconcileDelay is how long to wait after BOM_PROCESSED
	// before reading a project's findings and resolving the ones that
	// disappeared (PATCHLINE_DT_RECONCILE_DELAY).
	DependencyTrackReconcileDelay time.Duration
	// DependencyTrackUIURL is the browser URL of the Dependency-Track
	// frontend, used for links in messages (PATCHLINE_DT_UI_URL).
	DependencyTrackUIURL string

	// GiteaWebhookSecret is the secret set on the Gitea / Forgejo / GitHub
	// webhook; requests must carry its HMAC signature
	// (PATCHLINE_GITEA_WEBHOOK_SECRET). Empty falls back to WebhookToken.
	GiteaWebhookSecret string

	// PolicyPath is the remediation policy YAML (PATCHLINE_POLICY_PATH).
	// Empty uses the built-in defaults.
	PolicyPath string
	// KEVURL is the CISA KEV feed (PATCHLINE_KEV_URL); "off" disables it.
	KEVURL string

	// SlackBotToken enables the Slack sink (PATCHLINE_SLACK_BOT_TOKEN).
	// Without it notifications are printed to stdout.
	SlackBotToken string
	// SlackDefaultChannel receives findings whose service has no
	// slack_channel (PATCHLINE_SLACK_DEFAULT_CHANNEL).
	SlackDefaultChannel string
	// NotifyLang is the language of chat messages (PATCHLINE_NOTIFY_LANG):
	// en or ko.
	NotifyLang string
	// NotifyMinSeverity is the lowest severity that is posted
	// (PATCHLINE_NOTIFY_MIN_SEVERITY): critical, high, medium, low, info.
	// A sink's own MIN_SEVERITY overrides it.
	NotifyMinSeverity string
	// SlackRoute limits what goes to Slack (PATCHLINE_SLACK_MIN_SEVERITY,
	// PATCHLINE_SLACK_SERVICES, PATCHLINE_SLACK_ENVIRONMENTS).
	SlackRoute NotifyRoute

	// NotifyWebhookURL enables the webhook sink, which POSTs JSON for each
	// finding and event (PATCHLINE_NOTIFY_WEBHOOK_URL).
	NotifyWebhookURL string
	// NotifyWebhookSecret signs webhook requests with HMAC-SHA256
	// (PATCHLINE_NOTIFY_WEBHOOK_SECRET).
	NotifyWebhookSecret string
	// WebhookRoute limits what goes to the webhook
	// (PATCHLINE_NOTIFY_WEBHOOK_MIN_SEVERITY, _SERVICES, _ENVIRONMENTS).
	WebhookRoute NotifyRoute

	// PublicURL is where users reach Patchline (PATCHLINE_PUBLIC_URL), used
	// for the OIDC redirect URI.
	PublicURL string
	// OIDCIssuer enables sign-in with OpenID Connect (PATCHLINE_OIDC_ISSUER).
	// Empty keeps the UI open and read-only.
	OIDCIssuer       string
	OIDCClientID     string // PATCHLINE_OIDC_CLIENT_ID
	OIDCClientSecret string // PATCHLINE_OIDC_CLIENT_SECRET
	// OIDCScopes are requested besides openid (PATCHLINE_OIDC_SCOPES).
	OIDCScopes []string
	// OIDCGroupsClaims are the ID token claims read as groups
	// (PATCHLINE_OIDC_GROUPS_CLAIM, comma-separated).
	OIDCGroupsClaims []string
	// SessionTTL is how long a sign-in lasts (PATCHLINE_SESSION_TTL).
	SessionTTL time.Duration
	// AccessPolicyPath maps groups and users to permissions
	// (PATCHLINE_ACCESS_POLICY_PATH). Empty lets everyone who signs in read.
	AccessPolicyPath string
	// LocalAdmin enables the built-in admin account (PATCHLINE_LOCAL_ADMIN,
	// default true). It starts with a one-time password, printed to the log
	// unless AdminPassword sets it, that must be changed at first sign-in.
	LocalAdmin bool
	// AdminPassword is the admin's one-time password when the account is
	// created or reset (PATCHLINE_ADMIN_PASSWORD). Empty generates one.
	AdminPassword string
	// AllowAnonymous lets requests without a session read
	// (PATCHLINE_ALLOW_ANONYMOUS), for use behind an authenticating proxy.
	AllowAnonymous bool
	// TrustedProxies are the reverse proxies in front of Patchline
	// (PATCHLINE_TRUSTED_PROXIES: comma-separated addresses or CIDRs).
	// Their X-Forwarded-For tells sign-in attempts from different clients
	// apart; without it everyone behind the proxy shares one address.
	TrustedProxies []netip.Prefix

	// OSVEcosystems are matched against SBOMs uploaded to Patchline
	// (PATCHLINE_OSV_ECOSYSTEMS, comma-separated; "off" disables matching).
	OSVEcosystems []string
	// OSVURL serves the OSV exports (PATCHLINE_OSV_URL), for internal mirrors.
	OSVURL string
	// OSVRefresh is how often the OSV mirror is updated (PATCHLINE_OSV_REFRESH).
	OSVRefresh time.Duration

	// TrivyURL is the Trivy server that matches uploaded SBOMs next to
	// OSV, for OS packages (PATCHLINE_TRIVY_URL, default DefaultTrivyURL;
	// empty or "off" turns Trivy off).
	TrivyURL   string
	TrivyToken string // PATCHLINE_TRIVY_TOKEN
	// TrivyAll also sends language packages to Trivy
	// (PATCHLINE_TRIVY_SCOPE=all; default os).
	TrivyAll bool

	// SelfScan matches Patchline's own build (its Go modules and the Go
	// standard library) at start-up and files the findings under the
	// project "patchline", so the people running it are told when it needs
	// an upgrade (PATCHLINE_SELF_SCAN, default true).
	SelfScan bool

	// Plugins are the integrations to turn on (PATCHLINE_PLUGINS,
	// comma-separated; "none" turns all off). Nil, when unset, turns on
	// every plugin whose own settings are present.
	Plugins []string
}

// NotifyRoute selects the findings a notification sink is told about.
// Empty fields do not limit.
type NotifyRoute struct {
	MinSeverity  string
	Services     []string
	Environments []string
}

// DefaultTrivyURL is where Patchline looks for a Trivy server when
// PATCHLINE_TRIVY_URL is unset: `trivy server` listens there by default.
const DefaultTrivyURL = "http://localhost:4954"

// DefaultOSVEcosystems are matched when PATCHLINE_OSV_ECOSYSTEMS is unset.
var DefaultOSVEcosystems = []string{"Maven", "npm", "PyPI", "Go"}

// knownEcosystems are the OSV ecosystems Patchline can match, by lower-case name.
var knownEcosystems = map[string]string{
	"maven": "Maven", "npm": "npm", "pypi": "PyPI", "go": "Go", "crates.io": "crates.io",
	"nuget": "NuGet", "rubygems": "RubyGems", "packagist": "Packagist",
}

// OIDCEnabled reports whether sign-in is configured.
func (c Config) OIDCEnabled() bool { return c.OIDCIssuer != "" }

// DependencyTrackEnabled reports whether findings can be fetched from the
// Dependency-Track API (both URL and API key are set).
func (c Config) DependencyTrackEnabled() bool {
	return c.DependencyTrackURL != "" && c.DependencyTrackAPIKey != ""
}

// Default returns the configuration used when no variables are set.
func Default() Config {
	return Config{
		Addr:            ":8080",
		DatabasePath:    "data/patchline.db",
		LogLevel:        slog.LevelInfo,
		LogFormat:       "text",
		ShutdownTimeout: 10 * time.Second,

		NotifyMinSeverity:             "medium",
		NotifyLang:                    "en",
		KEVURL:                        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		DependencyTrackReconcileDelay: 2 * time.Minute,

		OIDCScopes:       []string{"profile", "email"},
		OIDCGroupsClaims: []string{"groups"},
		SessionTTL:       12 * time.Hour,
		LocalAdmin:       true,

		OSVEcosystems: DefaultOSVEcosystems,
		OSVURL:        "https://osv-vulnerabilities.storage.googleapis.com",
		OSVRefresh:    30 * time.Minute,
		TrivyURL:      DefaultTrivyURL,

		SelfScan: true,
	}
}

// Load reads configuration from the process environment.
func Load() (Config, error) {
	return FromLookup(os.LookupEnv)
}

// FromLookup reads configuration using the given lookup function, which
// makes it testable without touching the real environment.
func FromLookup(lookup func(string) (string, bool)) (Config, error) {
	cfg := Default()

	if v, ok := lookup("PATCHLINE_ADDR"); ok && v != "" {
		cfg.Addr = v
	}
	if v, ok := lookup("PATCHLINE_DB_PATH"); ok && v != "" {
		cfg.DatabasePath = v
	}
	if v, ok := lookup("PATCHLINE_LOG_LEVEL"); ok && v != "" {
		if err := cfg.LogLevel.UnmarshalText([]byte(v)); err != nil {
			return Config{}, fmt.Errorf("PATCHLINE_LOG_LEVEL: %w", err)
		}
	}
	if v, ok := lookup("PATCHLINE_LOG_FORMAT"); ok && v != "" {
		v = strings.ToLower(v)
		if v != "text" && v != "json" {
			return Config{}, fmt.Errorf("PATCHLINE_LOG_FORMAT: want text or json, got %q", v)
		}
		cfg.LogFormat = v
	}
	if v, ok := lookup("PATCHLINE_SHUTDOWN_TIMEOUT"); ok && v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return Config{}, fmt.Errorf("PATCHLINE_SHUTDOWN_TIMEOUT: %w", err)
		}
		cfg.ShutdownTimeout = d
	}

	cfg.InventoryPath, _ = lookup("PATCHLINE_INVENTORY_PATH")
	cfg.WebhookToken, _ = lookup("PATCHLINE_WEBHOOK_TOKEN")
	cfg.DependencyTrackURL, _ = lookup("PATCHLINE_DT_URL")
	cfg.DependencyTrackAPIKey, _ = lookup("PATCHLINE_DT_API_KEY")
	cfg.DependencyTrackUIURL, _ = lookup("PATCHLINE_DT_UI_URL")
	if v, ok := lookup("PATCHLINE_DT_RECONCILE_DELAY"); ok && v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("PATCHLINE_DT_RECONCILE_DELAY: want a positive duration such as 2m, got %q", v)
		}
		cfg.DependencyTrackReconcileDelay = d
	}
	cfg.GiteaWebhookSecret, _ = lookup("PATCHLINE_GITEA_WEBHOOK_SECRET")
	cfg.PolicyPath, _ = lookup("PATCHLINE_POLICY_PATH")
	if v, ok := lookup("PATCHLINE_KEV_URL"); ok && v != "" {
		cfg.KEVURL = v
		if strings.EqualFold(v, "off") {
			cfg.KEVURL = ""
		}
	}
	cfg.SlackBotToken, _ = lookup("PATCHLINE_SLACK_BOT_TOKEN")
	cfg.SlackDefaultChannel, _ = lookup("PATCHLINE_SLACK_DEFAULT_CHANNEL")
	if v, ok := lookup("PATCHLINE_NOTIFY_LANG"); ok && v != "" {
		switch strings.ToLower(v) {
		case "en", "ko":
			cfg.NotifyLang = strings.ToLower(v)
		default:
			return Config{}, fmt.Errorf("PATCHLINE_NOTIFY_LANG: want en or ko, got %q", v)
		}
	}
	if v, ok := lookup("PATCHLINE_NOTIFY_MIN_SEVERITY"); ok && v != "" {
		sev, err := severity("PATCHLINE_NOTIFY_MIN_SEVERITY", v)
		if err != nil {
			return Config{}, err
		}
		cfg.NotifyMinSeverity = sev
	}
	var err error
	if cfg.SlackRoute, err = route(lookup, "PATCHLINE_SLACK_"); err != nil {
		return Config{}, err
	}
	cfg.NotifyWebhookURL, _ = lookup("PATCHLINE_NOTIFY_WEBHOOK_URL")
	cfg.NotifyWebhookSecret, _ = lookup("PATCHLINE_NOTIFY_WEBHOOK_SECRET")
	if cfg.NotifyWebhookURL != "" {
		u, err := url.Parse(cfg.NotifyWebhookURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return Config{}, fmt.Errorf("PATCHLINE_NOTIFY_WEBHOOK_URL: want an http(s) URL, got %q", cfg.NotifyWebhookURL)
		}
	}
	if cfg.WebhookRoute, err = route(lookup, "PATCHLINE_NOTIFY_WEBHOOK_"); err != nil {
		return Config{}, err
	}

	cfg.PublicURL, _ = lookup("PATCHLINE_PUBLIC_URL")
	cfg.OIDCIssuer, _ = lookup("PATCHLINE_OIDC_ISSUER")
	cfg.OIDCClientID, _ = lookup("PATCHLINE_OIDC_CLIENT_ID")
	cfg.OIDCClientSecret, _ = lookup("PATCHLINE_OIDC_CLIENT_SECRET")
	cfg.AccessPolicyPath, _ = lookup("PATCHLINE_ACCESS_POLICY_PATH")
	cfg.AdminPassword, _ = lookup("PATCHLINE_ADMIN_PASSWORD")
	if v, ok := lookup("PATCHLINE_OIDC_SCOPES"); ok && v != "" {
		cfg.OIDCScopes = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
	}
	if v, ok := lookup("PATCHLINE_OIDC_GROUPS_CLAIM"); ok && v != "" {
		cfg.OIDCGroupsClaims = nil
		for _, c := range strings.Split(v, ",") {
			if c = strings.TrimSpace(c); c != "" {
				cfg.OIDCGroupsClaims = append(cfg.OIDCGroupsClaims, c)
			}
		}
	}
	if v, ok := lookup("PATCHLINE_SESSION_TTL"); ok && v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("PATCHLINE_SESSION_TTL: want a positive duration such as 12h, got %q", v)
		}
		cfg.SessionTTL = d
	}
	for _, b := range []struct {
		name string
		dst  *bool
	}{{"PATCHLINE_LOCAL_ADMIN", &cfg.LocalAdmin}, {"PATCHLINE_ALLOW_ANONYMOUS", &cfg.AllowAnonymous},
		{"PATCHLINE_SELF_SCAN", &cfg.SelfScan}} {
		if v, ok := lookup(b.name); ok && v != "" {
			p, err := strconv.ParseBool(v)
			if err != nil {
				return Config{}, fmt.Errorf("%s: want true or false, got %q", b.name, v)
			}
			*b.dst = p
		}
	}
	if v, ok := lookup("PATCHLINE_TRUSTED_PROXIES"); ok && v != "" {
		for _, e := range strings.Split(v, ",") {
			if e = strings.TrimSpace(e); e == "" {
				continue
			}
			p, err := parsePrefix(e)
			if err != nil {
				return Config{}, fmt.Errorf("PATCHLINE_TRUSTED_PROXIES: want addresses or CIDRs such as 10.0.0.0/8, got %q", e)
			}
			cfg.TrustedProxies = append(cfg.TrustedProxies, p)
		}
	}
	if v, ok := lookup("PATCHLINE_OSV_ECOSYSTEMS"); ok && v != "" {
		cfg.OSVEcosystems = nil
		if !strings.EqualFold(strings.TrimSpace(v), "off") {
			for _, e := range strings.Split(v, ",") {
				name, ok := knownEcosystems[strings.ToLower(strings.TrimSpace(e))]
				if !ok {
					return Config{}, fmt.Errorf("PATCHLINE_OSV_ECOSYSTEMS: unknown ecosystem %q (want Maven, npm, PyPI, Go, crates.io, NuGet, RubyGems, Packagist or off)", strings.TrimSpace(e))
				}
				cfg.OSVEcosystems = append(cfg.OSVEcosystems, name)
			}
		}
	}
	if v, ok := lookup("PATCHLINE_OSV_URL"); ok && v != "" {
		cfg.OSVURL = v
	}
	if v, ok := lookup("PATCHLINE_OSV_REFRESH"); ok && v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Minute {
			return Config{}, fmt.Errorf("PATCHLINE_OSV_REFRESH: want a duration of at least 1m such as 30m, got %q", v)
		}
		cfg.OSVRefresh = d
	}
	if v, ok := lookup("PATCHLINE_TRIVY_URL"); ok {
		cfg.TrivyURL = strings.TrimSpace(v)
		if strings.EqualFold(cfg.TrivyURL, "off") {
			cfg.TrivyURL = ""
		}
		if cfg.TrivyURL != "" && !strings.HasPrefix(cfg.TrivyURL, "http://") && !strings.HasPrefix(cfg.TrivyURL, "https://") {
			return Config{}, fmt.Errorf("PATCHLINE_TRIVY_URL: want an http(s) URL or off, got %q", cfg.TrivyURL)
		}
	}
	cfg.TrivyToken, _ = lookup("PATCHLINE_TRIVY_TOKEN")
	if v, ok := lookup("PATCHLINE_TRIVY_SCOPE"); ok && v != "" {
		switch strings.ToLower(v) {
		case "os":
		case "all":
			cfg.TrivyAll = true
		default:
			return Config{}, fmt.Errorf("PATCHLINE_TRIVY_SCOPE: want os or all, got %q", v)
		}
	}
	if v, ok := lookup("PATCHLINE_PLUGINS"); ok && strings.TrimSpace(v) != "" {
		cfg.Plugins = []string{}
		if !strings.EqualFold(strings.TrimSpace(v), "none") {
			for _, name := range strings.Split(v, ",") {
				name = strings.ToLower(strings.TrimSpace(name))
				if name != "" && !slices.Contains(cfg.Plugins, name) {
					cfg.Plugins = append(cfg.Plugins, name)
				}
			}
		}
	}
	if !cfg.LocalAdmin && !cfg.OIDCEnabled() && !cfg.AllowAnonymous {
		return Config{}, fmt.Errorf("PATCHLINE_LOCAL_ADMIN=false needs PATCHLINE_OIDC_ISSUER (or PATCHLINE_ALLOW_ANONYMOUS=true): otherwise nobody can sign in")
	}
	if cfg.OIDCEnabled() {
		switch {
		case cfg.OIDCClientID == "":
			return Config{}, fmt.Errorf("PATCHLINE_OIDC_CLIENT_ID is required with PATCHLINE_OIDC_ISSUER")
		case cfg.PublicURL == "":
			return Config{}, fmt.Errorf("PATCHLINE_PUBLIC_URL is required with PATCHLINE_OIDC_ISSUER (the redirect URI is PATCHLINE_PUBLIC_URL/auth/callback)")
		}
	}
	return cfg, nil
}

// parsePrefix reads a CIDR, or a single address as a one-address prefix.
func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func severity(name, v string) (string, error) {
	v = strings.ToLower(v)
	switch v {
	case "critical", "high", "medium", "low", "info":
		return v, nil
	}
	return "", fmt.Errorf("%s: want critical, high, medium, low or info, got %q", name, v)
}

// route reads <prefix>MIN_SEVERITY, <prefix>SERVICES and
// <prefix>ENVIRONMENTS (comma-separated).
func route(lookup func(string) (string, bool), prefix string) (NotifyRoute, error) {
	var r NotifyRoute
	if v, ok := lookup(prefix + "MIN_SEVERITY"); ok && v != "" {
		sev, err := severity(prefix+"MIN_SEVERITY", v)
		if err != nil {
			return NotifyRoute{}, err
		}
		r.MinSeverity = sev
	}
	r.Services = list(lookup, prefix+"SERVICES")
	r.Environments = list(lookup, prefix+"ENVIRONMENTS")
	return r, nil
}

func list(lookup func(string) (string, bool), name string) []string {
	v, _ := lookup(name)
	var out []string
	for _, e := range strings.Split(v, ",") {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, e)
		}
	}
	return out
}
