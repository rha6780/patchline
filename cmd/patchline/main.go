// Command patchline runs the Patchline server: webhook intake, finding
// tracking, notifications and the web UI in a single binary.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rha6780/patchline/internal/app"
	"github.com/rha6780/patchline/internal/auth"
	"github.com/rha6780/patchline/internal/config"
	"github.com/rha6780/patchline/internal/detect"
	"github.com/rha6780/patchline/internal/i18n"
	"github.com/rha6780/patchline/internal/intake"
	"github.com/rha6780/patchline/internal/inventory"
	"github.com/rha6780/patchline/internal/job"
	"github.com/rha6780/patchline/internal/notify"
	"github.com/rha6780/patchline/internal/plugin"
	"github.com/rha6780/patchline/internal/policy"
	"github.com/rha6780/patchline/internal/selfscan"
	"github.com/rha6780/patchline/internal/server"
	"github.com/rha6780/patchline/internal/sink/console"
	"github.com/rha6780/patchline/internal/source"
	"github.com/rha6780/patchline/internal/source/osv"
	"github.com/rha6780/patchline/internal/source/trivy"
	"github.com/rha6780/patchline/internal/store"
	"github.com/rha6780/patchline/internal/web"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "patchline:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version":
			fmt.Println(version)
			return nil
		case "healthcheck":
			// Used by container health checks: the runtime image has no curl.
			return healthcheck(cfg.Addr)
		case "reset-admin-password":
			return resetAdminPassword(cfg)
		default:
			return fmt.Errorf("unknown command %q (want: version, healthcheck, reset-admin-password)", os.Args[1])
		}
	}
	logger := newLogger(cfg)
	slog.SetDefault(logger)

	inv, err := inventory.Load(cfg.InventoryPath)
	if err != nil {
		return err
	}
	if cfg.SelfScan {
		// Patchline is a service of its own unless the inventory lists it.
		var added bool
		if inv, added, err = inv.WithDefault(selfscan.Service()); err != nil {
			return err
		}
		if added {
			logger.Info("inventory: added the service patchline for Patchline itself (list the project patchline in the inventory to set owners or a channel)")
		}
	}
	logger.Info("inventory loaded", "path", cfg.InventoryPath, "services", len(inv.Services()))
	pol, err := policy.Load(cfg.PolicyPath)
	if err != nil {
		return err
	}
	logger.Info("policy loaded", "path", cfg.PolicyPath, "sla", pol.Summary())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := store.Open(ctx, cfg.DatabasePath)
	if err != nil {
		return err
	}
	defer db.Close()

	applied, err := store.Migrate(ctx, db)
	if err != nil {
		return err
	}
	logger.Info("database ready", "path", cfg.DatabasePath, "migrations_applied", applied)

	st := store.New(db)

	// Integrations are plugins (Dependency-Track, Slack, the webhook, ...);
	// the core only sees the ports they implement. Fix PR verdicts ask the
	// core's local OSV mirror first, then the plugins.
	enabled, err := plugin.Enabled(cfg)
	if err != nil {
		return err
	}
	plugins, err := plugin.Start(enabled, plugin.Deps{Config: cfg, Store: st, Logger: logger})
	if err != nil {
		return err
	}
	logger.Info("plugins", "enabled", plugin.Names(enabled), "available", plugin.Names(plugin.Available()),
		"from", map[bool]string{true: "PATCHLINE_PLUGINS", false: "configured settings"}[cfg.Plugins != nil])
	var adapters []any
	if len(cfg.OSVEcosystems) > 0 {
		adapters = append(adapters, osv.Advisories{DB: st})
	}
	sources := source.NewRegistry(append(adapters, plugins.Adapters...)...)
	proc := &intake.Processor{Store: st, Inventory: inv, Logger: logger, Sources: sources}
	if cfg.WebhookToken == "" {
		logger.Warn("PATCHLINE_WEBHOOK_TOKEN not set: webhooks are accepted without authentication")
	}

	notifier := notifiers(cfg, st, inv, sources, plugins.Sinks, logger)
	sla := &job.SLA{Store: st, Policy: pol, Inventory: inv, Logger: logger, OnChange: notifier.Wake}
	if kevs := sources.ExploitCatalogs(); len(kevs) > 0 {
		sla.KEV = kevs[0]
	}
	// New findings are posted once the policy has evaluated them, so the
	// SLA job runs first and wakes the notifier.
	proc.OnChange = func() { sla.Wake(); notifier.Wake() }

	// Patchline's own detection: SBOMs uploaded to /ingest/sbom are matched
	// against a local OSV mirror (re-analyzed when it changes) and a Trivy
	// server for OS packages (by default `trivy server` on this host).
	var (
		osvJob  *job.OSV
		engines detect.Combined
	)
	if len(cfg.OSVEcosystems) > 0 {
		syncer := &osv.Syncer{Store: st, BaseURL: cfg.OSVURL, Ecosystems: cfg.OSVEcosystems,
			TempDir: filepath.Dir(cfg.DatabasePath), Logger: logger}
		engines = append(engines, osv.Engine{DB: st, Syncer: syncer})
		osvJob = &job.OSV{Syncer: syncer, Interval: cfg.OSVRefresh, Logger: logger,
			OnChanged: func(ctx context.Context) {
				key := "reanalyze-" + time.Now().UTC().Format(time.RFC3339Nano)
				if _, _, err := st.InsertInbox(ctx, intake.SourcePatchline, intake.EventReanalyze, key, []byte("{}")); err != nil {
					logger.Error("schedule re-analysis", "err", err)
					return
				}
				proc.Wake()
			}}
		logger.Info("native detection: osv", "ecosystems", cfg.OSVEcosystems, "osv_url", cfg.OSVURL, "refresh", cfg.OSVRefresh)
	}
	if cfg.TrivyURL != "" {
		engines = append(engines, &trivy.Engine{URL: cfg.TrivyURL, Token: cfg.TrivyToken, All: cfg.TrivyAll})
		logger.Info("native detection: trivy", "url", cfg.TrivyURL, "language_packages", cfg.TrivyAll)
		if !reachable(ctx, cfg.TrivyURL) {
			logger.Warn("native detection: no Trivy server answers at PATCHLINE_TRIVY_URL yet; SBOMs with OS packages are retried until it does (start `trivy server`, or set PATCHLINE_TRIVY_URL=off)",
				"url", cfg.TrivyURL)
		}
	}
	switch len(engines) {
	case 0:
		logger.Info("no detection engine (PATCHLINE_OSV_ECOSYSTEMS=off, PATCHLINE_TRIVY_URL=off): uploaded SBOMs are stored but not matched")
	case 1:
		proc.Matcher = engines[0]
	default:
		proc.Matcher = engines
	}

	// Patchline watches itself: its own build is queued like an upload, so
	// advisories against it become findings and notifications.
	if cfg.SelfScan {
		if !slices.Contains(cfg.OSVEcosystems, "Go") {
			logger.Warn("self scan: PATCHLINE_OSV_ECOSYSTEMS does not include Go, so Patchline's own modules are not matched")
		}
		if _, err := selfscan.Enqueue(ctx, st, version, time.Now()); err != nil {
			logger.Warn("self scan: could not queue Patchline's own SBOM", "err", err)
		} else {
			logger.Info("self scan: Patchline's own build queued for analysis", "project", selfscan.Project, "version", version)
		}
	} else {
		logger.Info("self scan off (PATCHLINE_SELF_SCAN=false): Patchline does not check its own dependencies")
	}

	var workers sync.WaitGroup
	workers.Add(3)
	go func() { defer workers.Done(); proc.Run(ctx) }()
	go func() { defer workers.Done(); sla.Run(ctx) }()
	go func() { defer workers.Done(); notifier.Run(ctx) }()
	if osvJob != nil {
		workers.Add(1)
		go func() { defer workers.Done(); osvJob.Run(ctx) }()
	}

	authn, err := newAuthenticator(ctx, cfg, st, logger)
	if err != nil {
		return err
	}
	// Changes people make (assignment, requests, decisions) go through one
	// service, which writes decisions back to the tools that keep them.
	svc := &app.Service{Store: st, Sources: sources, OnChange: func() { sla.Wake(); notifier.Wake() }, Now: time.Now}
	ui, err := web.New(web.Options{Store: st, Inventory: inv, Version: version, Logger: logger,
		App: svc, Sources: sources, PublicURL: cfg.PublicURL,
		EnvWebhookToken: cfg.WebhookToken, EnvGiteaSecret: cfg.GiteaWebhookSecret,
		Actions: st, AuthEnabled: true, SSO: authn.SSO(), LocalAdmin: authn.Local(), Impact: st,
		Notifications: notifier, Runtime: runtimeSummary(cfg, notifier, enabled)})
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr: cfg.Addr,
		Handler: server.New(server.Options{
			DB:            st,
			Inbox:         st,
			Sources:       sources,
			Findings:      st,
			App:           svc,
			Requests:      st,
			Inventory:     inv,
			WebhookToken:  cfg.WebhookToken,
			GiteaSecret:   cfg.GiteaWebhookSecret,
			Secrets:       store.WebhookSecrets{Store: st, EnvToken: cfg.WebhookToken, EnvGitea: cfg.GiteaWebhookSecret}.Current,
			Auth:          authn,
			Impact:        st,
			Snapshots:     st,
			Version:       version,
			UI:            ui,
			PublicLanding: true,
			OnInbox:       proc.Wake,
			Logger:        logger,
		}),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("patchline listening", "addr", cfg.Addr, "version", version)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}

	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	err = srv.Shutdown(shutdownCtx)
	workers.Wait()
	return err
}

// notifiers returns one notifier per sink the plugins add, or the console
// when there is none.
func notifiers(cfg config.Config, st *store.Store, inv *inventory.Inventory, sources *source.Registry, sinks []plugin.Sink, logger *slog.Logger) notify.Group {
	newNotifier := func(sink notify.Sink, r config.NotifyRoute) *notify.Notifier {
		if r.MinSeverity == "" {
			r.MinSeverity = cfg.NotifyMinSeverity
		}
		logger.Info("notifications", "sink", sink.Name(), "min_severity", r.MinSeverity,
			"services", r.Services, "environments", r.Environments)
		return &notify.Notifier{
			Store:          st,
			Sink:           sink,
			Inventory:      inv,
			Logger:         logger,
			DefaultChannel: cfg.SlackDefaultChannel,
			Route:          notify.Route{MinSeverity: r.MinSeverity, Services: r.Services, Environments: r.Environments},
			PublicURL:      cfg.PublicURL,
			Sources:        sources,
			Lang:           i18n.Lang(cfg.NotifyLang),
		}
	}
	var g notify.Group
	for _, s := range sinks {
		g = append(g, newNotifier(s.Sink, s.Route))
	}
	if len(g) == 0 {
		logger.Info("no notification plugin (slack, webhook) enabled: notifications are printed to stdout")
		g = append(g, newNotifier(console.New(os.Stdout), config.NotifyRoute{}))
	}
	return g
}

// runtimeSummary is what the settings page shows of the notification and
// detection settings. URLs are reduced to scheme and host.
func runtimeSummary(cfg config.Config, g notify.Group, enabled []plugin.Plugin) *web.Runtime {
	names := plugin.Names(enabled)
	return &web.Runtime{Sinks: g.Sinks(), NotifyLang: cfg.NotifyLang, SelfScan: cfg.SelfScan,
		OSVEcosystems: cfg.OSVEcosystems, OSVRefresh: cfg.OSVRefresh, Trivy: hostOf(cfg.TrivyURL),
		KEV: slices.Contains(names, "kev"), Plugins: names,
		DependencyTrack: slices.Contains(names, "dependencytrack") && cfg.DependencyTrackEnabled()}
}

// reachable reports whether an HTTP server answers at raw within a second.
func reachable(ctx context.Context, raw string) bool {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(raw, "/")+"/healthz", nil)
	if err != nil {
		return false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return true
}

// newAuthenticator sets up sign-in: the local admin (created with a
// one-time password on first start) and, when configured, OIDC.

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func newAuthenticator(ctx context.Context, cfg config.Config, st *store.Store, logger *slog.Logger) (*auth.Authenticator, error) {
	policy, err := auth.LoadPolicy(cfg.AccessPolicyPath)
	if err != nil {
		return nil, err
	}
	opts := auth.Options{LocalAdmin: cfg.LocalAdmin, AllowAnonymous: cfg.AllowAnonymous, PublicURL: cfg.PublicURL, SessionTTL: cfg.SessionTTL,
		TrustedProxies: cfg.TrustedProxies}
	if cfg.OIDCEnabled() {
		opts.OIDC = &auth.Config{Issuer: cfg.OIDCIssuer, ClientID: cfg.OIDCClientID, ClientSecret: cfg.OIDCClientSecret,
			Scopes: cfg.OIDCScopes, GroupsClaims: cfg.OIDCGroupsClaims}
	}
	if cfg.LocalAdmin {
		b, err := auth.EnsureAdmin(ctx, st, cfg.AdminPassword)
		if err != nil {
			return nil, err
		}
		switch {
		case b.Password == "":
		case b.Generated:
			// Shown once: only its hash is kept. It works for one sign-in,
			// which must choose a new password.
			logger.Warn("local admin: sign in as admin with this one-time password and choose a new one (not shown again; lost: reset-admin-password)",
				"password", b.Password, "replaced_admin_admin", b.Rotated)
		default:
			logger.Warn("local admin: sign in as admin with PATCHLINE_ADMIN_PASSWORD and choose a new one", "replaced_admin_admin", b.Rotated)
		}
		if acct, err := st.GetLocalAccount(ctx, auth.AdminUser); err == nil && acct.MustChange && b.Password == "" {
			logger.Warn("local admin has not chosen a password yet: sign in with the one-time password before exposing Patchline (lost: reset-admin-password)")
		}
	}
	a, err := auth.New(ctx, opts, policy, st, logger)
	if err != nil {
		return nil, err
	}
	summary := policy.Summary()
	if cfg.LocalAdmin {
		summary = "admin (local): all permissions; " + summary
	}
	logger.Info("sign-in", "trusted_proxies", cfg.TrustedProxies, "local_admin", cfg.LocalAdmin, "oidc_issuer", cfg.OIDCIssuer, "anonymous_read", cfg.AllowAnonymous,
		"access_policy", cfg.AccessPolicyPath, "policy", summary)
	if cfg.AllowAnonymous {
		logger.Warn("PATCHLINE_ALLOW_ANONYMOUS=true: anyone who can reach Patchline can read findings")
	}
	if cfg.PublicURL == "" && len(cfg.TrustedProxies) == 0 {
		logger.Warn("PATCHLINE_PUBLIC_URL not set: session cookies are Secure only on direct TLS; behind a proxy that terminates TLS, set it to the https URL (or set PATCHLINE_TRUSTED_PROXIES so X-Forwarded-Proto counts)")
	}
	return a, nil
}

// resetAdminPassword gives the local admin a new one-time password (to be
// changed at the next sign-in) and ends its sessions. It is the way back in
// when the password is lost: it needs access to the database.
func resetAdminPassword(cfg config.Config) error {
	ctx := context.Background()
	db, err := store.Open(ctx, cfg.DatabasePath)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := store.Migrate(ctx, db); err != nil {
		return err
	}
	password := cfg.AdminPassword
	if password == "" {
		password = auth.GeneratePassword()
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	if err := store.New(db).SetLocalPassword(ctx, auth.AdminUser, hash, true, store.Actor{Subject: "cli", Name: "reset-admin-password"}, ""); err != nil {
		return err
	}
	if cfg.AdminPassword != "" {
		fmt.Println("The local admin password is now PATCHLINE_ADMIN_PASSWORD. Sign in as admin and choose a new one.")
		return nil
	}
	fmt.Printf("The local admin's one-time password is %s\nSign in as admin with it and choose a new one.\n", password)
	return nil
}

func healthcheck(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("parse PATCHLINE_ADDR: %w", err)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz returned %s", resp.Status)
	}
	return nil
}

func newLogger(cfg config.Config) *slog.Logger {
	opts := &slog.HandlerOptions{Level: cfg.LogLevel}
	if cfg.LogFormat == "json" {
		return slog.New(slog.NewJSONHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stdout, opts))
}
