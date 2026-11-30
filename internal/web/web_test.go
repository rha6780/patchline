package web

import (
	"context"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rha6780/patchline/internal/auth"
	"github.com/rha6780/patchline/internal/finding"
	"github.com/rha6780/patchline/internal/inventory"
	"github.com/rha6780/patchline/internal/notify"
	"github.com/rha6780/patchline/internal/server"
	"github.com/rha6780/patchline/internal/source"
	"github.com/rha6780/patchline/internal/source/dependencytrack"
	"github.com/rha6780/patchline/internal/store"
)

func setup(t *testing.T) (*UI, *store.Store) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	st := store.New(db)

	path := filepath.Join(t.TempDir(), "inv.yaml")
	doc := "services:\n  - name: storefront\n    owners: [alice@example.com]\n    slack_channel: '#sf'\n    exposure: internet\n" +
		"    repositories: [{repo: acme/storefront-api}, {repo: acme/never-scanned}]\n"
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	u, err := New(Options{Store: st, Inventory: inv, Version: "test",
		Sources: source.NewRegistry(&dependencytrack.Adapter{UIURL: "http://dt.local"}),
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return time.Now() }})
	if err != nil {
		t.Fatal(err)
	}

	obs := func(env, sev string) finding.Observation {
		return finding.Observation{Service: "storefront", Registered: true, Repository: "acme/storefront-api", Environment: env,
			ComponentRef: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", ComponentName: "org.apache.logging.log4j/log4j-core",
			ComponentVersion: "2.14.1", VulnID: "CVE-2021-44228", Aliases: []string{"GHSA-jfh8-c2jp-5v3q"}, Severity: sev,
			Title: "Log4Shell <b>", DTProjectUUID: "p-" + env}
	}
	mainID, _, _ := st.UpsertFinding(ctx, obs("main", finding.SeverityCritical), map[string]any{})
	_, _, _ = st.UpsertFinding(ctx, obs("prod", finding.SeverityCritical), map[string]any{})
	_, _ = st.LinkPullRequest(ctx, store.PullRequestLink{FindingID: mainID, Repository: "acme/storefront-api", Number: 12,
		URL: "https://git/pulls/12", Title: "Update log4j", Package: "log4j-core", FromVersion: "2.14.1", ToVersion: "2.17.1",
		Verdict: store.VerdictFixes, VerdictDetail: "outside < 2.15.0"})
	_, _ = st.ClosePullRequest(ctx, "acme/storefront-api", 12, true, "3f2a9c1e0b7d4a6f")
	_, _ = st.ResolveMissing(ctx, "p-main", nil, map[string]any{"commit": "3f2a9c1e0b7d4a6f"})

	stray := obs("default", finding.SeverityLow)
	stray.Service, stray.Registered, stray.Repository = "stray-app", false, ""
	_, _, _ = st.UpsertFinding(ctx, stray, nil)
	_ = st.TouchSourceProject(ctx, store.SourceProject{Source: "dependencytrack", ProjectID: "p-main", Name: "storefront-api",
		Version: "main", Service: "storefront", Registered: true, Commit: "3f2a9c1e0b7d4a6f", Ref: "refs/heads/main"}, true)
	return u, st
}

func get(t *testing.T, h http.Handler, path string) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec.Code, rec.Body.String()
}

func TestPages(t *testing.T) {
	u, _ := setup(t)
	tests := []struct {
		path string
		want []string
	}{
		{"/", []string{"Services", "storefront", "stray-app", "not in inventory", "CVE-2021-44228", "/services/storefront"}},
		{"/findings?open=1", []string{"CVE-2021-44228", "prod", "unregistered"}},
		{"/findings?severity=critical&state=resolved", []string{"main", "Resolved"}},
		{"/findings/1", []string{"Log4Shell &lt;b&gt;", "Timeline", "Detected by Dependency-Track", "Fix PR merged",
			"acme/storefront-api#12", "leaves the affected range", "no longer reported for the latest BOM",
			"http://dt.local/projects/p-main/findings", "alice@example.com"}},
		{"/services/storefront", []string{"Findings by environment", "<th>main<div class=\"meta branch\">main</div></th>", "<th>prod</th>", "class=\"gap\"",
			"fixed in one environment but still open in another", "acme/never-scanned"}},
		{"/services/stray-app", []string{"not mapped to a service"}},
		{"/integrations", []string{"storefront-api", "3f2a9c1e0b7d", "refs/heads/main", "never-scanned", "Inventory projects without a BOM"}},
		{"/integrations", []string{`href="/docs/integrations"`}},
		{"/docs/integrations", []string{"Integrations guide", "Dependency-Track", "OpenCVE", "Planned",
			"<code>NEW_VULNERABLE_DEPENDENCY</code>", "<code>PATCHLINE_DT_URL</code>", "https://docs.opencve.io/", "CISA KEV",
			"blob/main/docs/integrations/sbom-ci.md", "blob/main/docs/projects.md", "Registering projects and branches",
			"Built-in detection (OSV · Trivy)", "<code>PATCHLINE_TRIVY_URL</code>", "Optional"}},
		{"/static/style.css", []string{"--crit"}},
	}
	for _, tc := range tests {
		code, body := get(t, u, tc.path)
		if code != http.StatusOK {
			t.Errorf("%s: status %d\n%s", tc.path, code, body)
			continue
		}
		for _, w := range tc.want {
			if !strings.Contains(body, w) {
				t.Errorf("%s: missing %q", tc.path, w)
			}
		}
	}
}

func TestFooter(t *testing.T) {
	u, _ := setup(t)
	for _, p := range []string{"/", "/findings", "/integrations", "/docs/integrations"} {
		_, body := get(t, u, p)
		// One slim row of links into the documentation on GitHub.
		for _, w := range []string{`<footer class="site">`, "https://github.com/rha6780/patchline/blob/main/docs/README.md",
			"https://github.com/rha6780/patchline/blob/main/docs/configuration.md", "https://github.com/rha6780/patchline/issues",
			"Not affiliated with OWASP"} {
			if !strings.Contains(body, w) {
				t.Errorf("%s footer: missing %q", p, w)
			}
		}
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/docs/integrations", nil)
	req.Header.Set("Accept-Language", "ko-KR")
	u.ServeHTTP(rec, req)
	for _, w := range []string{"연동 가이드", "예정", "docs/integrations/renovate.ko.md", "docs/README.ko.md", "OWASP 및 Dependency-Track 프로젝트와 무관"} {
		if !strings.Contains(rec.Body.String(), w) {
			t.Errorf("ko guide: missing %q", w)
		}
	}
}

func TestNotFound(t *testing.T) {
	u, _ := setup(t)
	for _, p := range []string{"/findings/999", "/findings/abc", "/services/nope", "/nope"} {
		if code, _ := get(t, u, p); code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", p, code)
		}
	}
}

func TestEmptyOverview(t *testing.T) {
	ctx := context.Background()
	db, _ := store.Open(ctx, filepath.Join(t.TempDir(), "p.db"))
	defer db.Close()
	_, _ = store.Migrate(ctx, db)
	u, err := New(Options{Store: store.New(db)})
	if err != nil {
		t.Fatal(err)
	}
	code, body := get(t, u, "/")
	if code != http.StatusOK || !strings.Contains(body, "Upload an SBOM from CI") {
		t.Fatalf("empty overview: %d", code)
	}
	if code, body := get(t, u, "/integrations"); code != http.StatusOK || !strings.Contains(body, "No project has reported yet") {
		t.Fatalf("empty integrations: %d %s", code, body)
	}
}

func TestRich(t *testing.T) {
	got := string(rich("merged https://git/pulls/12 (commit `3f2a9c` <x>)"))
	want := `merged <a href="https://git/pulls/12">https://git/pulls/12</a> (commit <code>3f2a9c</code> &lt;x&gt;)`
	if got != want {
		t.Errorf("rich:\n got %s\nwant %s", got, want)
	}
	if got := string(rich("`<script>`")); got != "<code>&lt;script&gt;</code>" {
		t.Errorf("code escaping: %s", got)
	}
}

func TestDueDisplay(t *testing.T) {
	ctx := context.Background()
	u, st := setup(t)
	prod, err := st.ListFindings(ctx, store.FindingFilter{Service: "storefront", Environment: "prod"})
	if err != nil || len(prod) != 1 {
		t.Fatalf("prod = %+v %v", prod, err)
	}
	past := time.Now().Add(-48 * time.Hour)
	if err := st.UpdateSLA(ctx, store.SLAUpdate{FindingID: prod[0].ID, KEV: true, EffectiveSeverity: "critical",
		Reasons: []string{"in CISA KEV"}, Due: &past}, prod[0]); err != nil {
		t.Fatal(err)
	}
	for path, wants := range map[string][]string{
		"/":                     {"1 overdue", "<details class=\"svc\" open>", "KEV", "overdue by 2 days"},
		"/findings?due=overdue": {"CVE-2021-44228", "overdue by"},
		"/findings?due=week":    {"CVE-2021-44228"},
		"/findings/" + strconv.FormatInt(prod[0].ID, 10): {"CISA KEV", "overdue by", "in CISA KEV", "Due date updated"},
	} {
		code, body := get(t, u, path)
		if code != 200 {
			t.Errorf("%s: %d", path, code)
		}
		for _, w := range wants {
			if !strings.Contains(body, w) {
				t.Errorf("%s: missing %q", path, w)
			}
		}
	}
}

func TestPreferences(t *testing.T) {
	u, _ := setup(t)

	// Language from Accept-Language.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept-Language", "ko-KR,ko;q=0.9,en;q=0.8")
	rec := httptest.NewRecorder()
	u.ServeHTTP(rec, req)
	body := rec.Body.String()
	for _, want := range []string{`<html lang="ko">`, "열린 Finding", "치명적", "동작 방식", "한국어"} {
		if !strings.Contains(body, want) {
			t.Errorf("ko via header: missing %q", want)
		}
	}

	// /prefs sets cookies and redirects back; unsafe "next" values go home.
	for next, want := range map[string]string{"/findings?open=1": "/findings?open=1", "//evil.example": "/", "https://evil.example": "/"} {
		rec = httptest.NewRecorder()
		u.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/prefs?lang=ko&theme=dark&next="+url.QueryEscape(next), nil))
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
			t.Errorf("next=%q: %d %q", next, rec.Code, rec.Header().Get("Location"))
		}
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 2 {
		t.Fatalf("cookies = %v", cookies)
	}

	// Cookies win over the header.
	req = httptest.NewRequest(http.MethodGet, "/findings/1", nil)
	req.Header.Set("Accept-Language", "en")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec = httptest.NewRecorder()
	u.ServeHTTP(rec, req)
	body = rec.Body.String()
	for _, want := range []string{`<html lang="ko" data-theme="dark">`, "타임라인", "Dependency-Track에서 탐지", "수정 PR 병합", "최신 BOM에서 더 이상 보고되지 않음", "✅ 해결"} {
		if !strings.Contains(body, want) {
			t.Errorf("ko via cookie: missing %q", want)
		}
	}

	// Invalid values are ignored.
	rec = httptest.NewRecorder()
	u.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/prefs?lang=xx&theme=neon", nil))
	if len(rec.Result().Cookies()) != 0 {
		t.Error("invalid preferences should not set cookies")
	}
}

func TestEveryPageInKorean(t *testing.T) {
	u, _ := setup(t)
	for _, p := range []string{"/", "/findings?open=1", "/findings/1", "/services/storefront", "/services/stray-app", "/integrations"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		req.AddCookie(&http.Cookie{Name: cookieLang, Value: "ko"})
		rec := httptest.NewRecorder()
		u.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Errorf("%s: %d", p, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "ui.") {
			t.Errorf("%s: untranslated key in output", p)
		}
	}
}

func TestFindingsFilters(t *testing.T) {
	u, _ := setup(t)
	_, body := get(t, u, "/findings?open=1&service=storefront&bogus=1")
	for _, want := range []string{
		`<a class="chip" href="/findings?open=1&amp;service=storefront" aria-current="true">Open</a>`,
		`href="/findings?due=overdue&amp;service=storefront"`,
		`name="assignee"`,
		`<option value="storefront" selected>storefront</option>`, // service select from facets
		`<option value="stray-app" >stray-app</option>`,           // other services listed
		`<option value="prod" >prod</option>`,                     // environments listed
		`href="/findings?open=1" title="Remove filter: Service"`,  // removing service keeps open
		`href="/findings?service=storefront" title="Remove filter: open only"`,
		"Active filters", "Clear all",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(body, "bogus=1&amp;") || strings.Contains(body, `title="Remove filter: bogus"`) {
		t.Error("unknown parameters must be dropped from filter links")
	}

	_, body = get(t, u, "/findings?due=overdue")
	if !strings.Contains(body, `href="/findings?due=overdue" aria-current="true"`) {
		t.Error("overdue preset should be active")
	}
	_, body = get(t, u, "/findings")
	if !strings.Contains(body, `href="/findings" aria-current="true"`) || strings.Contains(body, "Active filters") {
		t.Error("all preset active, no active filters")
	}
}

func TestPrefsLinksKeepThePage(t *testing.T) {
	u, _ := setup(t)
	_, body := get(t, u, "/findings?open=1&service=storefront")
	if !strings.Contains(body, `/prefs?lang=ko&next=%2ffindings%3fopen%3d1%26service%3dstorefront`) {
		i := strings.Index(body, "/prefs?lang=ko")
		t.Fatalf("language link: %s", body[i:i+90])
	}
}

func TestSignInLink(t *testing.T) {
	_, st := setup(t)
	u, err := New(Options{Store: st, Actions: st, AuthEnabled: true, LocalAdmin: true})
	if err != nil {
		t.Fatal(err)
	}
	// Reading without a session (PATCHLINE_ALLOW_ANONYMOUS): the header offers sign-in.
	anon := &auth.Principal{Perms: auth.Set{auth.FindingsRead: true}}
	if _, body := get(t, as(anon, u), "/findings"); !strings.Contains(body, `href="/login?next=%2ffindings"`) {
		t.Error("sign-in link missing for an anonymous reader")
	}
	if _, body := get(t, as(person("dev"), u), "/findings"); strings.Contains(body, `href="/login`) {
		t.Error("sign-in link shown to a signed-in user")
	}
}

func TestFindingSources(t *testing.T) {
	u, st := setup(t)
	ctx := context.Background()
	id, _, err := st.UpsertFinding(ctx, finding.Observation{Service: "storefront", Registered: true, Environment: "main",
		ComponentRef: "pkg:npm/lodash@4.17.15", ComponentName: "lodash", ComponentVersion: "4.17.15", VulnID: "CVE-2020-8203",
		Severity: finding.SeverityHigh, Source: finding.SourcePatchline, SourceProject: "storefront-api@main"},
		map[string]any{"source": finding.SourcePatchline, "osv_id": "GHSA-p6mc-m468-83gw"})
	if err != nil {
		t.Fatal(err)
	}
	_, body := get(t, u, "/findings/"+strconv.FormatInt(id, 10))
	for _, want := range []string{"Reported by", "Patchline (built-in)", "storefront-api@main", "Detected by Patchline (OSV, GHSA-p6mc-m468-83gw)"} {
		if !strings.Contains(body, want) {
			t.Errorf("finding page lacks %q", want)
		}
	}
	if _, body := get(t, u, "/integrations"); !strings.Contains(body, "Dependency-Track</td>") {
		t.Error("integrations page lacks the source column")
	}
}

func impactUI(t *testing.T) (*UI, *store.Store) {
	t.Helper()
	_, st := setup(t)
	ctx := context.Background()
	if err := st.TouchSourceProject(ctx, store.SourceProject{Source: finding.SourcePatchline, ProjectID: "storefront-api@main",
		Name: "storefront-api", Version: "main", Service: "storefront", Registered: true, Commit: "1f0e2d3c4b5a"}, true); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceComponents(ctx, finding.SourcePatchline, "storefront-api@main", []store.Component{
		{PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", Name: "org.apache.logging.log4j/log4j-core", Version: "2.14.1",
			Ecosystem: "Maven", Package: "org.apache.logging.log4j:log4j-core"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertOSV(ctx, []store.OSVRecord{{ID: "GHSA-jfh8-c2jp-5v3q", Ecosystem: "Maven", Modified: "2025-01-01T00:00:00Z",
		Aliases: []string{"CVE-2021-44228"}, Summary: "Remote code injection in Log4j", Severity: "critical",
		Affected: []store.OSVAffected{{Ecosystem: "Maven", Package: "org.apache.logging.log4j:log4j-core",
			Ranges: []store.OSVRange{{Introduced: "2.13.0", Fixed: "2.15.0"}}}}}}); err != nil {
		t.Fatal(err)
	}
	u, err := New(Options{Store: st, Impact: st, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return u, st
}

func TestComponentsPage(t *testing.T) {
	u, _ := impactUI(t)
	code, body := get(t, as(person("dev"), u), "/components?q=log4j&version=%3C+2.17.0")
	if code != 200 || !strings.Contains(body, "org.apache.logging.log4j:log4j-core") || !strings.Contains(body, "2.14.1") ||
		!strings.Contains(body, "storefront-api") || !strings.Contains(body, `href="/components"`) {
		t.Fatalf("search: %d", code)
	}
	if _, body := get(t, u, "/components?q=log4j&version=%3E%3D+2.15"); !strings.Contains(body, "No component matches") {
		t.Error("version filter did not exclude 2.14.1")
	}
	if _, body := get(t, u, "/components?q=log4j&version=%3C%3C"); !strings.Contains(body, "Version: use for example") {
		t.Error("bad constraint not reported")
	}
	rec := httptest.NewRecorder()
	u.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/components?q=cve-2021-44228", nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/vulnerabilities/CVE-2021-44228" {
		t.Fatalf("cve search: %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

func TestVulnerabilityPage(t *testing.T) {
	u, _ := impactUI(t)
	code, body := get(t, u, "/vulnerabilities/GHSA-jfh8-c2jp-5v3q")
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	for _, want := range []string{"CVE-2021-44228", "Remote code injection in Log4j", "&gt;= 2.13.0, &lt; 2.15.0", "2.15.0",
		"storefront", "osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q"} {
		if !strings.Contains(body, want) {
			t.Errorf("impact page lacks %q", want)
		}
	}
	// The finding from setup (Dependency-Track, same CVE) is listed.
	if !strings.Contains(body, "Findings from every source") || !strings.Contains(body, `href="/findings/`) {
		t.Error("findings section missing")
	}
	if _, body := get(t, u, "/findings/1"); !strings.Contains(body, `href="/vulnerabilities/CVE-2021-44228"`) {
		t.Error("finding page does not link to the impact page")
	}
	if _, body := get(t, u, "/vulnerabilities/CVE-2099-0001"); !strings.Contains(body, "Not in the OSV data") {
		t.Error("unknown id not explained")
	}
}

func TestServiceFilters(t *testing.T) {
	u, _ := setup(t)
	code, body := get(t, u, "/services/storefront")
	if code != 200 || !strings.Contains(body, "Projects and branches") || !strings.Contains(body, `name="branch"`) ||
		!strings.Contains(body, `<option value="main" >main</option>`) {
		t.Fatalf("service page: %d", code)
	}
	_, body = get(t, u, "/services/storefront?q=log4j&environment=prod&open=1")
	if !strings.Contains(body, "1 findings match") || strings.Contains(body, "<th>main") ||
		!strings.Contains(body, `href="/findings?environment=prod&amp;open=1&amp;q=log4j&amp;service=storefront"`) {
		t.Errorf("filtered service page")
	}
	if _, body := get(t, u, "/services/storefront?q=nothing-like-this"); !strings.Contains(body, "0 findings match") {
		t.Error("empty search")
	}
	if code, body := get(t, u, "/findings?q=CVE-2021-44228&branch=main"); code != 200 || !strings.Contains(body, `value="CVE-2021-44228"`) ||
		!strings.Contains(body, "Branch") {
		t.Errorf("findings search: %d", code)
	}
}

type destinations []notify.Destination

func (d destinations) Destinations(string, bool, string) []notify.Destination { return d }

func TestNotificationRouting(t *testing.T) {
	_, st := setup(t)
	ctx := context.Background()
	if err := st.TouchSourceProject(ctx, store.SourceProject{Source: finding.SourcePatchline, ProjectID: "patchline@",
		Name: "patchline", Service: "patchline"}, true); err != nil {
		t.Fatal(err)
	}
	rt := &Runtime{NotifyLang: "en", SelfScan: true, OSVEcosystems: []string{"Go"}, OSVRefresh: 30 * time.Minute, KEV: true,
		Sinks: []notify.SinkSummary{
			{Name: "slack", NeedsChannel: true, DefaultChannel: "#security", Route: notify.Route{MinSeverity: "medium"}},
			{Name: "webhook", Target: "https://hooks.example", Signs: true, Route: notify.Route{MinSeverity: "high", Environments: []string{"prod"}}},
		}}
	u, err := New(Options{Store: st, Actions: st, AuthEnabled: true, Runtime: rt, Notifications: destinations{
		{Sink: "slack", Channel: "#security", MinSeverity: "medium"},
		{Sink: "webhook", MinSeverity: "high", Skipped: notify.SkipRoute},
	}})
	if err != nil {
		t.Fatal(err)
	}
	_, body := get(t, as(person("dev"), u), "/integrations")
	for _, want := range []string{"Notifications</th>", "Patchline itself", "<code>#security</code>", "≥ medium", "Webhook · filtered out"} {
		if !strings.Contains(body, want) {
			t.Errorf("integrations page lacks %q", want)
		}
	}

	// The summary is for people who manage settings.
	if _, body := get(t, as(person("auditor", auth.AuditRead), u), "/settings"); strings.Contains(body, "Notifications and detection") {
		t.Error("settings summary shown without settings.webhooks")
	}
	_, body = get(t, as(person("admin", auth.SettingsWebhooks), u), "/settings")
	for _, want := range []string{"Notifications and detection", "default channel: <code>#security</code>", "<code>https://hooks.example</code>",
		"unsigned", "prod", "every 30m", "PATCHLINE_SELF_SCAN"} {
		if !strings.Contains(body, want) {
			t.Errorf("settings page lacks %q", want)
		}
	}
}

func TestPublicLandingKeepsServiceInventoryPrivate(t *testing.T) {
	ui, st := setup(t)
	ui.o.AuthEnabled = true

	for _, allowAnonymous := range []bool{false, true} {
		authn, err := auth.New(context.Background(), auth.Options{LocalAdmin: true, AllowAnonymous: allowAnonymous},
			auth.DefaultPolicy(), st, ui.o.Logger)
		if err != nil {
			t.Fatal(err)
		}
		handler := server.New(server.Options{Auth: authn, UI: ui, PublicLanding: true})
		code, body := get(t, handler, "/")
		if code != http.StatusOK || !strings.Contains(body, "Track vulnerabilities across your services") ||
			!strings.Contains(body, "href=\"/login?next=%2F\"") || strings.Contains(body, "storefront") ||
			strings.Contains(body, "CVE-2021-44228") {
			t.Fatalf("unexpected landing response with anonymous reads %t: %d", allowAnonymous, code)
		}
	}
	code, body := get(t, as(person("operator"), ui), "/")
	if code != http.StatusOK || !strings.Contains(body, "storefront") || strings.Contains(body, "landing-intro") {
		t.Fatalf("signed-in homepage did not show service inventory: %d", code)
	}
}

func TestComponentFindingLinkUsesExactPURL(t *testing.T) {
	u, st := impactUI(t)
	const purl = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
	for _, observation := range []finding.Observation{
		{Service: "storefront", Environment: "main", ComponentRef: purl, VulnID: "MATCHING-PACKAGE", Severity: finding.SeverityHigh},
		{Service: "storefront", Environment: "main", ComponentRef: purl + "-other", VulnID: "OTHER-PACKAGE", Severity: finding.SeverityHigh},
	} {
		if _, _, err := st.UpsertFinding(context.Background(), observation, nil); err != nil {
			t.Fatal(err)
		}
	}
	_, body := get(t, u, "/components?q=log4j")
	link := regexp.MustCompile(`href="(/findings\?[^"]+)"`).FindAllStringSubmatch(body, -1)
	for _, match := range link {
		target := html.UnescapeString(match[1])
		parsed, err := url.Parse(target)
		if err != nil {
			t.Fatal(err)
		}
		if parsed.Query().Get("component") != purl {
			continue
		}
		_, results := get(t, u, target)
		if !strings.Contains(results, "MATCHING-PACKAGE") || strings.Contains(results, "OTHER-PACKAGE") {
			t.Fatal("component link did not keep the version filter")
		}
		return
	}
	t.Fatal("component results have no version-specific findings link")
}

func TestFindingsPaginationPreservesScope(t *testing.T) {
	u, st := setup(t)
	for i := range findingsPageSize + 1 {
		obs := finding.Observation{Service: "paging-test", Environment: "test", ComponentRef: "pkg:npm/demo@1.0.0",
			VulnID: "PAGING-" + strconv.Itoa(i), Severity: finding.SeverityHigh}
		if _, _, err := st.UpsertFinding(context.Background(), obs, nil); err != nil {
			t.Fatal(err)
		}
	}
	_, first := get(t, u, "/findings?service=paging-test")
	_, last := get(t, u, "/findings?service=paging-test&page=2")
	if !strings.Contains(first, `rel="next" href="/findings?page=2&amp;service=paging-test"`) ||
		!strings.Contains(last, `rel="prev" href="/findings?service=paging-test"`) ||
		!strings.Contains(last, "Showing 101–101 of 101") {
		t.Fatal("pagination did not preserve the service or show the total")
	}
}
