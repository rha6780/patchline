# Configuration

English | [한국어](configuration.ko.md)

Patchline is configured with environment variables. Services, owners and channels live in the [inventory](../examples/inventory/services.yaml); due dates in the [policy](../examples/policy/policy.yaml).

## Web UI

Open `http://localhost:8080/` (`:18080` in the demo). Every page and API call needs a sign-in. On first start, sign in as `admin` with the one-time password from the log and choose a new password. With OIDC, people sign in with single sign-on and their groups decide what they can do; see [Sign-in and permissions](access-control.md).

The header switches between English and Korean and between system, light and dark themes. The choice is kept in a cookie; without one, the language follows the browser.

| Page | Path |
|---|---|
| Overview: open findings, service × severity, needs attention, recently resolved, MTTR | `/` |
| Findings with quick filters (open, overdue, due within 7 days, open critical, awaiting verification) and filters by service, environment, state and severity | `/findings` |
| Finding: facts, fix pull requests, evidence timeline | `/findings/{id}` |
| Service: owners, repositories, projects with their branch and commit, findings per environment (highlights fixed-on-`main`-but-open-in-`prod`), filtered by search, severity, environment, branch and repository | `/services/{name}` |
| Integrations: projects (SBOM uploads, and Dependency-Track when connected) with last SBOM and commit and where their new findings are notified (Slack channel, webhook, stdout, or why a sink sends nothing), inventory projects without one, processing and notification failures | `/integrations` |
| Components: where packages are used, and what a vulnerability affects | `/components`, `/vulnerabilities/{id}` |
| Approvals: pending risk acceptances and due date extensions, recent decisions (`exceptions.request` or `exceptions.approve`) | `/approvals` |
| Settings: webhook token and secret rotation and a read-only summary of the notification and detection settings (`settings.webhooks`), API tokens (`tokens.manage`), audit log (`audit.read`) | `/settings` |
| Integrations guide: where findings come from (built-in detection; Dependency-Track optional; OpenCVE planned), how to connect the tools, and links to the guides in `docs/integrations` | `/docs/integrations` |

Every page has a footer with links to the integrations guide, this documentation, the upstream tools and the project.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/healthz` | Liveness |
| `GET` | `/readyz` | Readiness (database) |
| `POST` | `/webhooks/dependency-track` | Dependency-Track outbound webhook (`?token=` or `Authorization: Bearer`) |
| `POST` | `/webhooks/gitea` | Gitea / Forgejo / GitHub `pull_request` webhook (HMAC signature, or the token) |
| `POST` | `/ingest/sbom` | CycloneDX (JSON or XML) or SPDX (JSON) SBOM upload for built-in detection ([guide](integrations/native-detection.md)). Authenticated with the webhook token or an API token with `sbom.upload` |
| `GET` | `/api/v1/findings` | Findings with owners and assignee. Filters: `q` (vulnerability id or alias, component, title), `service`, `environment`, `branch` (of the latest SBOM that reports it: `main`, `v1.4.0`), `repository`, `severity` (effective), `state`, `assignee`, `open=1`, `limit` |
| `GET` | `/api/v1/findings/{id}/events` | A finding's timeline |
| `GET` | `/api/v1/findings/{id}/pull-requests` | Pull requests linked to a finding |
| `GET` | `/api/v1/findings/{id}/refs` | How each tool names a finding (project, component, vulnerability ids there), with its page in that tool when known |
| `GET` | `/api/v1/components` | Where packages are used in the stored SBOMs. `q`, `ecosystem`, `version` (e.g. `<2.17.0`), `limit` |
| `GET` | `/api/v1/vulnerabilities/{id}` | What a CVE or GHSA affects: affected snapshots, fixed versions, findings from every source |
| `GET` | `/api/v1/vex` | CycloneDX 1.5 VEX of a project version (`project`, `version`, `download=1` for a file) |
| `PUT` | `/api/v1/findings/{id}/assignee` | Set or clear the assignee (`findings.assign`) |
| `GET`, `POST` | `/api/v1/findings/{id}/requests` | A finding's exception requests; request one (`exceptions.request`) |
| `POST` | `/api/v1/requests/{id}/cancel` | Withdraw your own pending request |
| `GET` | `/api/v1/openapi.yaml` | OpenAPI 3.1 description of the API, with every field |
| `GET` | `/login` | Sign-in page (local admin, single sign-on) |
| `POST` | `/auth/local`, `/account/password` | Local admin sign-in and password change |
| `GET` | `/auth/login`, `/auth/callback`; `POST /auth/logout` | OIDC sign-in, when configured; sign-out |

`/api/v1/*` needs a session or an [API token](access-control.md#api-tokens) with `findings.read` and answers `401` otherwise (unless `PATCHLINE_ALLOW_ANONYMOUS=true`). Errors are `{"error": "..."}`. Fields may be added within `v1`; clients should ignore the ones they do not know. The OpenAPI file is also in the repository at [`internal/api/openapi.yaml`](../internal/api/openapi.yaml), for generating clients.

## Configuration

| Variable | Default | |
|---|---|---|
| `PATCHLINE_ADDR` | `:8080` | Listen address |
| `PATCHLINE_DB_PATH` | `data/patchline.db` | SQLite file |
| `PATCHLINE_INVENTORY_PATH` | — | Inventory YAML file or directory ([example](../examples/inventory/services.yaml)) |
| `PATCHLINE_WEBHOOK_TOKEN` | — | Shared secret for SBOM uploads and webhooks. Unset = no authentication (development only) |
| `PATCHLINE_GITEA_WEBHOOK_SECRET` | — | Secret of the pull request webhook. Unset = use `PATCHLINE_WEBHOOK_TOKEN` |
| `PATCHLINE_POLICY_PATH` | — | Remediation policy YAML ([example](../examples/policy/policy.yaml)). Unset = built-in defaults |
| `PATCHLINE_KEV_URL` | CISA feed | CISA KEV catalog URL, refreshed daily; `off` disables |
| `PATCHLINE_SLACK_BOT_TOKEN` | — | Slack bot token (`chat:write`, `chat:write.public`). Without it and a webhook, messages are printed to stdout |
| `PATCHLINE_SLACK_DEFAULT_CHANNEL` | — | Channel for services without `slack_channel` and unregistered projects |
| `PATCHLINE_SLACK_MIN_SEVERITY`, `PATCHLINE_SLACK_SERVICES`, `PATCHLINE_SLACK_ENVIRONMENTS` | — | Limit Slack to a severity, services or environments (comma-separated) |
| `PATCHLINE_NOTIFY_WEBHOOK_URL` | — | POST JSON for each finding and change ([Webhook notifications](integrations/webhook-notifications.md)) |
| `PATCHLINE_NOTIFY_WEBHOOK_SECRET` | — | HMAC-SHA256 key for `X-Patchline-Signature-256` |
| `PATCHLINE_NOTIFY_WEBHOOK_MIN_SEVERITY`, `_SERVICES`, `_ENVIRONMENTS` | — | Same filters for the webhook |
| `PATCHLINE_NOTIFY_MIN_SEVERITY` | `medium` | Lowest severity that is posted, for sinks without their own |
| `PATCHLINE_NOTIFY_LANG` | `en` | Language of messages (Slack, webhook `text`, console): `en` or `ko` |
| `PATCHLINE_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `PATCHLINE_LOG_FORMAT` | `text` | `text` or `json` |
| `PATCHLINE_SHUTDOWN_TIMEOUT` | `10s` | Graceful shutdown limit |
| `PATCHLINE_OSV_ECOSYSTEMS` | `Maven,npm,PyPI,Go` | OSV ecosystems for built-in detection (also `crates.io`, `NuGet`, `RubyGems`, `Packagist`). `off` only stores SBOMs |
| `PATCHLINE_OSV_URL` | OSV exports | Where the OSV exports are served, for an internal mirror |
| `PATCHLINE_OSV_REFRESH` | `30m` | How often OSV changes are fetched |
| `PATCHLINE_TRIVY_URL` | `http://localhost:4954` | Trivy server, the second built-in detection engine next to OSV: OS packages (deb, rpm, apk). The default is where `trivy server` listens; `off` (or empty) turns Trivy off. Until a server answers, uploads with OS packages are retried |
| `PATCHLINE_TRIVY_TOKEN` | — | The Trivy server's `--token` |
| `PATCHLINE_TRIVY_SCOPE` | `os` | `all` also sends language packages (merged with the OSV matches) |
| `PATCHLINE_PLUGINS` | configured ones | Integrations to turn on, comma-separated (`dependencytrack`, `gitea`, `kev`, `slack`, `webhook`); `none` turns all off. See [Plugins](#plugins) |
| `PATCHLINE_SELF_SCAN` | `true` | Check Patchline's own build (its Go modules and Go standard library) for vulnerabilities; see [Patchline's own vulnerabilities](#patchlines-own-vulnerabilities). `false` turns it off |
| `PATCHLINE_PUBLIC_URL` | — | Where users reach Patchline; required with OIDC (redirect URI `/auth/callback`). `https://` makes the session cookie Secure |
| `PATCHLINE_LOCAL_ADMIN` | `true` | Built-in `admin` account (starts with a one-time password printed in the log, password change forced). `false` needs OIDC |
| `PATCHLINE_ADMIN_PASSWORD` | — | The admin's one-time password when the account is created or reset, instead of a random one |
| `PATCHLINE_ALLOW_ANONYMOUS` | `false` | Let requests without a session read; only behind an authenticating proxy |
| `PATCHLINE_TRUSTED_PROXIES` | — | Reverse proxies in front of Patchline (addresses or CIDRs, comma-separated). Their `X-Forwarded-For` tells sign-in attempts from different clients apart, and their `X-Forwarded-Proto: https` makes the session cookie Secure; both headers are ignored from anyone else |
| `PATCHLINE_OIDC_ISSUER` | — | OIDC issuer URL. Unset = local admin only |
| `PATCHLINE_OIDC_CLIENT_ID` | — | OIDC client id |
| `PATCHLINE_OIDC_CLIENT_SECRET` | — | OIDC client secret |
| `PATCHLINE_OIDC_SCOPES` | `profile,email` | Scopes besides `openid` |
| `PATCHLINE_OIDC_GROUPS_CLAIM` | `groups` | ID token claim(s) read as groups, comma-separated; dotted names for nested claims (`realm_access.roles`) |
| `PATCHLINE_SESSION_TTL` | `12h` | How long a sign-in lasts |
| `PATCHLINE_ACCESS_POLICY_PATH` | — | Groups → permissions ([example](../examples/access/access-policy.yaml)). Unset = everyone who signs in can read |

### Plugins

Built-in detection is the core: SBOM uploads matched against the OSV mirror and a Trivy server, both on by default. Every other tool attaches as a plugin:

| Plugin | Adds | Configured when set |
|---|---|---|
| `dependencytrack` | `/webhooks/dependency-track`, findings from its API, decisions written back, links | `PATCHLINE_DT_URL`, `PATCHLINE_DT_API_KEY` or `PATCHLINE_DT_UI_URL` |
| `gitea` | `/webhooks/gitea`: Gitea / Forgejo / GitHub pull requests linked to findings ([Git webhooks](integrations/git-webhooks.md)) | Always (it falls back to the webhook token) |
| `kev` | CISA KEV catalog for the policy's KEV escalation ([KEV and EPSS](integrations/kev-epss.md)) | `PATCHLINE_KEV_URL`, which defaults to CISA's feed (`off` turns it off) |
| `slack` | Slack messages | `PATCHLINE_SLACK_BOT_TOKEN` |
| `webhook` | Outgoing webhook notifications | `PATCHLINE_NOTIFY_WEBHOOK_URL` |

Without `PATCHLINE_PLUGINS`, a plugin is on when its own settings are set, as before. With it, exactly the listed plugins are on (and a listed plugin missing a required setting stops the start). The start log lists the plugins that are on and those in the build, as does **Settings**. A plugin that is off adds nothing: for example, `/webhooks/dependency-track` answers 404 without `dependencytrack`. Since `gitea` and `kev` are on by default, a `PATCHLINE_PLUGINS` list must name them to keep pull request tracking and KEV escalation.

Plugins are linked into the binary; a build can leave one out with a `no_<name>` tag, such as `go build -tags no_dependencytrack ./cmd/patchline`. A new integration registers itself with `plugin.Register` in its package (see `internal/plugin`) and implements the [source ports](design/source-ports.md) or a notification sink.

### Patchline's own vulnerabilities

On every start, Patchline builds an SBOM of its own binary (the Go modules it was built from and the Go standard library) and matches it like any upload. Vulnerabilities in it become findings of the project `patchline` (environment `default`) and are notified like any other finding. Patchline adds itself to the inventory as the service `patchline` (repository `rha6780/patchline`, exposure `internal`, no owners), so its findings belong to a registered service and go to `PATCHLINE_SLACK_DEFAULT_CHANNEL`, the webhook or stdout. To set owners or a channel, list the project `patchline` under a service of your own; then nothing is added. Advisories published later are picked up when the OSV data changes, and upgrading Patchline resolves the findings that the new build fixes. A finding's fixed version is the module version a Patchline release needs to include.

This needs `Go` in `PATCHLINE_OSV_ECOSYSTEMS`, which is the default. Set `PATCHLINE_SELF_SCAN=false` to turn it off.

### Dependency-Track (optional)

Only needed when [Dependency-Track](integrations/dependency-track.md) is connected as a second source.

| Variable | Default | |
|---|---|---|
| `PATCHLINE_DT_URL` | — | Dependency-Track API server URL |
| `PATCHLINE_DT_API_KEY` | — | API key with `VIEW_PORTFOLIO`, `VIEW_VULNERABILITY` (and `VULNERABILITY_ANALYSIS` to write decisions back) |
| `PATCHLINE_DT_UI_URL` | — | Dependency-Track UI URL for links in messages, finding pages and `/api/v1/findings/{id}/refs` |
| `PATCHLINE_DT_RECONCILE_DELAY` | `2m` | Wait after `BOM_PROCESSED` before comparing findings |
