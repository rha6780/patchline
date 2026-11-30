# Contributing to Patchline

English | [한국어](CONTRIBUTING.ko.md)

Thanks for your interest in Patchline. Bug reports, documentation fixes and pull requests are all welcome.

## Before you start

- **Bugs**: open an issue with what you did, what you expected and what happened. Include the Patchline version (`git describe`), the versions of the tools involved (Trivy, Dependency-Track) and the relevant log lines (`PATCHLINE_LOG_LEVEL=debug`). Remove tokens, hostnames and other internal details.
- **Features and larger changes**: open an issue first, so the approach can be agreed on before you spend time on code. Check the [scope](docs/how-it-works.md#out-of-scope) too.
- **Security issues**: do not open a public issue. Report them privately through **Security → Report a vulnerability** on GitHub.

## Development setup

You need Go (the version in [`go.mod`](go.mod)) and, for the demo, Docker (8 GB of memory with the optional Dependency-Track).

```sh
git clone https://github.com/rha6780/patchline.git
cd patchline
make build && ./bin/patchline    # :8080, no setup needed
make test
```

To include the React findings list in a local binary, run these commands with Node.js 22 and Yarn Classic before `make build`. Docker and CI build the assets automatically.

```sh
yarn --cwd frontend install --frozen-lockfile
yarn --cwd frontend build
```

For an end-to-end run, use the [compose demo](deploy/compose/README.md) (`make demo-up && make demo-seed`; `PROFILE=dependency-track` and `make demo-seed-dt` add Dependency-Track).

| Command | |
|---|---|
| `make build` | Build `bin/patchline` |
| `make run` | Build and run |
| `make test` | `go test ./...` |
| `make vet` | `go vet ./...` |
| `make lint` | `golangci-lint run` ([`.golangci.yml`](.golangci.yml); in Docker when it is not installed) |
| `make fmt` | `gofmt -w .` |
| `make docker` | Build the container image |
| `make demo-up` / `demo-seed` / `demo-seed-dt` / `demo-down` / `demo-logs` | Compose demo |

### Pre-commit hooks

[`.pre-commit-config.yaml`](.pre-commit-config.yaml) runs gofmt, `go vet`, golangci-lint and `go test` before each commit (only when Go files change), plus whitespace and YAML checks. Install [pre-commit](https://pre-commit.com) and, once per clone:

```sh
pre-commit install
pre-commit run --all-files   # check everything now
```

The Go hooks use your `go` and `golangci-lint`, or the same versions in Docker when they are not installed ([`scripts/check.sh`](scripts/check.sh)).

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Keep each pull request to one change. Add or update tests for behavior changes.
3. Run the same checks as CI before pushing:

   ```sh
   gofmt -l .            # must print nothing
   go vet ./...
   make lint
   go test -race ./...
   ```

4. Write commit messages in the [Conventional Commits](https://www.conventionalcommits.org/) style used in the history: `feat:`, `fix:`, `docs:`, `chore:`, `refactor:`, `test:`, with a short imperative summary.
5. Describe what changed and why in the pull request, and link the issue.

### Documentation and translations

Documentation and UI text are kept in English and Korean.

- When you change a document, update both `*.md` and `*.ko.md`. If you can only write one language, say so in the pull request and it will be translated in review.
- UI and Slack text lives in [`internal/i18n/catalog.go`](internal/i18n/catalog.go); add every new key in both languages.
- Configuration changes go into [docs/configuration.md](docs/configuration.md); behavior changes into [docs/how-it-works.md](docs/how-it-works.md) or the [integration guides](docs/README.md).

## Project layout

```
patchline/
├── cmd/patchline/          # main entrypoint
├── internal/
│   ├── app/                # changes people make: assign, request, decide (+ write-back to tools that keep decisions)
│   ├── api/                # JSON API /api/v1 with its own response types and openapi.yaml
│   ├── server/             # HTTP root: health, webhooks, SBOM ingest; mounts api, web and auth
│   ├── web/                # server-rendered pages + embedded CSS; calls app for changes
│   ├── auth/               # OIDC and local sign-in, sessions, API tokens, access policy
│   ├── config/             # environment variables
│   ├── finding/            # model, state transitions, event log
│   ├── intake/             # inbox processor: webhook deliveries and SBOMs → findings
│   ├── detect/             # detection engine interface; combines engines
│   ├── impact/             # component search, what a vulnerability affects
│   ├── sbom/, purl/, vex/  # SBOM parsing, package URLs, CycloneDX VEX
│   ├── source/             # ports and registry for tools; adapters: dependencytrack, gitea, kev, osv, trivy
│   ├── notify/             # notifier per sink: one message per finding, updates, thread; routes
│   ├── sink/               # outputs: slack, webhook, console
│   ├── policy/             # severity + SLA rules
│   ├── inventory/          # Git-managed service inventory
│   ├── job/                # scheduled jobs: SLA evaluation, reminders, KEV and OSV refresh
│   ├── store/              # persistence + migrations
│   ├── i18n/               # English and Korean text
│   └── version/            # best-effort cross-ecosystem version comparison
├── examples/               # sample inventory, policy, access policy, SBOM
├── deploy/compose/         # docker compose demo
├── deploy/self-hosted/     # docker compose for on-premises / local use
└── docs/                   # how it works, configuration, integration guides
```

Dependencies point inwards: `server`, `web` and `api` handle HTTP and call `app`, `impact` and the `store`; `app` holds the rules for changes, so the pages and the API cannot drift apart. Adapters for other systems live in `source/` (inputs) and `sink/` (notifications); a new chat or ticket system is a new `notify.Sink`. A new vulnerability tool is a package under `source/` implementing the ports it can (`Receiver`, `Reporter`, `Advisories`, `DecisionWriter`, `Linker`; see [the design](docs/design/source-ports.md)), registered in `main`. Outside `source/` and `main`, nothing imports an adapter.

### Tech stack

| Area | Choice |
|---|---|
| Language | Go |
| HTTP | `net/http` (Go 1.22+ routing) |
| UI | `html/template`, server-rendered, no JavaScript |
| Database | SQLite (`ncruces/go-sqlite3`, pure Go, no cgo), migrations with `goose` |
| Configuration | environment variables, inventory in YAML (`go.yaml.in/yaml/v3`) |
| Background work | in-process workers: inbox processor and notifier (no queue or Redis) |
| Integrations | small standard-library HTTP clients for the OSV exports, the Trivy server, the Slack Web API and Dependency-Track |
| Versions | built-in best-effort comparison across Maven, npm, PyPI and Go styles |
| Logging | `log/slog` |
| Container | distroless, non-root |

New dependencies need a good reason; the standard library is preferred. Database changes go in a new migration under `internal/store/migrations/`; never edit an existing one.

## License

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE), the same license as the project.
