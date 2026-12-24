# AGENTS.md

Warden is a dependency vulnerability monitor with a Go API (`api/`) and a
React/TypeScript SPA (`web/`) backed by PostgreSQL. Read [README](README.md),
[web/README](web/README.md), and [deploy](docs/deploy.md) before changing a
boundary.

Write code, comments, commits, PRs, and new docs in English.

## Glossary

- **Project:** a monitored repository or application with a collection mode
  (`push` or `pull`), ingest tokens, private package patterns, and alert rules.
- **Snapshot:** a point-in-time dependency inventory ingested from Trivy JSON
  or CycloneDX JSON, deduplicated by normalized content hash.
- **Advisory:** a normalized vulnerability record (canonical ID such as
  `CVE-*` with resolved aliases from OSV.dev, enriched with CISA KEV, EPSS,
  CVSS, and NVD).
- **Finding:** a project's exposure to an advisory on a dependency, with triage
  status (`open`, `accepted`, `not_applicable`, `fixed`) and an audit trail.
- **Source:** an external vulnerability feed (`osv`, `kev`, `epss`, `nvd`).
- **Alert channel / rule:** an encrypted Discord webhook target (AES-256-GCM)
  and its organization-default or per-project routing filters.

## Architecture

- `api/` (Go 1.26+, `net/http`, `pgx/v5`, `sqlc`, embedded `goose` migrations)
  holds the REST API, SBOM parsers, evaluator, pull collector, scheduler, and
  alert delivery logic. `web/` (React 19, Vite, TypeScript, Tailwind CSS v4,
  shadcn/ui) is the SPA dashboard.
- Keep HTTP routing and request validation in `api/internal/httpapi/`, data
  access in `api/internal/store/`, and domain logic in dedicated `api/internal/`
  packages (`alerts`, `auth`, `crypto`, `evaluator`, `ingest`, `pull`, `sbom`,
  `sources`).
- For database changes, add a new sequential migration in
  `api/internal/store/migrations/` (never edit a shipped migration), update SQL
  queries in `api/internal/store/queries/`, and run `sqlc generate` in `api/`.
  Never hand-edit generated files in `api/internal/store/sqlc/`. Use the release
  binary of the version named in the generated file headers; never build `sqlc`
  with `go install` or `go run`:

  ```sh
  # macOS arm64; other platforms use linux_amd64, linux_arm64, or darwin_amd64
  curl -fsSL https://github.com/sqlc-dev/sqlc/releases/download/v1.31.1/sqlc_1.31.1_darwin_arm64.tar.gz \
    | tar -xz -C "$(go env GOPATH)/bin" sqlc
  ```
- **Security and privacy boundaries:**
  - Never send packages matching a project's `private_package_patterns` to
    external vulnerability APIs.
  - Encrypt alert channel webhook URLs at rest with AES-256-GCM
    (`internal/crypto`, `ENCRYPTION_KEY`). Never expose raw webhook URLs,
    ingest tokens, or personal API tokens after creation.
  - Enforce authentication and RBAC authorization in the API; never rely on
    frontend role checks for security.
  - `GITHUB_TOKEN` in pull mode is only sent to `github.com`.

## Change coverage

Check the paths affected by the change: `api/` and `web/` (including smaller
viewports), `push` and `pull` collection modes, CycloneDX and Trivy JSON
ingestion, RBAC roles, and unauthenticated or error states. Cover alternate
entry points, reverse actions (such as reopening a triaged finding), and
failures where applicable. Report verification gaps and unsupported behavior.

## Development and tests

- Stop only processes whose PIDs you captured when starting them; never use
  `pkill -f` or kill by name/path matching. Do not stop another server to free
  a port. Keep scratch artifacts outside the worktree.
- **Tests never reach real external systems.** Mock HTTP calls to OSV.dev,
  CISA KEV, EPSS, NVD, Discord, and GitHub, and stub external binaries (`trivy`,
  `git`) in unit tests.
- Go tests live alongside packages (`api/internal/**/*_test.go`). Unit tests
  run with `go test ./...`; PostgreSQL integration tests run when
  `TEST_POSTGRES_URL` is set (always against a local/disposable database, never
  production data).
- Release script tests run with `node --test scripts/release-version.test.mjs`.
- Reproduce logic bugs with a failing test before fixing them. Backend behavior
  changes need focused tests. Extend existing test suites and avoid redundant
  assertions that only mirror types, copy, or mock wiring.
- Check UI changes in the running app; use before/after captures for visual
  fixes and recordings for motion or timing. Attach evidence to the PR without
  committing review-only assets.

## Quality gates

Before opening a PR, run the checks for every area you changed:

```sh
# API (from api/)
go vet ./...
go test ./...
go build ./cmd/warden

# Web (from web/)
pnpm lint
pnpm build
```

When changing migrations, SQL queries, or store/handler integration logic, also
run `go test ./...` in `api/` with `TEST_POSTGRES_URL` pointing to local
PostgreSQL (`docker compose up -d`). When touching `scripts/`, run
`node --test scripts/release-version.test.mjs`.

Format Go code with `gofmt`. Do not loosen TypeScript strictness or silence
`oxlint` rules without a clear reason.

## Code and docs

- In `web/`, use kebab-case filenames, shadcn/ui primitives under
  `web/src/components/ui/`, and design tokens in `web/src/index.css`. UI text
  is plain sentence case; capitalize "Warden".
- Comments explain non-obvious reasons ("why"), not what the code already says;
  keep inline comments rare.
- Update affected docs (`README.md`, `web/README.md`, `docs/deploy.md`,
  `docs/connecting-repositories.md`) in the same PR. Use short sentences, exact
  bold UI paths (**Projects → New project**), and relative links.

## Git and pull requests

- Never commit directly to `main`. Use short branches in `<type>/<short-slug>`
  format such as `feat/project-onboarding` or `fix/alerts-empty-state`, without
  personal prefixes or ticket IDs.
- Follow Conventional Commits for commit messages and PR titles, with a scope
  naming the product area (for example, `feat(api): ...`, `fix(web): ...`,
  `feat(auth): ...`, `ci(release): ...`, `docs(deploy): ...`).
- Merge PRs with a merge commit. Use stacked PRs whenever possible when
  submitting related or large features.
- PR bodies explain the problem and user-visible result first, then technical
  details (`code`, **UI names**). Include `## Testing` with quality-gate
  results, test count, new tests, and manual/UI checks; `## Not in this PR` if
  needed; and relevant Linear references (`Refs SWE-123`).
- Only the **Release** workflow (`.github/workflows/release.yml`) creates
  release tags and GitHub releases. Releases and standard betas run from `main`
  (branch preview betas require `preview_branch` checked).
