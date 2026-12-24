<div align="center">
  <img src="web/public/favicon.svg" alt="Warden" width="64" height="64" />
  <h1>Warden</h1>
  <p><strong>Dependency vulnerability monitor with risk-based prioritization.</strong></p>
  <p>
    Maintains a live dependency inventory across your projects, cross-references it against
    <strong>OSV.dev</strong>, <strong>CISA KEV</strong>, <strong>EPSS</strong>, and <strong>NVD</strong>,
    and surfaces what to fix first.
  </p>
  <p>
    <a href="#quick-start">Quick Start</a> ·
    <a href="#development-setup">Development</a> ·
    <a href="#sending-your-first-sbom">Sending an SBOM</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="#api-reference">API Reference</a> ·
    <a href="#roadmap">Roadmap</a>
  </p>
</div>

---

## Overview

Warden answers a simple operational question: **which of our projects run a vulnerable dependency version, which one deserves attention first, and what upgrade fixes it?**

Instead of flooding teams with unranked alerts, Warden separates inventory collection from vulnerability evaluation and prioritizes findings by real-world exploitation risk.

### Features

- **Push-based SBOM ingestion**: accepts **CycloneDX JSON** and **Trivy JSON** (`trivy fs --scanners "" --include-dev-deps --list-all-pkgs --format json`, preserving `devDependencies`, direct vs. transitive chains, and manifest paths) with normalized content-hash deduplication. Guided onboarding (**Projects → New project**) generates a ready-to-use GitHub Actions workflow, including an ephemeral Tailscale step when Warden is accessed over `*.ts.net`.
- **Pull collection (per project)**: projects in `pull` mode are collected on each scheduled cycle or on demand (**Collect now**) — Warden runs `trivy repo` against the repository (`owner/repo` on GitHub or any `https` URL), ingests the inventory, and discards the clone. Private GitHub repositories use reusable encrypted Git credentials (**Integrations → Git credentials**) or a global `GITHUB_TOKEN` fallback.
- **Multi-source enrichment**: queries **OSV.dev** in batches, resolves aliases (`GHSA`/`PYSEC`/etc.) to canonical IDs (`CVE-*`), enriches with **CISA KEV** (active exploitation) and **EPSS** (30-day exploitation probability), calculates CVSS scores, and falls back to **NVD API 2.0** when severity is missing.
- **Deterministic priority queue**: ranks open findings by:
  1. Active exploitation (`in_kev = true`)
  2. Production Critical/High with `EPSS >= 10%`
  3. Production dependencies before `devDependencies`
  4. Severity descending
  5. EPSS descending
- **What's new**: a feed of finding changes since your last visit (new findings, CISA KEV additions, EPSS spikes, available fixes, resolutions), with an unseen-count badge in the sidebar.
- **Triage, remediation & audit trail**: mark findings as **Risk Accepted** (with mandatory justification and expiration date) or **Not Applicable**, reopen anytime, copy remediation guidance, link external tickets, and inspect every status transition in the audit log. The audit log also records when an open finding's advisory enters **CISA KEV**, when its **EPSS** score spikes (at least 10% and double the last reported value), and when a fixed version becomes available.
- **Automated coding agent PRs**: configure write-scoped GitHub credentials (a personal access token, or a GitHub App so commits and pull requests come from the App's bot) and coding agent CLI profiles (`claude`, `codex`, `opencode`, `gemini`, `pi`, or custom) under **Integrations → Git credentials** and **Integrations → Coding agents**, then trigger **Fix with agent** on a finding or package, or **Fix all with agent** to cover every open finding of a project in one pull request. The `warden worker` checks that the agent CLI is installed before cloning, runs on your host inside isolated `~/.warden/` Git worktrees (`repos/`, `workspaces/`, `logs/`), commits the fix, optionally verifies the lockfile with Trivy, pushes the branch, and opens a GitHub pull request with live status updates in the dashboard. **Agent runs** lists every run with its status, duration, pull request, and formatted live logs, and lets maintainers cancel active runs.
- **Executive reports by client**: **Reports** gives maintainers and admins per-client open production findings by severity and KEV, SLA compliance against each finding's deadline, mean time to remediate (last 90 days), a weekly new-vs-resolved trend, and the accepted-risk register with justification, owner, and expiration. Download the same report as **CSV** or **PDF** for clients and auditors.
- **Live dashboard updates**: streams real-time Server-Sent Events (`/api/v1/events`) when snapshots are ingested, projects are collected, or sources sync, with paginated vulnerability and project tables.
- **Authentication & RBAC**: Google SSO (OIDC) with organization, group, and project roles (`admin`, `maintainer`, `reader`), email invites, and personal API tokens. An optional email-only dev login covers local development and evaluation.
- **Private package protection**: configure per-project prefix patterns (e.g., `@company/*`) so internal package names are never sent to external vulnerability APIs.
- **Scheduled re-evaluation & Discord alerts**: periodic background re-evaluation of saved inventories and **Discord** webhook alerts routed per channel and per project (organization default rules, overridden by project rules; onboarding summary + new findings filtered by severity, KEV, and dev/prod), with persisted delivery history and retries. Webhook URLs and reusable Git credentials are encrypted at rest (AES-256-GCM).
- **Opt-in application security scans (SARIF, HTTP/TLS posture & OWASP ZAP)**: projects stay dependency-only by default. Opt in per project by pushing SARIF 2.1.0 reports (`POST /api/v1/ingest/sarif`) from CI, or by adding HTTP/API targets under **Project → Settings → Security targets (optional)** to run SSRF-protected passive HTTP/TLS audits or worker-executed OWASP ZAP Baseline and OpenAPI scans (domain ownership verification required for ZAP; API scans restricted to staging targets). Inspect and triage findings under **Security scans** or **Project → Security**.

---

## Architecture

```text
Client CI ──SBOM──▶ API (Go / net/http) ──▶ PostgreSQL ◀── Scheduler ◀── OSV / KEV / EPSS / NVD
                         ▲                                       │
                 Web Dashboard (SPA)                             └──▶ Discord
```

| Layer | Technology |
| --- | --- |
| **API** | Go 1.26+, `net/http`, `pgx/v5`, `sqlc`, `goose` (embedded migrations) |
| **Database** | PostgreSQL 17 (via Docker Compose locally) |
| **Web Dashboard** | React 19, Vite, TypeScript, Tailwind CSS v4, shadcn/ui (Radix) |
| **Vulnerability Sources** | OSV.dev, CISA KEV, FIRST.org EPSS, NVD API 2.0 (optional) |

---

## Repository Structure

`api/` (Go) and `web/` (React/TypeScript) live in separate directories inside the same repository:

```text
.
├── docker-compose.yml   # Local PostgreSQL 17 instance (development)
├── Dockerfile           # Production image: API + dashboard + trivy/git (published to GHCR)
├── compose.prod.yml     # Single-host deployment with the published image (see docs/deploy.md)
├── api/                 # Back-end REST API, SBOM parsers, evaluator, pull collector & scheduler
├── web/                 # Front-end SPA dashboard (see web/README.md)
└── docs/
    ├── deploy.md                   # Deploying and operating Warden
    ├── connecting-repositories.md  # Push vs. pull collection setup
    ├── projeto.md                  # Product & architecture design document (pt-BR)
    └── prototipo.html              # Interactive HTML prototype
```

---

## Quick Start

Try Warden on your machine with only **Docker** installed. This runs the published image with the email-only dev login, so no Google OAuth client is needed.

```bash
git clone https://github.com/gustmrg/warden.git
cd warden
cp .env.example .env
```

In `.env`, set `POSTGRES_PASSWORD` and uncomment `AUTH_DEV_LOGIN=true`. Then start it:

```bash
docker compose -f compose.prod.yml up -d
```

Open `http://localhost:3001` and sign in with any email under **Dev login**. The first account becomes admin. Then follow [Sending your first SBOM](#sending-your-first-sbom); Trivy also runs as a container, so there is nothing else to install.

> [!WARNING]
> Dev login lets anyone who reaches the server sign in by typing an email. Use it only on your own machine. Before sharing Warden with others, turn it off and configure Google SSO (see [docs/deploy.md](docs/deploy.md)).

---

## Development Setup

### Prerequisites

- **Go** (1.26+) — and optionally [`sqlc`](https://github.com/sqlc-dev/sqlc/releases/tag/v1.31.1) v1.31.1 when editing SQL queries. Download the release binary; `go install` compiles the PostgreSQL parser and takes minutes
- **Node.js** (LTS / v22+) and **pnpm** (for the `web/` dashboard)
- **Docker** and **Docker Compose**
- *(Optional)* **[Trivy](https://trivy.dev/)** to generate SBOMs locally

### 1. Start PostgreSQL

```bash
docker compose up -d
```

### 2. Start the API

```bash
cd api
cp .env.example .env
go run ./cmd/warden
```

Migrations embedded in the binary are applied automatically on startup. The API runs at `http://localhost:3001` (health check at `GET /health`). The example `.env` enables `AUTH_DEV_LOGIN`, so you can sign in without Google SSO.

### 3. Start the Web Dashboard

```bash
cd web
pnpm install
pnpm dev
```

The dashboard runs at `http://localhost:5173` (sign in with any email under **Dev login**) and proxies `/api` requests to `http://localhost:3001` (override with `VITE_API_URL`). See [web/README.md](web/README.md) for frontend details.

### Environment Variables (`api/.env`)

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `DATABASE_URL` | Yes | `postgresql://warden:warden@localhost:5432/warden` | PostgreSQL connection string |
| `PORT` | No | `3001` | HTTP server port |
| `HOST` | No | `0.0.0.0` | HTTP server bind address |
| `SCAN_INTERVAL_HOURS` | No | `12` | Scheduled cycle interval in hours: collects `pull` projects, then re-evaluates all. The first cycle runs at startup (`0` disables it) |
| `ENCRYPTION_KEY` | For alerts & Git credentials | — | 32-byte base64 key used to encrypt alert channel webhooks and reusable Git credentials (AES-256-GCM). Required to add channels or Git credentials |
| `PUBLIC_WEB_URL` | No | — | Dashboard base URL, used for links in alert messages and the Google sign-in redirect |
| `NVD_API_KEY` | No | — | Optional NVD API 2.0 key for higher rate limits (50 req/30s vs. 5 req/30s) when enriching missing CVSS scores |
| `GITHUB_TOKEN` | No | — | Default read-only fine-grained PAT used by pull mode for private GitHub repositories when no reusable Git credential is assigned (only sent to `github.com`) |
| `WARDEN_WORKER_TOKEN` | For remediation worker | — | Shared bearer token authenticating `warden worker` against `/api/v1/worker/*` (an admin personal API token with `write` scope also works) |
| `AUTH_DEV_LOGIN` | No | `false` | Local development only: shows an email-only sign-in form so you can use the dashboard without Google SSO. Same provisioning rules as SSO (first account is admin). Refused at startup when `PUBLIC_WEB_URL` is not a localhost address |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | For SSO | — | Google OAuth client ("Web application") for sign-in. Redirect URI: `<dashboard URL>/api/v1/auth/google/callback`. Set both or neither |
| `AUTH_CALLBACK_URL` | No | `PUBLIC_WEB_URL` + `/api/v1/auth/google/callback` | Override for the Google redirect URI |
| `BOOTSTRAP_ADMIN_EMAIL` | No | — | Email promoted to admin on first sign-in. When unset, the first account to sign in on an empty database becomes admin |
| `AUTH_ALLOWED_DOMAINS` | No | — | Comma-separated email domains that may sign in without an invite, as readers |
| `SESSION_TTL_HOURS` | No | `168` | Hours a web session stays valid without use. Each request renews it, up to 30 days after sign-in. |
| `SECURITY_SCAN_ALLOW_PRIVATE_TARGETS` | No | `false` | Allow passive HTTP/TLS audits and target verification to connect to private/loopback IPs (disabled by default for SSRF protection) |
| `INTEGRATION_ALLOWED_HOSTS` | No | — | Comma-separated hostnames, IPs, or `*.domain` patterns approved for integration connections on private networks |
| `INTEGRATION_CA_CERT_FILE` | No | — | Optional PEM CA certificate file trusted when verifying TLS on internal integration hosts |
| `WEB_DIST_DIR` | No | — | Path to the dashboard build (`web/dist`); when set, the API also serves the SPA (set automatically in the Docker image) |

---

## Sending Your First SBOM

### 1. Create a project and copy its ingest token

Create a project in the web dashboard (**Projects → New project**) and copy its project token. It is only displayed once.

To script it instead, create a personal API token under **Settings → Personal API tokens** and call the API:

```bash
curl -fsS -X POST http://localhost:3001/api/v1/projects \
  -H "Authorization: Bearer <PERSONAL_API_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"name": "my-service", "repoRef": "org/my-service"}'
```

Save the `ingestToken.token` value from the response.

### 2. Generate and upload an inventory

Using **Trivy JSON** (recommended — preserves `devDependencies`), run in the repository you want to check:

```bash
# Trivy as a container; with Trivy installed: trivy fs --scanners "" --include-dev-deps --list-all-pkgs --format json -o sbom.json .
docker run --rm -v "$PWD":/src:ro aquasec/trivy:0.58.1 fs \
  --quiet --scanners "" --include-dev-deps --list-all-pkgs --format json /src > sbom.json

curl -fsS -X POST http://localhost:3001/api/v1/ingest \
  -H "Authorization: Bearer <WARDEN_TOKEN>" \
  -H "Content-Type: application/json" \
  -H "X-Commit: $(git rev-parse HEAD)" \
  --data-binary @sbom.json
```

**CycloneDX JSON** (`trivy fs --format cyclonedx -o sbom.json .`) is also supported on the same endpoint.

<details>
<summary>GitHub Actions workflow example (<code>.github/workflows/warden.yml</code>)</summary>

Add `WARDEN_TOKEN` and `WARDEN_URL` as repository Actions secrets (under **Project → Settings**, Warden generates this workflow with the exact URL and optional Tailscale step).

```yaml
name: Warden

on:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: warden-inventory
  cancel-in-progress: true

jobs:
  inventory:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Generate inventory
        run: |
          docker run --rm -v "$PWD":/src:ro aquasec/trivy:0.58.1 fs \
            --quiet --scanners "" --include-dev-deps --list-all-pkgs \
            --format json /src > inventory.json

      - name: Send inventory
        env:
          WARDEN_URL: ${{ secrets.WARDEN_URL }}
          WARDEN_TOKEN: ${{ secrets.WARDEN_TOKEN }}
        run: |
          curl -fsS --max-time 300 -X POST "${WARDEN_URL%/}/api/v1/ingest" \
            -H "Content-Type: application/json" \
            -H "Authorization: Bearer $WARDEN_TOKEN" \
            -H "X-Commit: ${{ github.sha }}" \
            --data-binary @inventory.json
```

</details>

---

## Deployment

Warden runs on a single host with Docker Compose: the published image (`ghcr.io/gustmrg/warden`, `amd64` and `arm64`) with the API, the dashboard and the pull-mode tooling, plus PostgreSQL.

```bash
cp .env.example .env   # set POSTGRES_PASSWORD, WARDEN_VERSION and the Google SSO variables
docker compose -f compose.prod.yml up -d
```

- [docs/deploy.md](docs/deploy.md): requirements, configuration, sign-in, network access, updates, backups and troubleshooting.
- [docs/connecting-repositories.md](docs/connecting-repositories.md): push vs. pull mode, GitHub tokens, the CI workflow and reaching a private Warden from GitHub-hosted runners.

---

## API Reference

Except for `/health`, `/api/v1/auth/*` and `/api/v1/ingest`, every endpoint requires a session cookie or a personal API token (`Authorization: Bearer wdn_u_…`), and results are limited by the caller's roles.

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/health` | Health check and database connectivity status |
| `GET` | `/api/v1/auth/providers` | Sign-in methods enabled on the server (`google`, `dev`) |
| `GET` | `/api/v1/auth/google/start` | Start Google sign-in |
| `POST` | `/api/v1/auth/dev/login` | Email-only sign-in, when `AUTH_DEV_LOGIN` is enabled |
| `POST` | `/api/v1/auth/logout` | End the current session |
| `GET` | `/api/v1/auth/me` | Current user and roles |
| `GET` | `/api/v1/version` | Running Warden version (`dev` for local builds) |
| `GET` `POST` `DELETE` | `/api/v1/me/tokens` | Manage your personal API tokens |
| `GET` | `/api/v1/groups` | List client groups |
| `GET` `POST` `DELETE` | `/api/v1/members` | List, invite and remove members; manage roles under `/members/:id/roles` (admin) |
| `GET` | `/api/v1/projects` | List projects with latest snapshot summary |
| `POST` | `/api/v1/projects` | Create a project and generate its initial ingest token |
| `GET` | `/api/v1/projects/:id` | Get project details, latest snapshot, and tokens |
| `PATCH` | `/api/v1/projects/:id` | Update project settings (collection mode, repo, Git credential, scan interval, stale threshold, private prefixes) |
| `GET` | `/api/v1/projects/:id/dependencies` | List dependencies from the project's active snapshot |
| `GET` `POST` | `/api/v1/projects/:id/members` | List and assign project members |
| `POST` | `/api/v1/projects/:id/tokens` | Create a new ingest token for a project |
| `DELETE` | `/api/v1/projects/:id/tokens/:tokenId` | Revoke an ingest token |
| `POST` | `/api/v1/projects/:id/collect` | Collect a `pull` project immediately (clone + Trivy + ingest) |
| `POST` | `/api/v1/ingest` | Upload a CycloneDX or Trivy JSON inventory (project token as Bearer) |
| `POST` | `/api/v1/ingest/sarif` | Upload a SARIF 2.1.0 security report (project token as Bearer; optional `?category=`) |
| `GET` `POST` `PATCH` `DELETE` | `/api/v1/projects/:id/targets` | Manage optional HTTP/API security targets per project |
| `POST` | `/api/v1/projects/:id/targets/:targetId/verify` | Verify domain ownership via DNS TXT (`_warden-verify.<host>`) or `/.well-known/warden-verify.txt` |
| `POST` | `/api/v1/projects/:id/targets/:targetId/scan` | Run a passive HTTP/TLS audit or queue an OWASP ZAP Baseline/API scan |
| `GET` | `/api/v1/security-scans` | List security scan runs (plus `GET /:id` and `POST /:id/cancel`) |
| `GET` `PATCH` | `/api/v1/security-findings` | List, inspect (`GET /:id`), and triage (`PATCH /:id`) security findings |
| `POST` `PATCH` `GET` | `/api/v1/worker/scans/*` | Worker queue endpoints for OWASP ZAP scans (`claim`, `/:id`, `/:id/status`, `/:id/report`) |
| `GET` | `/api/v1/findings` | List prioritized findings (filter by `projectId`, `status`, `severity`, `isDev`, `inKev`, `search`) |
| `GET` | `/api/v1/findings/:id` | Get finding details and audit trail |
| `PATCH` | `/api/v1/findings/:id` | Triage a finding (`accepted`, `not_applicable`, or reopen to `open`) |
| `GET` | `/api/v1/reports/summary` | Executive report for the projects you maintain (optional `groupId` for one client); requires `maintainer` or `admin` |
| `GET` | `/api/v1/reports/export` | Download the executive report (`format=csv` or `pdf`, optional `groupId`) |
| `GET` | `/api/v1/activity` | Changes to findings in projects you can read: new, reopened, KEV, EPSS spike, fix available, resolved (filter by `type`, `projectId`; paged with `cursor`, `limit`). Includes `unseenCount` since your last visit |
| `POST` | `/api/v1/activity/seen` | Mark activity as seen (optional `until` timestamp) |
| `GET` | `/api/v1/events` | Server-Sent Events stream for live dashboard updates |
| `GET` | `/api/v1/sources` | View last sync timestamp for each vulnerability source |
| `POST` | `/api/v1/sync` | Trigger an immediate re-evaluation across all projects |
| `GET` `POST` `PATCH` `DELETE` | `/api/v1/git-credentials` | Manage reusable encrypted GitHub credentials: personal access tokens (`read` or `read_write` scope) or GitHub Apps (`kind: github_app`, scope from the installation's permissions) |
| `GET` `POST` `PATCH` `DELETE` | `/api/v1/integrations` | Manage organization-isolated integration connections (Jira Cloud, Linear, GitLab) with encrypted credentials, read-only connectivity testing (`POST /:id/test`), rotation (`POST /:id/rotate`), and revocation (`POST /:id/revoke`) |
| `GET` | `/api/v1/integrations/:id/containers` | List Jira Cloud projects or Linear teams available to an integration connection, including those outside its allowed list (admin only, read-only) |
| `GET` | `/api/v1/integrations/:id/issues` | Search existing issues in Jira Cloud or Linear within the connection's allowed projects/teams (`q`, `containers`, `limit`). The optional JQL filter of a Jira connection only narrows these results; it is not an access restriction (read-only) |
| `GET` | `/api/v1/integrations/:id/issues/lookup` | Look up a single Jira Cloud or Linear issue by key (`ASZ-42`, `SWE-421`) or URL (`?ref=`). Allowed projects/teams apply; the JQL filter does not (read-only) |
| `GET` `POST` `PATCH` `DELETE` | `/api/v1/agent-profiles` | Manage configurable coding agent CLI profiles (`claude`, `codex`, `opencode`, `gemini`, `custom`) |
| `POST` | `/api/v1/projects/:id/remediations` | Queue an automated agent remediation run for a finding, a package, or the whole project (`scopeType`: `finding`, `package`, `project`) |
| `GET` | `/api/v1/remediations` | List automated remediation runs (filter by `projectId`, `findingId`, `status`) |
| `GET` | `/api/v1/remediations/:id` | Inspect a remediation run, prompt snapshot, PR link, and CLI log tail |
| `POST` | `/api/v1/remediations/:id/cancel` | Cancel an active remediation run |
| `POST` `PATCH` `GET` | `/api/v1/worker/remediations/*` | Worker queue endpoints (`claim`, `/:id`, `/:id/status`, `/:id/github-token`) |
| `GET` `POST` `PATCH` `DELETE` | `/api/v1/alert-channels` | Manage encrypted Discord alert channels: rename or rotate the webhook with `PATCH /:id`, and send a test message with `POST /:id/test` |
| `GET` `POST` `PATCH` `DELETE` | `/api/v1/alert-rules` | Manage organization-default and per-project alert routing rules (a rule keeps its scope on `PATCH`) |

---

## Useful Scripts

### API (`cd api`)

| Command | Description |
| --- | --- |
| `go run ./cmd/warden` | Apply embedded migrations and start the API server |
| `go run ./cmd/warden migrate` | Apply database migrations and exit |
| `go test ./...` | Run unit tests (set `TEST_POSTGRES_URL` to include Postgres integration tests) |
| `go vet ./...` | Run static analysis |
| `go build -o bin/warden ./cmd/warden` | Build production binary |
| `sqlc generate` | Regenerate typed `pgx/v5` queries from `internal/store/queries/*.sql` |

### Web (`cd web`)

| Command | Description |
| --- | --- |
| `pnpm dev` | Start Vite dev server (`http://localhost:5173`) |
| `pnpm build` | Type check and build production bundle |
| `pnpm lint` | Run `oxlint` |
| `pnpm preview` | Preview the production build locally |

---

## Roadmap

- [x] **Core monitoring & triage**: Push SBOM ingestion (CycloneDX & Trivy JSON), OSV + KEV + EPSS + NVD enrichment, alias deduplication, deterministic priority queue, triage with audit trail, remediation guidance, and private package filtering
- [x] **Pull mode & team deployment**: Per-project pull collection via `trivy repo`, reusable encrypted GitHub credentials (personal access tokens or GitHub Apps), Google SSO (OIDC), hierarchical RBAC (Organization / Client Group / Project), personal API tokens, Discord alerts with persisted delivery retries, live SSE updates, and multi-arch GHCR releases
- [ ] **Reporting & alert digests**: Daily/weekly digests and stale inventory alerts (executive reports with PDF/CSV export are available under **Reports**)
- [ ] **Expanded repository & offline collection**: GitLab private repository support in pull mode, and `osv-scanner --offline` support
- [ ] **Multi-tenant & workflow integrations**: Row-Level Security (RLS), native issue tracker integrations (Jira, Linear, GitHub/GitLab Issues), and CI OIDC authentication
- [ ] **Secret scanning**: Leaked credential ingestion from CI scanners (Gitleaks / TruffleHog)

---

## Further Reading

- [docs/deploy.md](docs/deploy.md) — Deploying and operating Warden on a single host
- [docs/connecting-repositories.md](docs/connecting-repositories.md) — Setting up push and pull collection per project
- [web/README.md](web/README.md) — Frontend architecture and development notes
- [docs/projeto.md](docs/projeto.md) — Full product, domain model, and architecture specification *(in Portuguese)*
- [docs/prototipo.html](docs/prototipo.html) — Standalone interactive UI prototype
