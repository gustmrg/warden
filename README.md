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

### What's Implemented (Local Pilot)

- **Push-based SBOM ingestion**: accepts **CycloneDX JSON** and **Trivy JSON** (`trivy fs --format json --list-all-pkgs`, which preserves `devDependencies`, direct vs. transitive chains, and manifest paths) with normalized content-hash deduplication.
- **Pull collection (per project)**: projects in `pull` mode are collected on each scheduled cycle — Warden runs `trivy repo` against the repository (`owner/repo` on GitHub or any `https` URL), ingests the inventory and discards the clone. Private GitHub repositories use a read-only `GITHUB_TOKEN`.
- **Multi-source enrichment**: queries **OSV.dev** in batches, resolves aliases (`GHSA`/`PYSEC`/etc.) to canonical IDs (`CVE-*`), enriches with **CISA KEV** (active exploitation) and **EPSS** (30-day exploitation probability), calculates CVSS scores, and falls back to **NVD API 2.0** when severity is missing.
- **Deterministic priority queue**: ranks open findings by:
  1. Active exploitation (`in_kev = true`)
  2. Production Critical/High with `EPSS >= 10%`
  3. Production dependencies before `devDependencies`
  4. Severity descending
  5. EPSS descending
- **Triage & audit trail**: mark findings as **Risk Accepted** (with mandatory justification and expiration date) or **Not Applicable**, reopen anytime, and inspect every status transition in the audit log.
- **Private package protection**: configure per-project prefix patterns (e.g., `@company/*`) so internal package names are never sent to external vulnerability APIs.
- **Scheduled re-evaluation & Discord alerts**: periodic background re-evaluation of saved inventories and **Discord** webhook alerts routed per channel and per project (organization default rules, overridden by project rules; onboarding summary + new findings filtered by severity, KEV and dev/prod). Webhook URLs are stored encrypted (AES-256-GCM).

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
├── Dockerfile           # Production image: API + dashboard + trivy/git
├── compose.prod.yml     # Single-host deployment (see docs/deploy.md)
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

### Prerequisites

- **Go** (1.26+) — and optionally [`sqlc`](https://sqlc.dev/) when editing SQL queries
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

Migrations embedded in the binary are applied automatically on startup. The API runs at `http://localhost:3001` (health check at `GET /health`).

### 3. Start the Web Dashboard

```bash
cd web
pnpm install
pnpm dev
```

The dashboard runs at `http://localhost:5173` and proxies `/api` requests to `http://localhost:3001` (override with `VITE_API_URL`). See [web/README.md](web/README.md) for frontend details.

### Environment Variables (`api/.env`)

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `DATABASE_URL` | Yes | `postgresql://warden:warden@localhost:5432/warden` | PostgreSQL connection string |
| `PORT` | No | `3001` | HTTP server port |
| `HOST` | No | `0.0.0.0` | HTTP server bind address |
| `SCAN_INTERVAL_HOURS` | No | `12` | Scheduled cycle interval in hours: collects `pull` projects, then re-evaluates all (`0` disables it) |
| `ENCRYPTION_KEY` | For alerts | — | 32-byte base64 key used to encrypt alert channel webhooks (AES-256-GCM). Required to add channels |
| `PUBLIC_WEB_URL` | No | — | Dashboard base URL, used for links in alert messages |
| `NVD_API_KEY` | No | — | Optional NVD API 2.0 key for higher rate limits (50 req/30s vs. 5 req/30s) when enriching missing CVSS scores |
| `GITHUB_TOKEN` | No | — | Read-only fine-grained PAT used by pull mode for private GitHub repositories (only sent to `github.com`) |
| `AUTH_DEV_LOGIN` | No | `false` | Local development only: shows an email-only sign-in form so you can use the dashboard without Google SSO. Same provisioning rules as SSO (first account is admin). Refused at startup when `PUBLIC_WEB_URL` is not a localhost address |
| `WEB_DIST_DIR` | No | — | Path to the dashboard build (`web/dist`); when set, the API also serves the SPA (set automatically in the Docker image) |

---

## Sending Your First SBOM

### 1. Create a project and copy its ingest token

Create a project in the web dashboard (**Projects → New project**) or via the API:

```bash
curl -fsS -X POST http://localhost:3001/api/v1/projects \
  -H "Content-Type: application/json" \
  -d '{"name": "my-service", "repoRef": "org/my-service"}'
```

Save the `ingestToken.token` value from the response (it is only displayed once).

### 2. Generate and upload an inventory

Using **Trivy JSON** (recommended — preserves `devDependencies`):

```bash
trivy fs --format json --list-all-pkgs -o sbom.json .

curl -fsS -X POST http://localhost:3001/api/v1/ingest \
  -H "Authorization: Bearer <WARDEN_TOKEN>" \
  -H "Content-Type: application/json" \
  -H "X-Commit: $(git rev-parse HEAD)" \
  --data-binary @sbom.json
```

**CycloneDX JSON** (`trivy fs --format cyclonedx -o sbom.json .`) is also supported on the same endpoint.

<details>
<summary>GitHub Actions workflow example (<code>.github/workflows/warden.yml</code>)</summary>

```yaml
name: Warden
on:
  push:
    branches: [main]

jobs:
  inventory:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Generate dependency inventory
        uses: aquasecurity/trivy-action@master # pin to a commit SHA in production
        with:
          scan-type: fs
          format: json
          list-all-pkgs: true
          output: sbom.json

      - name: Upload inventory to Warden
        run: |
          curl -fsS -X POST https://warden.example.dev/api/v1/ingest \
            -H "Authorization: Bearer ${{ secrets.WARDEN_TOKEN }}" \
            -H "Content-Type: application/json" \
            -H "X-Commit: ${{ github.sha }}" \
            --data-binary @sbom.json
```

</details>

---

## Deployment

Warden runs on a single host with Docker Compose: one image with the API, the dashboard and the pull-mode tooling, plus PostgreSQL.

```bash
cp .env.example .env   # set POSTGRES_PASSWORD
docker compose -f compose.prod.yml up -d --build
```

The dashboard has no authentication yet, so keep it on a private network.

- [docs/deploy.md](docs/deploy.md): requirements, configuration, network access (e.g. Tailscale), updates, backups and troubleshooting.
- [docs/connecting-repositories.md](docs/connecting-repositories.md): push vs. pull mode, GitHub tokens, the CI workflow and reaching a private Warden from GitHub-hosted runners.

---

## API Reference

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/health` | Health check and database connectivity status |
| `GET` | `/api/v1/projects` | List projects with latest snapshot summary |
| `POST` | `/api/v1/projects` | Create a project and generate its initial ingest token |
| `GET` | `/api/v1/projects/:id` | Get project details, latest snapshot, and tokens |
| `PATCH` | `/api/v1/projects/:id` | Update project settings (scan interval, stale threshold, private prefixes) |
| `GET` | `/api/v1/projects/:id/dependencies` | List dependencies from the project's active snapshot |
| `POST` | `/api/v1/projects/:id/tokens` | Create a new ingest token for a project |
| `DELETE` | `/api/v1/projects/:id/tokens/:tokenId` | Revoke an ingest token |
| `POST` | `/api/v1/projects/:id/collect` | Collect a `pull` project immediately (clone + Trivy + ingest) |
| `POST` | `/api/v1/ingest` | Upload a CycloneDX or Trivy JSON inventory (Bearer token auth) |
| `GET` | `/api/v1/findings` | List prioritized findings (filter by `projectId`, `status`, `severity`, `isDev`, `inKev`, `search`) |
| `GET` | `/api/v1/findings/:id` | Get finding details and audit trail |
| `PATCH` | `/api/v1/findings/:id` | Triage a finding (`accepted`, `not_applicable`, or reopen to `open`) |
| `GET` | `/api/v1/sources` | View last sync timestamp for each vulnerability source |
| `POST` | `/api/v1/sync` | Trigger an immediate re-evaluation across all projects |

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

- [x] **Local pilot**: Push SBOM ingestion (CycloneDX & Trivy JSON), OSV + KEV + EPSS + NVD enrichment, alias deduplication, prioritized queue, triage with audit trail, private package filtering, and Discord alerts per channel and project
- [ ] **Team release**: OIDC authentication, hierarchical RBAC (Organization / Client Group / Project), dedicated `pg-boss` worker, alert rules & daily digests, stale inventory alerts, and client compliance reports (PDF/CSV)
- [ ] **Pull mode & offline scanning**: ~~token-based pull via `trivy repo`~~ (done), GitHub App / GitLab project tokens, and `osv-scanner --offline` support
- [ ] **Multi-tenant production**: Row-Level Security (RLS), issue tracker integrations (Jira, Linear, GitHub/GitLab Issues), and CI OIDC authentication
- [ ] **Secret scanning**: Leaked credential ingestion from CI scanners (Gitleaks / TruffleHog)

---

## Further Reading

- [docs/deploy.md](docs/deploy.md) — Deploying and operating Warden on a single host
- [docs/connecting-repositories.md](docs/connecting-repositories.md) — Setting up push and pull collection per project
- [web/README.md](web/README.md) — Frontend architecture and development notes
- [docs/projeto.md](docs/projeto.md) — Full product, domain model, and architecture specification *(in Portuguese)*
- [docs/prototipo.html](docs/prototipo.html) — Standalone interactive UI prototype
