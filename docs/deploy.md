# Deploying Warden

This guide runs Warden on a single Linux host (a home server, a Raspberry Pi, a small VM) with Docker Compose. To connect repositories once it is running, see [connecting-repositories.md](connecting-repositories.md).

> [!WARNING]
> The dashboard and the management API have **no authentication yet**. Anyone who can reach them can create projects, read findings and trigger syncs. Only the ingest endpoint checks a token. Keep Warden on a private network and never publish it on the internet.

## What gets deployed

`compose.prod.yml` (repository root) starts two containers:

| Service | Image | Notes |
| --- | --- | --- |
| `api` | Built from the root `Dockerfile` | The API, the dashboard (served by the API) and the `trivy` and `git` binaries used by pull mode. It listens on `127.0.0.1:${WARDEN_PORT:-3001}` only. |
| `postgres` | `postgres:17-alpine` | No published port. Only the `api` container can reach it. Data lives in the `warden_pgdata` volume. |

Database migrations (`api/internal/store/migrations`) are embedded in the binary and applied automatically every time the `api` container starts.

## Requirements

- A Linux host, `amd64` or `arm64`. On a Raspberry Pi, use a 64-bit OS and keep Docker's data on an SSD rather than the SD card.
- Docker Engine with the Compose v2 plugin (`docker compose version`).
- `git`, to clone the repository.
- About 1 GB of free RAM and a few GB of disk — runtime itself is light (Go binary on Alpine plus Postgres), and most of the headroom is used by the local Docker build (Node/Vite and Go) and its build cache.
- Outbound HTTPS to:
  - `api.osv.dev`, `www.cisa.gov`, `api.first.org`: vulnerability data.
  - `services.nvd.nist.gov`: CVSS fallback.
  - `github.com` and any other Git host you collect from in pull mode.
  - `discord.com`, if you configure Discord alert channels.

The image is built on the host itself, so there is no registry to set up and no cross-architecture build. The first build takes a few minutes, longer on a Raspberry Pi.

## 1. Clone and configure

```bash
git clone https://github.com/<owner>/warden.git
cd warden
git checkout "$(git describe --tags --abbrev=0)"   # deploy the latest release tag
cp .env.example .env
```

There are two example env files. The one at the **repository root** is for this deployment. The one in `api/.env.example` is only for local development (`go run ./cmd/warden`).

Edit `.env`:

| Variable | Required | Description |
| --- | --- | --- |
| `POSTGRES_PASSWORD` | Yes | Database password. It is embedded in a connection URL, so use URL-safe characters: `openssl rand -hex 32` |
| `WARDEN_PORT` | No | Loopback port the API is published on (default `3001`). Change it if another service already uses `3001` on the host. |
| `SCAN_INTERVAL_HOURS` | No | Interval of the scheduled cycle (default `12`). Each cycle collects every pull-mode project and then re-evaluates all projects against the vulnerability sources. `0` disables the scheduler. |
| `GITHUB_TOKEN` | No | Read-only token for pull mode on private GitHub repositories. See [connecting-repositories.md](connecting-repositories.md#pull-mode). |
| `ENCRYPTION_KEY` | For alerts | AES-256 key (32 bytes, base64) that encrypts alert channel webhooks in the database. Required before adding channels on the **Alerts** page. Generate with `openssl rand -base64 32` and back it up: changing or losing it makes the saved webhooks unreadable. |
| `PUBLIC_WEB_URL` | No | The address you open the dashboard at (for example `https://<host>.<tailnet>.ts.net:8443`), used for links in alert messages. |
| `NVD_API_KEY` | No | Raises the NVD rate limit used when OSV has no CVSS score. |

Leave optional variables commented out rather than empty. An empty value fails validation at startup.

## 2. Start

```bash
docker compose -f compose.prod.yml up -d --build
```

Check that it came up:

```bash
docker compose -f compose.prod.yml ps
docker compose -f compose.prod.yml logs api | head -20   # expect "Migrações aplicadas" ("migrations applied"), then the server listening on 3001
curl -fsS http://127.0.0.1:3001/health                   # {"ok":true,"db":"connected"}
```

If you changed `WARDEN_PORT`, use that port instead of `3001`.

## 3. Make it reachable from your other machines

The API only listens on the host's loopback interface. You choose how to reach it, as long as the path stays private.

### Option A: Tailscale (what this project currently uses)

[`tailscale serve`](https://tailscale.com/kb/1312/serve) publishes a local port as HTTPS on the host's tailnet name, with a valid certificate and no extra proxy:

```bash
sudo tailscale serve --bg --https=8443 http://127.0.0.1:3001
tailscale serve status
```

The dashboard is then at `https://<host>.<tailnet>.ts.net:8443`. Use `--https=443` if nothing else on the host uses it. HTTPS certificates must be enabled for the tailnet (admin console → DNS → HTTPS Certificates). To stop serving, run `sudo tailscale serve --https=8443 off`.

When the dashboard is opened through a `*.ts.net` address, the CI workflow it generates already includes the step that joins GitHub-hosted runners to the tailnet. See [connecting-repositories.md](connecting-repositories.md#reaching-a-private-warden-from-github-hosted-runners).

### Option B: other private paths

- **SSH tunnel**, for occasional access: `ssh -L 3001:127.0.0.1:3001 <user>@<host>`, then open `http://localhost:3001`.
- **Reverse proxy** (Caddy, nginx, Traefik) on the host, bound only to a LAN or VPN interface. Proxy everything to `127.0.0.1:3001`, because the dashboard and the API share the same origin.

## Updating

Releases are published as SemVer tags (`vX.Y.Z`) via the **Release** GitHub Actions workflow. To update the host to a new release (for example `v0.2.0`):

```bash
cd warden
git fetch --tags
git checkout v0.2.0
docker compose -f compose.prod.yml up -d --build
docker image prune -f     # optional: remove previous image layers
docker builder prune -f   # optional: reclaim BuildKit cache (Node/Go build stages)
```

New migrations run when the container restarts. If you are upgrading from the previous Node.js/Drizzle version and have an existing `warden_pgdata` volume without data you need to keep, remove it first with `docker compose -f compose.prod.yml down -v` so `goose` initializes a clean schema.

After changing only `.env`, recreate the API container so it picks up the new values:

```bash
docker compose -f compose.prod.yml up -d --force-recreate api
```

## Backups

All state is in PostgreSQL: projects, snapshots, findings, the audit trail, token hashes and the encrypted alert webhooks. Keep a copy of `ENCRYPTION_KEY` with the dumps, because the webhooks cannot be decrypted without it. To take a dump:

```bash
docker compose -f compose.prod.yml exec -T postgres \
  pg_dump -U warden -Fc warden > warden-$(date +%F).dump
```

To restore into a running stack:

```bash
docker compose -f compose.prod.yml exec -T postgres \
  pg_restore -U warden -d warden --clean --if-exists < warden-YYYY-MM-DD.dump
```

To schedule it, add the dump command to the host's crontab or a systemd timer and copy the file off the host.

## Stopping and removing

```bash
docker compose -f compose.prod.yml down      # stop, keeping the data
docker compose -f compose.prod.yml down -v   # stop AND delete the database volume
```

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `api` restarts in a loop, with a configuration validation error in the logs | An invalid or empty variable in `.env`, for example `GITHUB_TOKEN=` with no value. Comment it out instead. |
| `api` exits with a connection or authentication error | `POSTGRES_PASSWORD` changed after the volume was created. Postgres keeps the password from its first start: revert the change, or update the password inside Postgres. |
| `bind: address already in use` on start | Another service uses the `WARDEN_PORT` port. Set a different `WARDEN_PORT` in `.env`. |
| `/health` returns `"db":"disconnected"` | The `postgres` container is unhealthy. Check `docker compose -f compose.prod.yml logs postgres`. |
| The dashboard loads, but every request fails | The proxy in front of Warden only forwards part of the paths. It must forward both `/` and `/api/*` to the same upstream. |
