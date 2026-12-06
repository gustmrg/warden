# Deploying Warden

This guide runs Warden on a single Linux host (a home server, a small VM) with Docker Compose. To connect repositories once it is running, see [connecting-repositories.md](connecting-repositories.md). To only try Warden on your own machine, the [Quick Start](../README.md#quick-start) is shorter.

> [!IMPORTANT]
> Users sign in with Google SSO, and every API route except the ingest endpoint requires a session or a personal API token. Serve Warden over HTTPS, and never enable `AUTH_DEV_LOGIN` on a server other people can reach.

## What gets deployed

`compose.prod.yml` (repository root) starts two containers:

| Service | Image | Notes |
| --- | --- | --- |
| `api` | `ghcr.io/gustmrg/warden:${WARDEN_VERSION:-latest}` | The API, the dashboard (served by the API) and the `trivy` and `git` binaries used by pull mode. Published for `amd64` and `arm64` by the **Release** workflow. It listens on `127.0.0.1:${WARDEN_PORT:-3001}` only. |
| `postgres` | `postgres:17-alpine` | No published port. Only the `api` container can reach it. Data lives in the `warden_pgdata` volume. |

Database migrations (`api/internal/store/migrations`) are embedded in the binary and applied automatically every time the `api` container starts.

## Requirements

- A Linux host, `amd64` or `arm64`.
- Docker Engine with the Compose v2 plugin (`docker compose version`).
- `git`, to clone the repository (for `compose.prod.yml` and `.env.example`).
- A Google Cloud project, to create the OAuth client used for sign-in.
- Outbound HTTPS to:
  - `ghcr.io`: the Warden image.
  - `api.osv.dev`, `www.cisa.gov`, `api.first.org`: vulnerability data.
  - `services.nvd.nist.gov`: CVSS fallback.
  - `accounts.google.com`, `oauth2.googleapis.com`, `www.googleapis.com`: Google sign-in.
  - `github.com` and any other Git host you collect from in pull mode.
  - `discord.com`, if you configure Discord alert channels.

The runtime is light (a Go binary on Alpine, plus Postgres). To build the image on the host instead of pulling it, run `docker compose -f compose.prod.yml up -d --build`. That needs about 1 GB of free RAM for the Node and Go build stages, and takes a few minutes.

## 1. Clone and configure

```bash
git clone https://github.com/gustmrg/warden.git
cd warden
git checkout "$(git describe --tags --abbrev=0)"   # the latest release tag, e.g. v0.2.0
cp .env.example .env
```

There are two example env files. The one at the **repository root** is for this deployment. The one in `api/.env.example` is only for local development (`go run ./cmd/warden`).

Edit `.env`:

| Variable | Required | Description |
| --- | --- | --- |
| `POSTGRES_PASSWORD` | Yes | Database password. It is embedded in a connection URL, so use URL-safe characters: `openssl rand -hex 32` |
| `WARDEN_VERSION` | Recommended | Image tag to run, without the `v` (for example `0.2.0`). Defaults to `latest`. Pin it to the tag you checked out so updates only happen when you change it. |
| `PUBLIC_WEB_URL` | Yes | The address you open the dashboard at (for example `https://warden.example.com`). Used for the Google redirect and for links in alert messages. |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | Yes | Google OAuth client. See [Sign-in](#sign-in). |
| `BOOTSTRAP_ADMIN_EMAIL` | No | Email promoted to admin on first sign-in. When unset, the first account to sign in becomes admin. |
| `AUTH_ALLOWED_DOMAINS` | No | Comma-separated email domains that may sign in without an invite, as readers. |
| `SESSION_TTL_HOURS` | No | Web session lifetime in hours (default `168`). |
| `WARDEN_PORT` | No | Loopback port the API is published on (default `3001`). Change it if another service already uses `3001` on the host. |
| `SCAN_INTERVAL_HOURS` | No | Interval of the scheduled cycle (default `12`). The first cycle runs at startup. Each cycle collects every pull-mode project and then re-evaluates all projects against the vulnerability sources, even if pull collection or a single project fails. `0` disables the scheduler. |
| `GITHUB_TOKEN` | No | Default read-only token for pull mode on private GitHub repositories when a project has no reusable Git credential assigned. See [connecting-repositories.md](connecting-repositories.md#pull-mode). |
| `WARDEN_WORKER_TOKEN` | For remediation worker | Bearer token used by a host-side `warden worker` process to claim and report automated agent PR jobs (optional if using an admin personal API token with `write` scope). |
| `ENCRYPTION_KEY` | For alerts and Git credentials | AES-256 key (32 bytes, base64) that encrypts alert channel webhooks and reusable Git credentials in the database. Required before adding channels on **Alerts** or credentials on **Integrations → Git credentials**. Generate with `openssl rand -base64 32` and back it up: changing or losing it makes saved secrets unreadable. |
| `NVD_API_KEY` | No | Raises the NVD rate limit used when OSV has no CVSS score. |
| `AUTH_DEV_LOGIN` | Never here | Email-only sign-in for local development. Leave it unset on a server. Warden refuses to start with it when `PUBLIC_WEB_URL` is not a localhost address. |

Leave optional variables commented out rather than empty. An empty value fails validation at startup.

### Sign-in

1. In Google Cloud Console, go to **APIs & Services → Credentials → Create credentials → OAuth client ID** and choose **Web application**.
2. Add the authorized redirect URI `<PUBLIC_WEB_URL>/api/v1/auth/google/callback`, for example `https://warden.example.com/api/v1/auth/google/callback`.
3. Copy the client ID and secret into `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`.
4. If the OAuth consent screen is in testing mode, add the people who will sign in as test users.

After the first start, sign in with the admin account (`BOOTSTRAP_ADMIN_EMAIL`, or simply the first account), then invite everyone else under **Members**.

## 2. Start

```bash
docker compose -f compose.prod.yml up -d
```

Check that it came up:

```bash
docker compose -f compose.prod.yml ps
docker compose -f compose.prod.yml logs api | head -20   # expect "Migrações aplicadas" ("migrations applied"), then the server listening on 3001
curl -fsS http://127.0.0.1:3001/health                   # {"ok":true,"db":"connected"}
```

If you changed `WARDEN_PORT`, use that port instead of `3001`.

## 3. Make it reachable from your other machines

The API only listens on the host's loopback interface. You choose how to reach it. Whatever you use, forward both `/` and `/api/*` to `127.0.0.1:3001`, because the dashboard and the API share the same origin. Send `X-Forwarded-Proto: https` when the proxy terminates TLS, so Warden marks session cookies as `Secure`.

- **Reverse proxy** (Caddy, nginx, Traefik) on the host with an HTTPS certificate. For example, with Caddy: `warden.example.com { reverse_proxy 127.0.0.1:3001 }`. Bind it to a LAN or VPN interface if Warden should stay private.
- **[Tailscale](https://tailscale.com/kb/1312/serve)**, to keep Warden on a private tailnet with a valid certificate and no extra proxy: `sudo tailscale serve --bg --https=8443 http://127.0.0.1:3001`. The dashboard is then at `https://<host>.<tailnet>.ts.net:8443` (HTTPS certificates must be enabled for the tailnet). When it is opened through a `*.ts.net` address, the CI workflow the dashboard generates already includes the step that joins GitHub-hosted runners to the tailnet. See [connecting-repositories.md](connecting-repositories.md#reaching-a-private-warden-from-github-hosted-runners).
- **SSH tunnel**, for occasional access: `ssh -L 3001:127.0.0.1:3001 <user>@<host>`, then open `http://localhost:3001`. Set `PUBLIC_WEB_URL=http://localhost:3001` and use that redirect URI in Google.

## Updating

Releases are published as SemVer tags (`vX.Y.Z`) and images (`ghcr.io/gustmrg/warden:X.Y.Z`) by the **Release** GitHub Actions workflow. To update to a new release (for example `0.3.0`):

```bash
cd warden
git fetch --tags
git checkout v0.3.0                      # keeps compose.prod.yml and the docs in step with the image
# set WARDEN_VERSION=0.3.0 in .env
docker compose -f compose.prod.yml pull api
docker compose -f compose.prod.yml up -d
docker image prune -f                    # optional: remove the previous image
```

New migrations run when the container restarts. Read the release notes before skipping several versions.

After changing only `.env`, recreate the API container so it picks up the new values:

```bash
docker compose -f compose.prod.yml up -d --force-recreate api
```

### Automatic updates

`scripts/deploy/warden-deploy.sh` runs the update above on its own. A systemd timer on the host runs it every 5 minutes. It needs no secrets in GitHub and no inbound access to the host. Betas are never deployed.

When a newer stable tag exists, the script:

1. Waits until the image for the tag is published (the tag is pushed a few minutes earlier).
2. Saves a `pg_dump`, a copy of `.env`, and the current worker binary in `~/warden-backups/`. It keeps the 5 newest of each.
3. Checks out the tag, sets `WARDEN_VERSION` in `.env`, and runs `up -d`.
4. Waits for `/health` to report the database as connected.
5. If enabled, copies the new `warden` binary to the [remediation worker](#automated-remediation-worker-optional) and restarts it. It waits until the worker has no active run, so the restart can happen on a later check.
6. Removes old Warden images, keeping the new version and the previous one.

If the health check fails, the script stops the API, restores the database from the dump, and starts the previous version again. Migrations only move forward, so the restore is needed to run the previous version. It then skips the failed version until a newer one is released. To retry it, delete `~/.local/state/warden-deploy/failed-version`.

To install it, use the same user that runs Docker, from the deployment checkout:

```bash
install -Dm755 scripts/deploy/warden-deploy.sh ~/.local/bin/warden-deploy
install -Dm644 -t ~/.config/systemd/user scripts/deploy/warden-deploy.service scripts/deploy/warden-deploy.timer
sudo loginctl enable-linger "$USER"   # runs user timers without an open session
systemctl --user daemon-reload
systemctl --user enable --now warden-deploy.timer
```

The installed copy does not change when the checkout moves to a new tag. Reinstall it to pick up a new version of the script.

Optional settings go in `~/.config/warden-deploy.env`:

| Variable | Default | Description |
| --- | --- | --- |
| `WARDEN_DIR` | `~/warden` | The deployment checkout. |
| `BACKUP_DIR` | `~/warden-backups` | Where dumps and `.env` copies are saved. They contain secrets, so keep the directory private. |
| `KEEP_BACKUPS` | `5` | Backups of each kind to keep. |
| `HEALTH_TIMEOUT` | `120` | Seconds to wait for `/health` before rolling back. |
| `WORKER_BIN` | unset | Path of the worker binary to update, for example `/home/<user>/.local/bin/warden`. Unset skips the worker. |
| `WORKER_UNIT` | `warden-worker.service` | systemd user unit of the worker. |
| `DEPLOY_WEBHOOK_URL` | unset | Discord webhook that receives update, rollback, and failure messages. |

To check it, run `systemctl --user list-timers warden-deploy.timer` and `journalctl --user -u warden-deploy`. To run a check right away, run `systemctl --user start warden-deploy.service`.

## Automated remediation worker (optional)

To enable **Fix with agent** pull requests without adding language toolchains or coding agent CLIs to the API container, run `warden worker` on a host that has `git` and your preferred coding agent CLI (`claude`, `codex`, `opencode`, `gemini`, `pi`, or custom) installed:

```bash
warden worker \
  --api-url http://127.0.0.1:3001 \
  --token "$WARDEN_WORKER_TOKEN" \
  --workspace-dir ~/.warden
```

Each coding agent CLI uses the sign-in that exists on the worker host. The worker passes the host environment to the CLI, except Warden's own secrets. If more than one person can trigger runs, authenticate the CLI with an API key, not a personal subscription login. Provider terms tie subscription plans (such as Claude Pro or Max, or ChatGPT plans) to the individual account holder, and [Anthropic does not allow third-party tools](https://code.claude.com/docs/en/legal-and-compliance) such as OpenCode to use Claude subscription credentials. For example, set `ANTHROPIC_API_KEY` for `claude`, set `GEMINI_API_KEY` for `gemini`, or run `codex login --with-api-key` for `codex`. Check each provider's current terms before you rely on a subscription login.

The worker organizes bare Git caches under `~/.warden/repos/`, creates an isolated Git worktree per run under `~/.warden/workspaces/`, and writes CLI output to `~/.warden/logs/`. Built-in presets (`claude`, `codex`, `opencode`, `gemini`, and `pi`) enable structured JSON event output by default unless overridden in extra arguments. While the agent runs, the worker sends new output to the dashboard every few seconds, where **Logs** renders a formatted live timeline (messages, collapsible thought process, and tool calls) with a **Raw** toggle. Configure write-scoped GitHub credentials and coding agent profiles under **Integrations**, then assign them under **Project → Settings → Automated remediation**.

Before cloning, the worker checks that the profile's CLI binary is on its `PATH`. If it is missing, the run fails right away with a message naming the binary.

Each coding agent profile has a timeout of 1–60 minutes (15 by default). A project can override it under **Project → Settings → Automated remediation → Agent timeout**, for example for a slow test suite or project-wide runs. The worker tells the agent its time budget in minutes, so it can leave time for the report and skip or narrow checks that would not fit. When the timeout is reached, the worker stops the CLI and the run fails without committing.

The prompt asks the agent to write a `.warden-report.json` file at the repository root with its summary, approach, per-package status, file notes, checks, and follow-ups. The worker deletes the file before committing and uses it, with the advisory data and `git diff --numstat`, to write the pull request description. If the agent does not write a valid report, the description shows the agent's raw output in a collapsed **Agent output** block instead.

Sometimes the right outcome is no change, for example when the vulnerable code path is not reachable. When the agent leaves the repository unchanged and its report lists every package without marking any as `fixed`, the run ends as **No changes needed** and opens no pull request. The run's **Agent summary** keeps the report summary and each package's note. A run with no changes and no valid report, or with a report that claims a fix, still fails.

A project-wide run (**Projects → Fix**, or **Project → Vulnerabilities → Fix all with agent**) fixes every open finding of the project in one pull request. While it is active, Warden rejects new finding or package runs for that project, and the other way around. The Trivy lockfile check runs only for finding and package runs.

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
| `docker compose pull` fails with `denied` or `manifest unknown` | `WARDEN_VERSION` names a version that was not published, or it includes the `v` prefix. Use the bare version, for example `0.2.0`. |
| Google shows `redirect_uri_mismatch` | The redirect URI in the OAuth client does not match `PUBLIC_WEB_URL` + `/api/v1/auth/google/callback` exactly, including scheme and port. |
| Sign-in fails with "not authorized" | The account was not invited and its domain is not in `AUTH_ALLOWED_DOMAINS`. An admin can invite it under **Members**. |
| You are signed out on every request behind a proxy | The proxy terminates TLS but does not send `X-Forwarded-Proto: https`, or it strips the `warden_session` cookie. |
