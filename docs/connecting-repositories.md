# Connecting repositories

Each repository is one **project** in Warden. A project gets its dependency inventory in one of two ways, chosen when the project is created and changeable later under **Project → Settings → Collection mode**:

| | Push from CI | Pull from repository |
| --- | --- | --- |
| Who runs Trivy | Your CI pipeline | The Warden server |
| When the inventory updates | On every push to the configured branch | On every scheduled cycle (`SCAN_INTERVAL_HOURS`) or via **Collect now** |
| What Warden needs | Nothing beyond a project token | Network access to the repository and, for private GitHub repositories, a read-only token |
| What the repository needs | A workflow file and secrets | Nothing |
| Best for | The exact commit that was pushed, plus repositories Warden cannot clone | Zero setup in the repository |

Both modes produce the same inventory format and go through the same ingestion: unchanged inventories are discarded by content hash, and the same rules for prioritization, private packages and alerts apply.

New vulnerabilities do not depend on either mode. The scheduler re-evaluates every project's latest inventory against OSV, KEV and EPSS on each cycle, even when no new inventory arrived.

## Before you start: lockfiles

Trivy reads **lockfiles** without building or installing anything. A repository without one produces an empty or partial inventory:

| Ecosystem | What Trivy needs |
| --- | --- |
| npm / pnpm / Yarn | `package-lock.json`, `pnpm-lock.yaml` or `yarn.lock` committed. `devDependencies` are marked as dev. |
| .NET | `packages.lock.json`. Trivy does not read `PackageReference` items in `.csproj` files. Enable the lockfile with `<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>` and commit the file. Push mode can also run `dotnet restore --use-lock-file` in CI. |
| Go | `go.mod` (and `go.sum`) |
| Others | See Trivy's [language coverage](https://trivy.dev/latest/docs/coverage/language/) |

Libraries that do not commit a lockfile (common for npm libraries) will show few or no components.

## Creating the project

1. In the dashboard, go to **Projects → New project**. Enter a name, choose the collection mode and fill in the repository (`owner/repo` for GitHub, or an `https://` clone URL for any other host). The repository is optional in push mode and required in pull mode.
2. The second step of the dialog depends on the mode:
   - **Push**: copy the **project token**. It is displayed only once. Then follow [Push mode](#push-mode).
   - **Pull**: no token is created. Click **Collect now** to run the first collection.
3. Optional: under **Project → Settings**, set the **private package patterns** (for example `@my-org/*`). Matching packages are never sent to OSV.

The collection mode can be changed later under **Project → Settings**. A project created in pull mode has no token; generate one there if you switch it to push.

## Pull mode

1. Choose *Pull from repository* when creating the project, or later under **Project → Settings → Collection mode** (fill in **Repository** and save).
2. Click **Collect now** to run the first collection right away. Later collections happen on every scheduled cycle.

On each collection, Warden runs `git ls-remote` to record the current commit of the default branch, then runs `trivy repo` (a temporary clone, discarded afterwards) and ingests the result.

Scheduled cycles skip the scan when the repository is still at the commit scanned last. Its saved inventory is re-evaluated as usual. **Collect now** always scans, and so does the first cycle after a restart.

### Private GitHub repositories

Pull mode supports reusable GitHub credentials stored encrypted in Warden (recommended when monitoring multiple GitHub organizations), with the global `GITHUB_TOKEN` environment variable as a server-wide fallback. A credential is either a fine-grained personal access token (steps below) or a [GitHub App](#using-a-github-app).

1. On GitHub, open **Settings → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token**.
2. Under **Repository access**, choose **Only select repositories** and select the repositories Warden should read.
3. Under **Repository permissions**, set **Contents** to **Read-only**. *Metadata: Read-only* is added automatically. Grant nothing else.
4. Choose an expiration and note the date. When the token expires, collections fail until you replace it.
5. Configure the token in Warden in either of two ways:
   - **Reusable credential (recommended):** make sure `ENCRYPTION_KEY` is set on the server, open **Integrations → Git credentials**, add the token once per organization, and select it under **Projects → New project** or **Project → Settings → GitHub credential**. To rotate an expiring token, edit the credential once in **Integrations → Git credentials** to update every linked project.
   - **Global fallback:** set `GITHUB_TOKEN=<token>` in `.env` on the Warden host and recreate the API container:

     ```bash
     docker compose -f compose.prod.yml up -d --force-recreate api
     ```

Warden only sends GitHub tokens to `github.com`. Private repositories on other hosts are not supported in pull mode yet; use push mode for them.

### Using a GitHub App

A GitHub App is not tied to a person. With an App credential, Warden creates a one-hour token for each collection or remediation run, limited to the project's repository. Remediation commits and pull requests come from the App's bot (`<app-name>[bot]`, with the App's logo as avatar) instead of the token owner.

1. On GitHub, open **Settings → Developer settings → GitHub Apps → New GitHub App**. To create it for an organization, use the organization's settings instead.
2. Fill in **GitHub App name** (it becomes the bot's name, such as `warden-autofix[bot]`) and **Homepage URL**.
3. Under **Webhook**, clear **Active**. Warden does not receive GitHub events.
4. Under **Repository permissions**, set:
   - **Contents**: **Read-only** for pull mode only, or **Read and write** for agent pull requests.
   - **Pull requests**: **Read and write** for agent pull requests.
   - *Metadata: Read-only* is added automatically. Grant nothing else.
5. Under **Where can this GitHub App be installed?**, keep **Only on this account** unless the repositories belong to another account or organization.
6. Click **Create GitHub App** and note the **App ID**.
7. Under **Private keys**, click **Generate a private key**. GitHub downloads a `.pem` file once; keep it out of any repository.
8. Optionally upload a logo under **Display information**. It becomes the avatar on commits and pull requests.
9. Click **Install App**, choose **Only select repositories**, and select the repositories Warden should use. The installation ID is the number at the end of the installation page URL (`…/settings/installations/<id>`).
10. In Warden, make sure `ENCRYPTION_KEY` is set, open **Integrations → Git credentials → Add credential**, choose **GitHub App**, and enter the App ID, installation ID, and `.pem` file. Warden checks the App with GitHub before saving.
11. Select the credential under **Project → Settings → GitHub credential** (pull mode) or **Project → Settings → Automated remediation → GitHub write credential** (agent pull requests).

Warden reads the access level from the installation: **Contents** and **Pull requests** with **Read and write** show the credential as **Read & write**. If you change the App's permissions later, accept the new permissions on the installation, then open the credential under **Integrations → Git credentials** and click **Save changes** so Warden checks it again.

### Limitations

- Only the **default branch** is collected.
- The per-project **re-evaluation frequency** field is stored but not used yet. The global `SCAN_INTERVAL_HOURS` drives every project.
- Collections run one at a time. A failed collection is logged (`docker compose -f compose.prod.yml logs api`) and retried on the next cycle. **Collect now** shows the error directly.

## Push mode

1. Under **Project → Settings**, keep **Collection mode** on *Push from CI*. The **SBOM Push Setup** section lists the project tokens and a ready-to-use workflow.
2. In the repository on GitHub, add the secret **`WARDEN_TOKEN`** (Settings → Secrets and variables → Actions) with the project's ingest token.
3. Copy the workflow from the dashboard into `.github/workflows/warden.yml`. Copying it from the dashboard matters, because it already contains the correct Warden URL.
4. Push to `main`, or run the workflow manually (`workflow_dispatch`).

Only send inventories from the main branch. A project keeps a single current inventory, so pushes from other branches would replace it.

The ingest call is synchronous: the job waits until Warden has evaluated the inventory, usually a few seconds. The workflow allows up to 5 minutes.

To test from your own machine without CI, run this in the repository:

```bash
docker run --rm -v "$PWD":/src aquasec/trivy:0.58.1 fs \
  --scanners "" --include-dev-deps --list-all-pkgs --format json /src > inventory.json

curl -fsS -X POST https://<warden-url>/api/v1/ingest \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <ingest-token>" \
  -H "X-Commit: $(git rev-parse HEAD)" \
  --data-binary @inventory.json
```

### Reaching a private Warden from GitHub-hosted runners

GitHub-hosted runners run on the public internet. If Warden is only reachable on a private network (see [deploy.md](deploy.md#3-make-it-reachable-from-your-other-machines)), some network path has to let the runner reach the ingest endpoint for the duration of the job. With Tailscale, the runner joins the tailnet as a short-lived, tagged node that can reach only Warden's port.

When the dashboard is opened through a `*.ts.net` address, the generated workflow already contains this step:

```yaml
- name: Connect to tailnet
  uses: tailscale/github-action@v4
  with:
    oauth-client-id: ${{ secrets.TS_OAUTH_CLIENT_ID }}
    oauth-secret: ${{ secrets.TS_OAUTH_SECRET }}
    tags: tag:warden-ci
```

One-time setup in Tailscale:

1. **Policy:** add a tag for the CI nodes and a grant that allows them to reach only the port Warden is served on (`8443` in this example). Name the Warden host in `hosts` so the grant does not cover other devices that share a tag:

   ```jsonc
   "hosts": {
     "warden": "100.x.y.z",          // the Warden host's tailnet IP
   },
   "tagOwners": {
     "tag:warden-ci": ["autogroup:admin"],
   },
   "grants": [
     {"src": ["tag:warden-ci"], "dst": ["warden"], "ip": ["tcp:8443"]},
   ],
   "tests": [
     {
       "src":    "tag:warden-ci",
       "accept": ["warden:8443"],
       "deny":   ["warden:22", "warden:443"],
     },
   ],
   ```

   Add to `deny` any other machine or port the runner must not reach. With the test in place, Tailscale rejects future policy edits that widen this access.

2. **OAuth client:** in the admin console, create an OAuth client (Settings → OAuth clients; newer consoles list it under *Trust credentials*). Give it write access to **Auth Keys** and restrict it to the tag `tag:warden-ci`. Copy the client ID and secret. The secret is shown only once.

Per repository, add three Actions secrets:

| Secret | Value |
| --- | --- |
| `TS_OAUTH_CLIENT_ID` | The OAuth client ID |
| `TS_OAUTH_SECRET` | The OAuth client secret |
| `WARDEN_TOKEN` | The project's ingest token |

Personal GitHub accounts have no account-wide secrets, so the Tailscale secrets must be added to each repository.

Nodes created by the action are ephemeral and are removed from the tailnet after the job ends. Do not reuse a tag that already has broader grants (for example a tag used for deployments).

Alternatives, if you do not use Tailscale:

- Any VPN or tunnel the runner can join for the job.
- A self-hosted runner inside your network. Avoid this for public repositories: workflows triggered by pull requests from forks would run on your machine.
- Pull mode, which needs no inbound access at all.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| **Collect now**: `Authentication failed`, `Repository not found` or `could not read Username` | The repository is private and `GITHUB_TOKEN` is missing, expired or does not include that repository. |
| **Collect now**: `Repositório não configurado ou inválido` ("repository not configured or invalid") | The repository field is empty or not in `owner/repo` or `https://` form. |
| The collection succeeds with 0 components (**No components** in the project list) | No lockfile in the repository. See [Before you start: lockfiles](#before-you-start-lockfiles). |
| Workflow: `curl: (6) Could not resolve host … ts.net` | The Tailscale step did not run or failed. Check the OAuth secrets and that the client is restricted to `tag:warden-ci`. |
| Workflow: `curl: (28) … timed out` or `connection refused` | The policy grant does not cover the port Warden is served on, or `tailscale serve` is not running on the host. |
| Workflow: `401` | `WARDEN_TOKEN` is wrong or the token was revoked. Generate a new token under **Project → Settings**. |
| Workflow: `422` | The file sent is not a Trivy JSON report or a CycloneDX SBOM. Check the Trivy step's output. |
| Workflow: `200` with `"deduplicated": true` | Not an error: the dependencies did not change since the last inventory. |
