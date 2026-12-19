# @warden/web

Warden web dashboard: a React + Vite + TypeScript SPA styled with Tailwind CSS v4 and shadcn/ui (Radix).

## Development

```bash
pnpm install
pnpm dev      # http://localhost:5173
pnpm build    # type check + production build
pnpm lint     # oxlint
pnpm preview  # preview production build
```

During local development, Vite proxies `/api` requests to `http://localhost:3001` (see [vite.config.ts](vite.config.ts)). Set `VITE_API_URL` if your API runs on a different host or port.

## Current State

The dashboard connects to the local Warden API ([src/lib/api.ts](src/lib/api.ts)) for core pilot workflows:

- **Live API data**: projects, dependency inventories, ingest token management, prioritized vulnerability queue, finding triage (`accepted`, `not_applicable`, reopen) with audit history, vulnerability source sync status, and opt-in **Security scans** (SARIF findings, HTTP/TLS posture audits, OWASP ZAP scan runs, and **Project → Settings → Security targets (optional)**).
- **Authentication**: `/login` offers Google SSO and, when the API runs with `AUTH_DEV_LOGIN=true` (the default in `api/.env.example`), an email-only **Dev login**. The session lives in an HttpOnly cookie; [src/providers/session.tsx](src/providers/session.tsx) loads the user from `/api/v1/auth/me`. Role checks in [src/lib/domain.ts](src/lib/domain.ts) only shape the UI; the API enforces RBAC.
- **What's new**: **What's new** reads `/api/v1/activity` and lists finding changes in the projects you can read: new and reopened findings, CISA KEV additions, EPSS spikes, available fixes, and resolutions. Opening the page marks the newest shown change as seen with `POST /api/v1/activity/seen`; the sidebar badge counts changes since then and refreshes on live updates.
- **Reports**: **Reports** (maintainers and admins) reads `/api/v1/reports/summary` and downloads CSV/PDF from `/api/v1/reports/export`. The API computes every metric, so the page and the exports always match.
- **Unrouted pages**: the secrets page has no backend yet. It stays in `src/pages/` with mock data from `src/mocks/data.ts` and `simulateAction()` from [src/lib/simulate.ts](src/lib/simulate.ts), but is not routed.

## Structure

```text
src/
├── components/
│   ├── ui/          # Editable shadcn/ui primitives
│   ├── layout/      # App shell, navigation, user menu, and Warden logo
│   └── ...          # Domain components (tags, finding rows, filters, markdown)
├── lib/
│   ├── api.ts       # HTTP client and DTO mappers for the Warden API
│   ├── domain.ts    # Client-side SLA helpers, queue sorting, and role checks
│   ├── dates.ts     # Date formatting and relative time helpers
│   └── simulate.ts  # Toast placeholder for unimplemented actions
├── mocks/           # Mock data for views without a backend yet
├── pages/           # Route views (vulnerabilities, finding detail, projects, sources, etc.)
├── providers/       # Theme and session/data providers
└── types/domain.ts  # Shared domain TypeScript interfaces
```

Visual design tokens live in [src/index.css](src/index.css), mapped directly to shadcn/ui CSS variables (`--primary`, `--background`, etc.).
