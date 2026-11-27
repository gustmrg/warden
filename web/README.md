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

- **Live API data**: projects, dependency inventories, ingest token management, prioritized vulnerability queue, finding triage (`accepted`, `not_applicable`, reopen) with audit history, and vulnerability source sync status.
- **Authentication**: `/login` offers Google SSO and, when the API runs with `AUTH_DEV_LOGIN=true` (the default in `api/.env.example`), an email-only **Dev login**. The session lives in an HttpOnly cookie; [src/providers/session.tsx](src/providers/session.tsx) loads the user from `/api/v1/auth/me`. Role checks in [src/lib/domain.ts](src/lib/domain.ts) only shape the UI; the API enforces RBAC.
- **Reports**: **Reports** (maintainers and admins) reads `/api/v1/reports/summary` and downloads CSV/PDF from `/api/v1/reports/export`. The API computes every metric, so the page and the exports always match.
- **Leaked secrets**: **Secrets** reads `/api/v1/secret-findings` (filters live in the URL, so `?projectId=` links from Discord alerts open pre-filtered) and triages through `PATCH /api/v1/secret-findings/:id`. It refetches on live updates through `liveTick` from the session provider. CI setup and exceptions live in **Project → Settings → Leaked secrets**, and admins generate the fingerprint key under **Integrations**.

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
│   └── dates.ts     # Date formatting and relative time helpers
├── pages/           # Route views (vulnerabilities, finding detail, projects, sources, etc.)
├── providers/       # Theme and session/data providers
└── types/domain.ts  # Shared domain TypeScript interfaces
```

Visual design tokens live in [src/index.css](src/index.css), mapped directly to shadcn/ui CSS variables (`--primary`, `--background`, etc.).
