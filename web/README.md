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
- **Simulated authentication**: the `/login` page temporarily replaces OIDC login with a local role switcher (admin, maintainer, reader) backed by `src/mocks/data.ts` and persisted in `localStorage`. Use **Sign out** in the user menu to switch roles.
- **Placeholder actions**: views whose backend endpoints are not implemented yet (such as alert rules, member management, and reports export) trigger `simulateAction()` ([src/lib/simulate.ts](src/lib/simulate.ts)).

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
├── mocks/           # Local user profiles for the temporary login switcher
├── pages/           # Route views (vulnerabilities, finding detail, projects, sources, etc.)
├── providers/       # Theme and session/data providers
└── types/domain.ts  # Shared domain TypeScript interfaces
```

Visual design tokens live in [src/index.css](src/index.css), mapped directly to shadcn/ui CSS variables (`--primary`, `--background`, etc.).
