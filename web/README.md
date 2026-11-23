# @warden/web

Painel do Warden: SPA em React + Vite + TypeScript ([docs/projeto.md](../docs/projeto.md) §8), com UI em shadcn/ui (Radix + Tailwind CSS v4).

```bash
pnpm install
pnpm dev      # http://localhost:5173
pnpm build    # typecheck + build de produção
pnpm lint
```

## Estado atual

Implementa o protótipo ([`docs/prototipo.html`](../docs/prototipo.html)) com **dados mock** em `src/mocks/data.ts`:

- A tela `/login` substitui o login OIDC: você escolhe um usuário fictício (admin, mantenedor ou leitor) e ele fica salvo no `localStorage`. Para trocar de usuário, use **Sair** no menu do usuário.
- Decisões de triagem (risco aceito, não se aplica, reabrir) ficam só em memória (`src/providers/session.tsx`).
- A data "de hoje" está fixa em `src/lib/dates.ts` para os cálculos de SLA baterem com os dados mock.
- Ações sem backend chamam `simulateAction()` (`src/lib/simulate.ts`).

## Estrutura

```
src/
  components/ui/     componentes shadcn (código próprio, editável)
  components/        componentes de domínio (tags, linha de vulnerabilidade, blocos de página, layout)
  lib/domain.ts      regras: SLA, priorização da fila, papéis e permissões
  mocks/             dados fictícios
  pages/             uma pasta/arquivo por tela
  providers/         tema e sessão simulada (login, logout, decisões de triagem)
  types/domain.ts    tipos de domínio (candidatos a ir para `shared/` se o monorepo for adotado)
```

Os tokens visuais do protótipo estão em `src/index.css`; as variáveis do shadcn (`--primary`, `--background`...) apontam para eles.
