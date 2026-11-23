# Warden

Monitor de vulnerabilidades em dependências: mantém o inventário de dependências dos projetos, cruza com OSV, CISA KEV e EPSS e prioriza o que corrigir primeiro.

## Estrutura

```
docker-compose.yml  PostgreSQL local para desenvolvimento
docs/
  projeto.md        documento de concepção (produto, arquitetura, banco, fases)
  prototipo.html    protótipo navegável em HTML puro
api/                back-end (Fastify + TypeScript + Zod + Drizzle ORM), independente
web/                painel (React + Vite + TypeScript, shadcn/ui), independente
```

Os projetos `api/` e `web/` ficam em pastas separadas no mesmo repositório, cada um com seu próprio `package.json` (sem monorepo/workspaces).

## Subindo o ambiente local

### 1. Banco de dados (Postgres)

```bash
docker compose up -d
```

### 2. API

```bash
cd api
cp .env.example .env
pnpm install
pnpm db:push
pnpm dev
```

### 3. Painel

```bash
cd web
pnpm install
pnpm dev
```

Detalhes do painel em [web/README.md](web/README.md).
