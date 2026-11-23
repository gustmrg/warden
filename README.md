# Warden

Monitor de vulnerabilidades em dependências: mantém o inventário de dependências dos projetos, cruza com OSV, CISA KEV e EPSS e prioriza o que corrigir primeiro.

## Estrutura

```
docs/
  projeto.md       documento de concepção (produto, arquitetura, banco, fases)
  prototipo.html   protótipo navegável em HTML puro
web/               painel (React + Vite + TypeScript, shadcn/ui), hoje com dados mock
```

A API (`api/`) e os tipos compartilhados (`shared/`) ainda não existem. A decisão de organizar o repositório como monorepo (pnpm workspaces) está em aberto.

## Rodando o painel

```bash
cd web
pnpm install
pnpm dev
```

Detalhes em [web/README.md](web/README.md).
