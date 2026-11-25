# Imagem única: API + painel (web/dist servido pela própria API) + trivy/git para o modo pull.
# Build no próprio host (arm64 no Raspberry Pi ou amd64); bookworm em vez de alpine porque
# o TypeScript 7 e o Vite usam binários nativos publicados para glibc.
ARG NODE_IMAGE=node:22-bookworm-slim

FROM ${NODE_IMAGE} AS web
RUN npm install -g pnpm@10
WORKDIR /web
COPY web/package.json web/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ .
RUN pnpm build

FROM ${NODE_IMAGE} AS api
RUN npm install -g pnpm@10
WORKDIR /api
COPY api/package.json api/pnpm-lock.yaml api/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY api/ .
RUN pnpm build && pnpm prune --prod

FROM aquasec/trivy:0.58.1 AS trivy

FROM ${NODE_IMAGE}
RUN apt-get update \
  && apt-get install -y --no-install-recommends git ca-certificates \
  && rm -rf /var/lib/apt/lists/*
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
WORKDIR /app
ENV NODE_ENV=production \
    WEB_DIST_DIR=/app/web
COPY --from=api /api/package.json ./
COPY --from=api /api/node_modules ./node_modules
COPY --from=api /api/dist ./dist
COPY --from=api /api/drizzle ./drizzle
COPY --from=web /web/dist ./web
USER node
EXPOSE 3001
CMD ["sh", "-c", "node dist/db/migrate.js && exec node dist/index.js"]
