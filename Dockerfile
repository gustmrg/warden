# Imagem única: binário Go (API + migrações embutidas) + painel (web/dist) + trivy/git para o modo pull.
# O stage de build do painel usa bookworm porque o TypeScript 7 e o Vite usam binários nativos glibc;
# o runtime final usa alpine mínimo sem Node.js nem node_modules.
ARG NODE_IMAGE=node:22-bookworm-slim
ARG GO_IMAGE=golang:1.26-alpine

FROM ${NODE_IMAGE} AS web
RUN npm install -g pnpm@10
WORKDIR /web
COPY web/package.json web/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ .
RUN pnpm build

FROM ${GO_IMAGE} AS api
WORKDIR /api
COPY api/go.mod api/go.sum ./
RUN go mod download
COPY api/ .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/warden ./cmd/warden

FROM aquasec/trivy:0.58.1 AS trivy

FROM alpine:3.21
RUN apk add --no-cache git ca-certificates \
  && adduser -D -u 1000 warden
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
WORKDIR /app
ENV WEB_DIST_DIR=/app/web \
    TRIVY_CACHE_DIR=/tmp/trivy-cache
COPY --from=api /out/warden /app/warden
COPY --from=web /web/dist /app/web
USER warden
EXPOSE 3001
CMD ["/app/warden"]
