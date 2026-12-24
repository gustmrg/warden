# Single image: Go binary (API + embedded migrations) + dashboard (web/dist) + trivy/git for pull mode.
# The dashboard and Go stages run on the build platform and cross-compile, so multi-arch builds
# don't emulate Node or Go. The dashboard stage uses bookworm because TypeScript 7 and Vite ship
# glibc native binaries; the runtime is a minimal alpine without Node.js or node_modules.
ARG NODE_IMAGE=node:22-bookworm-slim
ARG GO_IMAGE=golang:1.26-alpine

FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS web
RUN npm install -g pnpm@10
WORKDIR /web
COPY web/package.json web/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ .
RUN pnpm build

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS api
WORKDIR /api
COPY api/go.mod api/go.sum ./
RUN go mod download
COPY api/ .
# Declared after the download: build args invalidate the cache of every RUN below them.
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X warden/api/internal/httpapi.Version=${VERSION}" -o /out/warden ./cmd/warden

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
