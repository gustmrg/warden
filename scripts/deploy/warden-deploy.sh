#!/usr/bin/env bash
# Updates a compose.prod.yml deployment to the latest stable release. See docs/deploy.md.
set -euo pipefail

WARDEN_DIR="${WARDEN_DIR:-$HOME/warden}"
BACKUP_DIR="${BACKUP_DIR:-$HOME/warden-backups}"
STATE_DIR="${STATE_DIR:-$HOME/.local/state/warden-deploy}"
KEEP_BACKUPS="${KEEP_BACKUPS:-5}"
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-120}"
WORKER_BIN="${WORKER_BIN:-}"
WORKER_UNIT="${WORKER_UNIT:-warden-worker.service}"
DEPLOY_WEBHOOK_URL="${DEPLOY_WEBHOOK_URL:-}"
IMAGE="ghcr.io/gustmrg/warden"

log() { echo "$*"; }

notify() {
  log "$1"
  [[ -n "$DEPLOY_WEBHOOK_URL" ]] || return 0
  curl -fsS -m 10 -H 'Content-Type: application/json' \
    -d "{\"content\":\"[$(hostname)] $1\"}" "$DEPLOY_WEBHOOK_URL" >/dev/null ||
    log "Could not send the deploy notification."
}

compose() { docker compose -f "$WARDEN_DIR/compose.prod.yml" --project-directory "$WARDEN_DIR" "$@"; }

env_version() { sed -n 's/^WARDEN_VERSION=//p' "$WARDEN_DIR/.env" | tail -1; }

set_env_version() {
  if grep -q '^WARDEN_VERSION=' "$WARDEN_DIR/.env"; then
    sed -i "s/^WARDEN_VERSION=.*/WARDEN_VERSION=$1/" "$WARDEN_DIR/.env"
  else
    echo "WARDEN_VERSION=$1" >>"$WARDEN_DIR/.env"
  fi
}

# Betas (vX.Y.Z-beta.N) are never deployed automatically.
latest_release() {
  git -C "$WARDEN_DIR" ls-remote --tags --refs origin 'v*' |
    sed -n 's|.*refs/tags/v\([0-9]*\.[0-9]*\.[0-9]*\)$|\1|p' | sort -V | tail -1
}

is_newer() { [[ "$1" != "$2" && "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1)" == "$1" ]]; }

wait_healthy() {
  local port url deadline
  port="$(sed -n 's/^WARDEN_PORT=//p' "$WARDEN_DIR/.env" | tail -1)"
  url="http://127.0.0.1:${port:-3001}/health"
  deadline=$((SECONDS + HEALTH_TIMEOUT))
  while ((SECONDS < deadline)); do
    if curl -fsS -m 5 "$url" 2>/dev/null | grep -q '"db":"connected"'; then
      return 0
    fi
    sleep 3
  done
  return 1
}

worker_busy() {
  local pid
  pid="$(systemctl --user show -p MainPID --value "$WORKER_UNIT")"
  # The worker runs the agent CLI and git as child processes while a run is active.
  [[ "$pid" != 0 ]] && pgrep -P "$pid" >/dev/null
}

# Restarting cancels an active run, so it waits until the worker is idle.
restart_worker_when_idle() {
  if worker_busy; then
    touch "$STATE_DIR/worker-restart-pending"
    log "Worker is busy. It restarts on a later check."
    return
  fi
  systemctl --user restart "$WORKER_UNIT"
  rm -f "$STATE_DIR/worker-restart-pending"
  log "Worker restarted."
}

install_worker() {
  local version="$1" container
  container="$(docker create "$IMAGE:$version")"
  docker cp "$container:/app/warden" "$WORKER_BIN.new"
  docker rm "$container" >/dev/null
  chmod 755 "$WORKER_BIN.new"
  mv -f "$WORKER_BIN.new" "$WORKER_BIN"
  restart_worker_when_idle
}

rollback() {
  local previous="$1" failed="$2" dump="$3" env_backup="$4"
  log "Rolling back to $previous."
  if ! (
    set -e
    compose stop api
    # Migrations only move forward, so the database returns to the pre-deploy dump.
    compose exec -T postgres psql -q -v ON_ERROR_STOP=1 -U warden -d warden \
      -c 'DROP SCHEMA public CASCADE; CREATE SCHEMA public;'
    compose exec -T postgres pg_restore -U warden -d warden --no-owner --exit-on-error <"$dump"
    cp "$env_backup" "$WARDEN_DIR/.env"
    git -C "$WARDEN_DIR" checkout -q "v$previous"
    compose up -d
  ); then
    notify "Warden $failed failed its health check, and the rollback to $previous did not complete. Check the host. Dump: $dump"
  elif wait_healthy; then
    notify "Warden $failed failed its health check. Rolled back to $previous and restored the database. Delete $STATE_DIR/failed-version to retry $failed."
  else
    notify "Warden $failed failed its health check, and $previous is not healthy after the rollback. Check the host. Dump: $dump"
  fi
}

prune() {
  local keep_current="$1" keep_previous="$2"
  for prefix in pre- env-pre- warden-worker-; do
    # shellcheck disable=SC2012
    ls -1t "$BACKUP_DIR"/"$prefix"* 2>/dev/null | tail -n +"$((KEEP_BACKUPS + 1))" | xargs -r rm -f
  done
  docker images "$IMAGE" --format '{{.Tag}}' |
    grep -vxF -e "$keep_current" -e "$keep_previous" |
    sed "s|^|$IMAGE:|" | xargs -r docker rmi >/dev/null 2>&1 || true
}

main() {
  mkdir -p "$STATE_DIR" "$BACKUP_DIR"
  exec 9>"$STATE_DIR/lock"
  flock -n 9 || { log "Another deploy is running."; exit 0; }

  if [[ -n "$WORKER_BIN" && -f "$STATE_DIR/worker-restart-pending" ]]; then
    restart_worker_when_idle
  fi

  local current latest
  current="$(env_version)"
  [[ -n "$current" ]] || { log "Set WARDEN_VERSION in $WARDEN_DIR/.env first."; exit 1; }
  latest="$(latest_release)"
  [[ -n "$latest" ]] || { log "No release tags found."; exit 1; }

  is_newer "$latest" "$current" || exit 0
  if [[ "$(cat "$STATE_DIR/failed-version" 2>/dev/null)" == "$latest" ]]; then
    exit 0
  fi
  if [[ -n "$(git -C "$WARDEN_DIR" status --porcelain --untracked-files=no)" ]]; then
    notify "Warden $latest is available, but $WARDEN_DIR has local changes. Skipping the deploy."
    exit 1
  fi

  log "Deploying Warden $latest (current: $current)."
  git -C "$WARDEN_DIR" fetch -q --tags origin
  # The tag is pushed a few minutes before the image is published. Retry on the next check.
  if ! WARDEN_VERSION="$latest" compose pull -q api; then
    log "Image $IMAGE:$latest is not available yet."
    exit 0
  fi

  local stamp dump env_backup
  stamp="$(date +%Y%m%d-%H%M%S)"
  dump="$BACKUP_DIR/pre-$latest-$stamp.dump"
  env_backup="$BACKUP_DIR/env-pre-$latest-$stamp"
  compose exec -T postgres pg_dump -U warden -Fc warden >"$dump"
  cp "$WARDEN_DIR/.env" "$env_backup"
  chmod 600 "$env_backup"
  if [[ -n "$WORKER_BIN" && -f "$WORKER_BIN" ]]; then
    cp "$WORKER_BIN" "$BACKUP_DIR/warden-worker-$current"
  fi

  git -C "$WARDEN_DIR" checkout -q "v$latest"
  set_env_version "$latest"
  compose up -d

  if ! wait_healthy; then
    echo "$latest" >"$STATE_DIR/failed-version"
    rollback "$current" "$latest" "$dump" "$env_backup"
    exit 1
  fi
  rm -f "$STATE_DIR/failed-version"

  if [[ -n "$WORKER_BIN" ]]; then
    install_worker "$latest" || notify "Warden $latest is running, but the worker update failed."
  fi
  prune "$latest" "$current"
  notify "Warden updated from $current to $latest."
}

main "$@"
