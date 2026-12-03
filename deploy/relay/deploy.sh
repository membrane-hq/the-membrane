#!/usr/bin/env bash
# Deploy Membrane attestation relay to <deploy-host>. Idempotent.
#
# Usage: ./deploy.sh [ssh-host]   (required: your deploy host)
set -euo pipefail

HOST="${1:?usage: $(basename "$0") <ssh-host>}"
REMOTE_DIR="/opt/membrane/relay"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "==> Deploying Membrane relay to ${HOST}:${REMOTE_DIR}"

ssh -o BatchMode=yes "$HOST" "mkdir -p '$REMOTE_DIR'"

rsync -az --delete \
  --include='docker-compose.yml' \
  --include='config.toml' \
  --exclude='*' \
  "$SCRIPT_DIR/" "$HOST:$REMOTE_DIR/"

ssh -o BatchMode=yes "$HOST" "
  set -euo pipefail
  if ! docker compose version >/dev/null 2>&1; then
    echo '==> docker compose plugin missing; installing (apt)'
    apt-get update -qq && apt-get install -y -qq docker-compose-v2
  fi
  cd '$REMOTE_DIR'
  docker compose -p membrane up -d --pull always
  docker compose -p membrane ps
"

echo "==> Done. Membrane relay listening on ${HOST}:7778"
echo "    Tailnet: ws://${HOST}:7778"
echo "    Public:  wss://relay.example.com (after tunnel + DNS)"
