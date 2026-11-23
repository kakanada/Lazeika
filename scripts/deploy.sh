#!/usr/bin/env bash
set -euo pipefail
# Usage: ./scripts/deploy.sh user@host
HOST="${1:?user@host}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ssh "$HOST" "mkdir -p ~/myproxy"
rsync -az --delete --exclude bin --exclude server-data --exclude client-data --exclude .git "$ROOT/" "$HOST:~/myproxy/"
ssh "$HOST" "cd ~/myproxy && sudo docker compose up -d --build"
echo "deployed $HOST"
echo "admin password: ssh $HOST sudo cat /root/myproxy/server-data/admin.password 2>/dev/null || ssh $HOST cat ~/myproxy/server-data/admin.password"
echo "management key: ssh $HOST cat ~/myproxy/server-data/management.key"
