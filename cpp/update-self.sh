#!/bin/sh
# Обновление ПО узла с узла-источника (по умолчанию 45.83.26.150).
# База, слоты, ключи и настройки в data/ не трогаются.
# Время в update.log — всегда UTC (ISO-8601 с Z), местное не пишем.
set -eu
BASE="${1:-https://llight3d.ru:18443}"
ROOT="${MYPROXY_ROOT:-/home/agent/myproxy}"
TMP=$(mktemp -d)
LOG="$ROOT/update.log"
trap 'rm -rf "$TMP"' EXIT
echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') обновление с $BASE" >> "$LOG"

curl -fsS --max-time 60 "$BASE/api/v1/release" -o "$TMP/bin.new"
curl -fsS --max-time 20 "$BASE/api/v1/release.sha256" -o "$TMP/sha.txt"
WANT=$(cut -d' ' -f1 < "$TMP/sha.txt")
GOT=$(sha256sum "$TMP/bin.new" | cut -d' ' -f1)
if [ "$WANT" != "$GOT" ]; then
  echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') контрольная сумма не сошлась" >> "$LOG"
  exit 2
fi

mkdir -p "$ROOT/web/panel"
for f in admin.html portal.html leaflet.css leaflet.js icon.svg; do
  curl -fsS --max-time 20 "$BASE/panel/$f" -o "$ROOT/web/panel/$f" || true
done

chmod +x "$TMP/bin.new"
cp "$ROOT/myproxy-server-cpp" "$TMP/bin.old"

sudo -n systemctl stop myproxy
cp "$TMP/bin.new" "$ROOT/myproxy-server-cpp"
chmod +x "$ROOT/myproxy-server-cpp"
if sudo -n systemctl start myproxy; then
  sleep 1
  if systemctl is-active --quiet myproxy; then
    echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') обновлено, служба работает" >> "$LOG"
    exit 0
  fi
fi
echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') запуск не удался, возвращаю прежний файл" >> "$LOG"
cp "$TMP/bin.old" "$ROOT/myproxy-server-cpp"
chmod +x "$ROOT/myproxy-server-cpp"
sudo -n systemctl start myproxy || true
exit 3
