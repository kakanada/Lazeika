#!/usr/bin/env bash
# Проверка установленного узла «Лазейки».
#
#   /opt/lazeyka/check.sh
#
# Код возврата: 0 — всё в порядке, 1 — есть проблемы (подробности выше).
# Переменные: PREFIX, DATA_DIR, PORT (по умолчанию как в install.sh).
set -u

PREFIX="${PREFIX:-/opt/lazeyka}"
DATA_DIR="${DATA_DIR:-/var/lib/lazeyka}"
PORT="${PORT:-18443}"
MANAGE_PORT="${MANAGE_PORT:-19090}"
SERVICE_NAME="${SERVICE_NAME:-myproxy}"
PROBLEMS=0

ok() { printf '  [ ok ] %s\n' "$*"; }
bad() { printf '  [FAIL] %s\n' "$*"; PROBLEMS=$((PROBLEMS + 1)); }

echo "Проверка узла «Лазейки»"
echo "  программа: $PREFIX"
echo "  данные:    $DATA_DIR"
echo "  порт:      $PORT"
echo

echo "1. Файлы и служба"
if [[ -x "$PREFIX/myproxy-server" ]]; then ok "бинарник на месте"; else bad "нет $PREFIX/myproxy-server"; fi
if [[ -f "$DATA_DIR/data/node.db" ]]; then ok "база узла на месте"; else bad "нет $DATA_DIR/data/node.db (узел ещё не запускался?)"; fi
if [[ -f "$DATA_DIR/data/management.key" ]]; then ok "ключ управления на месте"; else bad "нет management.key"; fi
if systemctl list-unit-files 2>/dev/null | grep -q "^${SERVICE_NAME}\.service"; then
    if systemctl is-active --quiet "$SERVICE_NAME"; then ok "служба $SERVICE_NAME активна"; else bad "служба $SERVICE_NAME не активна"; fi
else
    if pgrep -f "$PREFIX/myproxy-server" >/dev/null 2>&1; then ok "процесс узла запущен (без systemd)"; else bad "узел не запущен"; fi
fi

echo
echo "2. Ответы узла"
VER_JSON="$(curl -sk --max-time 4 "https://127.0.0.1:$PORT/api/v1/version" || true)"
if [[ -n "$VER_JSON" ]]; then
    ok "версия: $VER_JSON"
    if [[ -f "$PREFIX/VERSION" ]] && ! grep -q "$(sed -n 's/.*"version":"\([^"]*\)".*/\1/p' <<<"$VER_JSON")" "$PREFIX/VERSION"; then
        bad "версия службы не совпадает с $PREFIX/VERSION ($(cat "$PREFIX/VERSION"))"
    fi
else
    bad "нет ответа /api/v1/version"
fi
for p in "/admin" "/portal" "/panel/leaflet.js"; do
    CODE="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 4 "https://127.0.0.1:$PORT$p" || echo 000)"
    if [[ "$CODE" == "200" ]]; then ok "страница $p — 200"; else bad "страница $p — $CODE"; fi
done
LOCAL_CODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "http://127.0.0.1:$MANAGE_PORT/api/v1/version" || echo 000)"
if [[ "$LOCAL_CODE" == "200" ]]; then ok "локальный порт управления — 200"; else bad "локальный порт управления — $LOCAL_CODE"; fi

echo
echo "3. Сертификат"
CRT="$DATA_DIR/data/certs/server.crt"
if [[ -f "$CRT" ]]; then
    SUBJ="$(openssl x509 -in "$CRT" -noout -subject 2>/dev/null | sed 's/^subject=//')"
    DATES="$(openssl x509 -in "$CRT" -noout -dates 2>/dev/null | tr '\n' ' ')"
    ok "сертификат: $SUBJ"
    ok "$DATES"
    if openssl x509 -in "$CRT" -noout -checkend $((30 * 86400)) >/dev/null 2>&1; then
        ok "срок действия больше 30 дней"
    else
        bad "сертификат истекает в ближайшие 30 дней"
    fi
else
    bad "нет $CRT"
fi
if [[ -f "$DATA_DIR/data/certs/server.key" ]]; then
    MODE="$(stat -c '%a' "$DATA_DIR/data/certs/server.key" 2>/dev/null)"
    case "${MODE:-999}" in
        400|600|0400|0600) ok "права на ключ: $MODE" ;;
        *) bad "ключ доступен лишним: $MODE (нужно 600)" ;;
    esac
else
    bad "нет server.key"
fi

echo
echo "4. Диск и журнал"
if [[ -d "$DATA_DIR" ]]; then
    ok "свободно на разделе данных: $(df -h "$DATA_DIR" | awk 'NR==2{print $4}')"
    ok "размер каталога данных: $(du -sh "$DATA_DIR" 2>/dev/null | awk '{print $1}')"
fi
if [[ -f "$DATA_DIR/../update.log" ]]; then
    echo "  последние строки обновления:"
    tail -3 "$DATA_DIR/../update.log" | sed 's/^/    /'
elif [[ -f "$PREFIX/../update.log" ]]; then
    tail -3 "$PREFIX/../update.log" | sed 's/^/    /'
fi
if command -v journalctl >/dev/null 2>&1 && systemctl list-unit-files 2>/dev/null | grep -q "^${SERVICE_NAME}\.service"; then
    echo "  последние записи службы:"
    journalctl -u "$SERVICE_NAME" -n 5 --no-pager 2>/dev/null | sed 's/^/    /'
fi

echo
if [[ $PROBLEMS -eq 0 ]]; then
    echo "ИТОГ: проблем не найдено."
    exit 0
fi
echo "ИТОГ: проблем — $PROBLEMS. Смотрите строки [FAIL] выше."
exit 1
