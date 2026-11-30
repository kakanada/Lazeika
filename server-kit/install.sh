#!/usr/bin/env bash
# Установка узла «Лазейки» на чистую Ubuntu/Debian.
#
# Что делает:
#   1. ставит зависимости (сборка + Qt6 Core, OpenSSL, SQLite);
#   2. собирает сервер из исходников или берёт готовый бинарник;
#   3. создаёт каталоги, пользователя, страницы панели и кабинета;
#   4. делает самоподписанный сертификат (если нет своего);
#   5. ставит и запускает службу systemd myproxy;
#   6. проверяет, что узел отвечает, и печатает адреса и одноразовый пароль.
#
# Запуск (от root):
#   sudo ./install.sh                      # домен/IP определится сам
#   sudo DOMAIN=node.example.org ./install.sh
#   sudo PUBLIC_IP=203.0.113.10 PORT=18443 ./install.sh
#
# Переменные окружения:
#   PREFIX=/opt/lazeyka          куда ставить программу и страницы
#   DATA_DIR=/var/lib/lazeyka    каталог данных (база, ключи, сертификат)
#   PORT=18443                   порт TLS для клиентов
#   MANAGE_PORT=19090            локальный порт управления (только 127.0.0.1)
#   SERVICE_USER=lazeyka         системный пользователь службы
#   DOMAIN=""                    TLS-имя; пусто — возьмётся PUBLIC_IP
#   PUBLIC_IP=""                 адрес узла; пусто — первый IPv4 машины
#   BINARY=""                    готовый myproxy-server; пусто — собрать
#   SRC_DIR=""                   каталог cpp/ с Makefile (по умолчанию ../cpp)
#   WITH_SYSTEMD=1               ставить службу systemd (0 — только файлы)
#   ALLOW_APT=1                  ставить пакеты через apt (0 — не трогать систему)
#   START_NOW=1                  при WITH_SYSTEMD=0 запустить узел в фоне
#
# Ставить на боевой сервер можно и без прав root только тестовым режимом
# (WITH_SYSTEMD=0), но настоящая служба ставится от root.
set -euo pipefail

PREFIX="${PREFIX:-/opt/lazeyka}"
DATA_DIR="${DATA_DIR:-/var/lib/lazeyka}"
PORT="${PORT:-18443}"
MANAGE_PORT="${MANAGE_PORT:-19090}"
SERVICE_USER="${SERVICE_USER:-lazeyka}"
SERVICE_GROUP="${SERVICE_GROUP:-$SERVICE_USER}"
DOMAIN="${DOMAIN:-}"
PUBLIC_IP="${PUBLIC_IP:-}"
BINARY="${BINARY:-}"
SRC_DIR="${SRC_DIR:-}"
WITH_SYSTEMD="${WITH_SYSTEMD:-1}"
ALLOW_APT="${ALLOW_APT:-1}"
START_NOW="${START_NOW:-1}"
KIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

say() { printf '\n[kit] %s\n' "$*"; }
die() { printf '\n[kit] ОШИБКА: %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 || "$WITH_SYSTEMD" == "0" ]] || die "запустите от root: sudo ./install.sh"

# --- 1. Зависимости ---------------------------------------------------------
need_pkgs=(curl openssl ca-certificates)
build_pkgs=(build-essential pkg-config libssl-dev libsqlite3-dev qt6-base-dev)
if [[ "$ALLOW_APT" == "1" ]]; then
    command -v apt-get >/dev/null || die "нужен apt-get (Ubuntu/Debian)"
    say "ставлю зависимости (это может занять пару минут)"
    apt-get update -y
    DEBIAN_FRONTEND=noninteractive apt-get install -y "${need_pkgs[@]}" "${build_pkgs[@]}"
else
    say "ALLOW_APT=0: пакеты не ставлю, проверяю только наличие curl/openssl"
    command -v curl >/dev/null || die "нет curl"
    command -v openssl >/dev/null || die "нет openssl"
fi

# --- 2. Бинарник ------------------------------------------------------------
if [[ -z "$BINARY" ]]; then
    if [[ -z "$SRC_DIR" ]]; then
        for cand in "$KIT_DIR/../cpp" "$KIT_DIR/cpp" "$PWD/cpp" "$PWD"; do
            if [[ -f "$cand/Makefile" && -f "$cand/src/server.cpp" ]]; then
                SRC_DIR="$(cd "$cand" && pwd)"
                break
            fi
        done
    fi
    [[ -n "$SRC_DIR" ]] || die "не нашёл исходники cpp/ (укажите SRC_DIR=... или BINARY=...)"
    say "собираю сервер в $SRC_DIR (make -j1)"
    ( cd "$SRC_DIR" && make -j1 )
    BINARY="$SRC_DIR/build/myproxy-server"
fi
[[ -x "$BINARY" ]] || die "нет исполняемого бинарника: $BINARY"

# --- 3. Пользователь и каталоги --------------------------------------------
if [[ "$WITH_SYSTEMD" == "1" ]]; then
    if ! id "$SERVICE_USER" >/dev/null 2>&1; then
        say "создаю системного пользователя $SERVICE_USER"
        useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
    fi
    usermod --home "$DATA_DIR" "$SERVICE_USER" >/dev/null 2>&1 || true
else
    SERVICE_USER="${SERVICE_USER:-$(id -un)}"
    SERVICE_GROUP="${SERVICE_GROUP:-$(id -gn)}"
fi

say "раскладываю файлы: $PREFIX"
install -d -m 0755 "$PREFIX" "$PREFIX/web/panel" "$PREFIX/web/decoy/assets"
install -d -m 0755 "$DATA_DIR" "$DATA_DIR/data" "$DATA_DIR/data/certs"
install -m 0755 "$BINARY" "$PREFIX/myproxy-server"
install -m 0755 "$KIT_DIR/generate-cert.sh" "$KIT_DIR/check.sh" "$PREFIX/"
install -m 0644 "$KIT_DIR/README.md" "$KIT_DIR/VERSION" "$KIT_DIR/LICENSE" "$PREFIX/"
install -m 0644 "$KIT_DIR"/web/panel/* "$PREFIX/web/panel/"
install -m 0644 "$KIT_DIR"/web/decoy/index.html "$PREFIX/web/decoy/"
install -m 0644 "$KIT_DIR"/web/decoy/assets/* "$PREFIX/web/decoy/assets/"

# --- 4. Сертификат ----------------------------------------------------------
if [[ -z "$DOMAIN" ]]; then
    if [[ -z "$PUBLIC_IP" ]]; then
        PUBLIC_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
    fi
    [[ -n "$PUBLIC_IP" ]] || die "не определил адрес: задайте DOMAIN=... или PUBLIC_IP=..."
    DOMAIN="$PUBLIC_IP"
fi
if [[ -z "$PUBLIC_IP" ]]; then PUBLIC_IP="$DOMAIN"; fi
if [[ -e "$DATA_DIR/data/certs/server.crt" ]]; then
    say "сертификат уже есть: $DATA_DIR/data/certs/server.crt"
else
    say "делаю самоподписанный сертификат для $DOMAIN"
    "$PREFIX/generate-cert.sh" "$DOMAIN" "$DATA_DIR/data/certs"
fi
chown -R "$SERVICE_USER:$SERVICE_GROUP" "$DATA_DIR" 2>/dev/null || true

# --- 5. Служба или ручной запуск -------------------------------------------
RUN_CMD="$PREFIX/myproxy-server -data $DATA_DIR/data -listen :$PORT -manage 127.0.0.1:$MANAGE_PORT -web $PREFIX/web -peer-port $PORT -domain $DOMAIN -ip $PUBLIC_IP"
if [[ "$WITH_SYSTEMD" == "1" ]]; then
    UNIT=/etc/systemd/system/myproxy.service
    say "ставлю службу systemd myproxy"
    sed -e "s|@@PREFIX@@|$PREFIX|g" \
        -e "s|@@DATA_DIR@@|$DATA_DIR|g" \
        -e "s|@@PORT@@|$PORT|g" \
        -e "s|@@MANAGE_PORT@@|$MANAGE_PORT|g" \
        -e "s|@@USER@@|$SERVICE_USER|g" \
        -e "s|@@GROUP@@|$SERVICE_GROUP|g" \
        -e "s|@@DOMAIN@@|$DOMAIN|g" \
        -e "s|@@IP@@|$PUBLIC_IP|g" \
        "$KIT_DIR/systemd/myproxy.service" >"$UNIT"
    systemctl daemon-reload
    systemctl enable myproxy >/dev/null
    systemctl restart myproxy
    ok=0
    for _ in $(seq 1 20); do
        if curl -sk --max-time 2 "https://127.0.0.1:$PORT/api/v1/version" | grep -q '"version"'; then ok=1; break; fi
        sleep 1
    done
    [[ $ok -eq 1 ]] || { journalctl -u myproxy -n 30 --no-pager; die "служба не отвечает, смотрите журнал выше"; }
else
    cat >"$PREFIX/run.sh" <<EOF
#!/bin/sh
# Ручной запуск узла (режим без systemd, например для проверки установки).
exec $RUN_CMD
EOF
    chmod 0755 "$PREFIX/run.sh"
    if [[ "$START_NOW" == "1" ]]; then
        say "запускаю узел в фоне (ручной режим)"
        nohup "$PREFIX/run.sh" >"$DATA_DIR/node.log" 2>&1 &
        echo $! >"$DATA_DIR/node.pid"
        sleep 2
        curl -sk --max-time 3 "https://127.0.0.1:$PORT/api/v1/version" || true
        echo
    fi
fi

# --- 6. Итог ----------------------------------------------------------------
PW=""
if [[ "$WITH_SYSTEMD" == "1" ]]; then
    PW="$(journalctl -u myproxy --no-pager -n 200 2>/dev/null | sed -n 's/.*admin password shown once: //p' | tail -1)"
fi
say "готово. Версия $(cat "$PREFIX/VERSION")"
cat <<EOF

  Панель:    https://${DOMAIN}:${PORT}/admin
  Кабинет:   https://${DOMAIN}:${PORT}/portal
  Данные:    ${DATA_DIR}/data (база, слоты, ключи, сертификат)
  Программа: ${PREFIX}
  Проверка:  ${PREFIX}/check.sh
EOF
if [[ -n "$PW" ]]; then
    cat <<EOF

  Пароль администратора (показан один раз, сохраните):
      ${PW}
EOF
fi
cat <<EOF

  Дальше:
    - откройте панель, войдите под admin и этим паролем;
    - задайте «Адрес подключения клиентов», домены и профили;
    - создайте клиента и слоты, скачайте ключ/QR в кабинете;
    - порт ${PORT}/tcp должен быть открыт в файрволе (443 и чужие службы не трогайте).
EOF
