#!/usr/bin/env bash
# Самоподписанный сертификат для узла «Лазейки».
#
# Использование:
#   ./generate-cert.sh <домен-или-IP> [каталог]
#
# Примеры:
#   ./generate-cert.sh node.example.org
#   ./generate-cert.sh 203.0.113.10 /var/lib/lazeyka/data/certs
#
# Сертификат кладётся как server.crt/server.key — именно эти имена читает
# сервер. Уже существующие файлы не перезаписываются без --force.
# Для настоящего домена лучше Let's Encrypt; самоподписанный годится, когда
# клиенты подключаются по IP или не проверяют цепочку.
set -euo pipefail

FORCE=0
ARGS=()
for a in "$@"; do
    case "$a" in
        --force) FORCE=1 ;;
        *) ARGS+=("$a") ;;
    esac
done

NAME="${ARGS[0]:-}"
DIR="${ARGS[1]:-/var/lib/lazeyka/data/certs}"

if [[ -z "$NAME" ]]; then
    echo "нужен домен или IP: $0 <домен-или-IP> [каталог]" >&2
    exit 2
fi
if ! command -v openssl >/dev/null 2>&1; then
    echo "нет openssl: sudo apt-get install -y openssl" >&2
    exit 1
fi
if [[ -e "$DIR/server.crt" && $FORCE -ne 1 ]]; then
    echo "сертификат уже есть: $DIR/server.crt (перезаписать: --force)" >&2
    exit 1
fi

mkdir -p "$DIR"
umask 077

# SAN: домен, а для IP — ещё и IP:адрес, иначе современные клиенты ругаются.
SAN="DNS:${NAME}"
if [[ "$NAME" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    SAN="IP:${NAME}"
fi

TMP_CNF="$(mktemp)"
trap 'rm -f "$TMP_CNF"' EXIT
cat >"$TMP_CNF" <<EOF
[req]
distinguished_name = dn
x509_extensions = v3
prompt = no
[dn]
CN = ${NAME}
O = Lazeyka
[v3]
subjectAltName = ${SAN}
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
EOF

openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 825 \
    -keyout "$DIR/server.key" -out "$DIR/server.crt" -config "$TMP_CNF" >/dev/null 2>&1

chmod 600 "$DIR/server.key"
chmod 644 "$DIR/server.crt"

echo "готово:"
echo "  $DIR/server.crt"
echo "  $DIR/server.key"
openssl x509 -in "$DIR/server.crt" -noout -subject -dates -ext subjectAltName
