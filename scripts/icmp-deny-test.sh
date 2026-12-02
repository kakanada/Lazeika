#!/bin/bash
# Проверка цепочки ICMP_WHITELIST: пакеты с постороннего адреса должны попасть
# в DROP, с адреса из белого списка — в ACCEPT. Пакеты отправляются из
# временного сетевого пространства имён, чтобы пройти INPUT по-настоящему.
set -u
NS=icmpwltest
HOST_IP=192.0.2.1
NS_IP=192.0.2.2
# Адрес из белого списка для проверки ACCEPT. По умолчанию — не собственный
# адрес узла: пакет с собственным адресом источника ядро отбрасывает как
# martian ещё до INPUT, и проверка не имеет смысла.
ALLOW_SRC=${1:-85.209.194.33}

cleanup() {
    ip netns del "$NS" 2>/dev/null
    ip link del vh0 2>/dev/null
}
cleanup

ip netns add "$NS" || exit 1
ip link add vh0 type veth peer name vp0 || { cleanup; exit 1; }
ip link set vp0 netns "$NS"
ip addr add "$HOST_IP/24" dev vh0
ip link set vh0 up
ip netns exec "$NS" ip addr add "$NS_IP/24" dev vp0
ip netns exec "$NS" ip link set vp0 up
ip netns exec "$NS" ip link set lo up
sleep 1

counter() { iptables -L ICMP_WHITELIST -n -v -x | awk -v t="$1" -v s="${2:-}" '
    $0 ~ t && (s == "" || $0 ~ s) { print $1; exit }'; }

drop_before=$(counter DROP)
allow_before=$(counter ACCEPT "$ALLOW_SRC")
echo "before: DROP=$drop_before ALLOW_WL=$allow_before"

ip netns exec "$NS" python3 /tmp/send-icmp.py 203.0.113.9 "$HOST_IP"
sleep 1
ip netns exec "$NS" python3 /tmp/send-icmp.py "$ALLOW_SRC" "$HOST_IP"
sleep 1

drop_after=$(counter DROP)
allow_after=$(counter ACCEPT "$ALLOW_SRC")
echo "after:  DROP=$drop_after ALLOW_WL=$allow_after"

if [ "${drop_after:-0}" -gt "${drop_before:-0}" ]; then
    echo "DENY_OK: посторонний адрес ушёл в DROP (+$((drop_after - drop_before)))"
else
    echo "DENY_FAIL"
fi
if [ "${allow_after:-0}" -gt "${allow_before:-0}" ]; then
    echo "ALLOW_OK: адрес из белого списка прошёл ACCEPT (+$((allow_after - allow_before)))"
else
    echo "ALLOW_FAIL"
fi

cleanup
