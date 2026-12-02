#!/bin/bash
# Живая проверка: правка белого списка сама доезжает до правил по таймеру.
# Добавляется адрес из TEST-NET-3, затем убирается; в конце файл сверяется
# с исходной копией.
set -u
WL=/etc/ssh-guard/whitelist.txt
TESTIP=203.0.113.55

cp -p "$WL" /tmp/wl-dyn-test.bak || exit 1
restore() { cp -p /tmp/wl-dyn-test.bak "$WL"; }
trap restore EXIT

echo "$TESTIP TEST-NET-dynamic" >> "$WL"
echo "добавлено: $TESTIP"

added=0
for i in $(seq 1 16); do
    sleep 5
    if iptables -L ICMP_WHITELIST -n | grep -q "$TESTIP"; then
        echo "ADDED_AFTER=$((i * 5))s"
        added=1
        break
    fi
done
[ "$added" = 1 ] || echo "ADDED_FAIL"

restore
echo "убрано из белого списка"

removed=0
for i in $(seq 1 16); do
    sleep 5
    if ! iptables -L ICMP_WHITELIST -n | grep -q "$TESTIP"; then
        echo "REMOVED_AFTER=$((i * 5))s"
        removed=1
        break
    fi
done
[ "$removed" = 1 ] || echo "REMOVED_FAIL"

if cmp -s "$WL" /tmp/wl-dyn-test.bak; then echo "WHITELIST_RESTORED_OK"; else echo "WHITELIST_DIFFERS"; fi
echo "--- итоговая цепочка ---"
iptables -L ICMP_WHITELIST -n | grep -c 'ACCEPT'
iptables -L ICMP_WHITELIST -n | grep "$TESTIP" && echo "STILL_PRESENT" || echo "TESTIP_ABSENT"
