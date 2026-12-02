#!/bin/bash
# Проверка после перезагрузки firewall: ufw reload заново собирает правила из
# before.rules / before6.rules. Смотрим, что ICMP-фильтр вернулся, службы живы.
set -u

echo "--- ufw reload ---"
ufw reload 2>&1 | tail -1
sleep 2

echo "--- позиция прыжка в ufw-before-input ---"
iptables -L ufw-before-input -n --line-numbers | grep -E 'ICMP_WHITELIST|icmptype 8' | head -6

echo "--- цепочка ICMP_WHITELIST ---"
iptables -L ICMP_WHITELIST -n -v --line-numbers | head -4
iptables -L ICMP_WHITELIST -n | wc -l

echo "--- службы ---"
systemctl is-active myproxy nginx ssh 2>&1 | tr '\n' ' '
echo
echo "--- слушающие порты ---"
ss -lntp 2>/dev/null | grep -E ':(22|443|18443|8080|8090)\b' | awk '{print $4, $6}' | head -8

echo "--- curl 443 локально ---"
curl -k -s -o /dev/null -w 'https_443=%{http_code}\n' -m 8 https://127.0.0.1/ 2>&1

echo "--- tcp 18443 локально ---"
timeout 5 bash -c 'cat < /dev/null > /dev/tcp/127.0.0.1/18443' && echo T18443_OPEN || echo T18443_CLOSED

echo "--- таймер и юнит ---"
systemctl is-active icmp-whitelist.timer
systemctl show -p Result icmp-whitelist.service
