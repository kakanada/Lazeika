#!/bin/bash
# Проверка постоянных правил ICMP-фильтра в ufw.
set -u

echo "--- iptables-restore --test before.rules ---"
if iptables-restore --test < /etc/ufw/before.rules; then echo V4_RULES_OK; else echo V4_RULES_BAD; fi
echo "--- ip6tables-restore --test before6.rules ---"
if ip6tables-restore --test < /etc/ufw/before6.rules; then echo V6_RULES_OK; else echo V6_RULES_BAD; fi

echo "--- блок в before.rules ---"
grep -n -A14 'BEGIN ICMP_WHITELIST' /etc/ufw/before.rules
echo "--- блок в before6.rules ---"
grep -n -A8 'BEGIN ICMP_WHITELIST' /etc/ufw/before6.rules
echo "--- размеры файлов ---"
ls -l /etc/ufw/before.rules /etc/ufw/before.rules.bak-icmp /etc/ufw/before6.rules
