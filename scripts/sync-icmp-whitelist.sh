#!/bin/bash
# sync-icmp-whitelist.sh — синхронизатор ICMP-фильтра по белому списку.
#
# Разрешает ICMP echo-request (ping) только адресам из белых списков
# karaul / ssh-guard, всем остальным — DROP. TCP (SSH, 443, myproxy) и прочий
# трафик не затрагивается: правила живут в отдельной цепочке, в которую уходит
# только echo-request.
#
# Запускается вручную, юнитом icmp-whitelist.service и таймером
# icmp-whitelist.timer. Идемпотентен: повторный запуск даёт тот же результат.
#
# Живые правила ставятся iptables/ip6tables, а для переживания перезагрузки и
# `ufw reload` тот же набор записывается блоком-маркером в /etc/ufw/before.rules
# и /etc/ufw/before6.rules.

set -u
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

WL_LIST="/etc/karaul/whitelist.txt /etc/ssh-guard/whitelist.txt"
CHAIN4=ICMP_WHITELIST
CHAIN6=ICMP6_WHITELIST
RULES4=/etc/ufw/before.rules
RULES6=/etc/ufw/before6.rules
ANCHOR4='-A ufw-before-input -p icmp --icmp-type echo-request -j ACCEPT'
ANCHOR6='-A ufw6-before-input -p icmpv6 --icmpv6-type echo-request -j ACCEPT'
BEGIN_MARK='# BEGIN ICMP_WHITELIST (managed by sync-icmp-whitelist.sh)'
END_MARK='# END ICMP_WHITELIST'

log() { echo "sync-icmp-whitelist: $*"; }
die() { log "$*"; exit 1; }

[ "$(id -u)" = 0 ] || die "нужен root"

# --- 1. Читаем белые списки (объединение всех найденных файлов) ---------------
# Формат строки: "<IP или CIDR> [комментарий]". Пустые строки и строки,
# начинающиеся с #, пропускаются.
V4=()
V6=()
found=0
for f in $WL_LIST; do
    [ -r "$f" ] || continue
    found=1
    while read -r ip _rest; do
        ip=${ip:-}
        [ -n "$ip" ] || continue
        case "$ip" in \#*) continue ;; esac
        # Никакой посторонней пунктуации — только то, что бывает в адресе.
        case "$ip" in *[!0-9A-Fa-f:./]*) log "пропуск подозрительной строки: $ip"; continue ;; esac
        case "$ip" in
            *:*) V6+=("$ip") ;;
            *.*.*.*) V4+=("$ip") ;;
            *) log "пропуск непонятного адреса: $ip" ;;
        esac
    done < "$f"
done
[ "$found" = 1 ] || die "не найден ни один белый список ($WL_LIST)"
log "белый список: IPv4=${#V4[@]}, IPv6=${#V6[@]}"

# --- 2. Живые правила -------------------------------------------------------
# Обычные адреса из белого списка + loopback; в конце DROP для остальных.
apply_live4() {
    local s
    iptables -N "$CHAIN4" 2>/dev/null || iptables -F "$CHAIN4" || return 1
    iptables -A "$CHAIN4" -s 127.0.0.0/8 -j ACCEPT || return 1
    for s in "${V4[@]}"; do
        iptables -A "$CHAIN4" -s "$s" -j ACCEPT || { iptables -F "$CHAIN4"; return 1; }
    done
    iptables -A "$CHAIN4" -m limit --limit 5/min -j LOG --log-prefix "icmp-wl-drop: " 2>/dev/null || true
    iptables -A "$CHAIN4" -j DROP || return 1
    if ! iptables -C ufw-before-input -p icmp --icmp-type echo-request -j "$CHAIN4" 2>/dev/null; then
        iptables -I ufw-before-input 1 -p icmp --icmp-type echo-request -j "$CHAIN4" || return 1
    fi
    return 0
}

apply_live6() {
    local s
    ip6tables -L ufw6-before-input >/dev/null 2>&1 || return 0   # IPv6 в firewall выключен
    ip6tables -N "$CHAIN6" 2>/dev/null || ip6tables -F "$CHAIN6" || return 1
    ip6tables -A "$CHAIN6" -s ::1/128 -j ACCEPT || return 1
    for s in "${V6[@]}"; do
        ip6tables -A "$CHAIN6" -s "$s" -j ACCEPT || { ip6tables -F "$CHAIN6"; return 1; }
    done
    ip6tables -A "$CHAIN6" -j DROP || return 1
    if ! ip6tables -C ufw6-before-input -p icmpv6 --icmpv6-type echo-request -j "$CHAIN6" 2>/dev/null; then
        ip6tables -I ufw6-before-input 1 -p icmpv6 --icmpv6-type echo-request -j "$CHAIN6" || return 1
    fi
    return 0
}

apply_live4 || die "не удалось поставить живые правила IPv4"
log "живые правила IPv4 поставлены"
apply_live6 || die "не удалось поставить живые правила IPv6"
log "живые правила IPv6 поставлены (или IPv6 выключен)"

# --- 3. Постоянные правила в before.rules / before6.rules -------------------
# Блок-маркер удаляется и вставляется заново перед штатным ACCEPT для
# echo-request, поэтому ufw при перезагрузке и `ufw reload` собирает то же
# самое, а ручные правки файла не накапливаются.
persist() {
    local rules=$1 block=$2 anchor=$3
    [ -f "$rules" ] || { log "нет файла $rules — постоянные правила пропущены"; return 0; }
    grep -qF -- "$anchor" "$rules" || { log "в $rules нет строки-якоря — постоянные правила пропущены"; return 0; }
    [ -f "$rules.bak-icmp" ] || cp -p "$rules" "$rules.bak-icmp"
    awk -v anchor="$anchor" -v blockfile="$block" '
        BEGIN {
            while ((getline line < blockfile) > 0) blk[++n] = line
            close(blockfile)
            inside = 0; placed = 0
        }
        $0 == "'"$BEGIN_MARK"'" { inside = 1; next }
        $0 == "'"$END_MARK"'"   { inside = 0; next }
        inside == 1 { next }
        {
            if (!placed && $0 == anchor) {
                for (i = 1; i <= n; i++) print blk[i]
                placed = 1
            }
            print
        }
        END { if (!placed) exit 3 }
    ' "$rules" > "$rules.tmp" || { rm -f "$rules.tmp"; return 1; }
    chmod --reference="$rules" "$rules.tmp" && chown --reference="$rules" "$rules.tmp" \
        && mv -f "$rules.tmp" "$rules"
}

tmpblock=$(mktemp) || die "mktemp"

{
    echo "$BEGIN_MARK"
    echo ":$CHAIN4 - [0:0]"
    echo "-A $CHAIN4 -s 127.0.0.0/8 -j ACCEPT"
    for s in "${V4[@]}"; do echo "-A $CHAIN4 -s $s -j ACCEPT"; done
    echo "-A $CHAIN4 -m limit --limit 5/min -j LOG --log-prefix \"icmp-wl-drop: \""
    echo "-A $CHAIN4 -j DROP"
    echo "-A ufw-before-input -p icmp --icmp-type echo-request -j $CHAIN4"
    echo "$END_MARK"
} > "$tmpblock"
persist "$RULES4" "$tmpblock" "$ANCHOR4" || die "не удалось обновить $RULES4"
log "постоянные правила IPv4 обновлены"

if ip6tables -L ufw6-before-input >/dev/null 2>&1; then
    {
        echo "$BEGIN_MARK"
        echo ":$CHAIN6 - [0:0]"
        echo "-A $CHAIN6 -s ::1/128 -j ACCEPT"
        for s in "${V6[@]}"; do echo "-A $CHAIN6 -s $s -j ACCEPT"; done
        echo "-A $CHAIN6 -j DROP"
        echo "-A ufw6-before-input -p icmpv6 --icmpv6-type echo-request -j $CHAIN6"
        echo "$END_MARK"
    } > "$tmpblock"
    persist "$RULES6" "$tmpblock" "$ANCHOR6" || log "предупреждение: не удалось обновить $RULES6"
    log "постоянные правила IPv6 обновлены"
fi
rm -f "$tmpblock"

# --- 4. Проверка ------------------------------------------------------------
iptables -C ufw-before-input -p icmp --icmp-type echo-request -j "$CHAIN4" 2>/dev/null \
    || die "проверка не прошла: прыжок в $CHAIN4 отсутствует"
iptables -C "$CHAIN4" -j DROP 2>/dev/null \
    || die "проверка не прошла: в $CHAIN4 нет DROP"
log "готово: ping разрешён ${#V4[@]} адресам, остальным — DROP"
exit 0
