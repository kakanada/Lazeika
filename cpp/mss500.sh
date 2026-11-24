#!/bin/bash
sudo -n iptables -t mangle -C INPUT -p tcp --dport 18443 --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 500 2>/dev/null || \
  sudo -n iptables -t mangle -A INPUT -p tcp --dport 18443 --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 500
sudo -n iptables -t mangle -C OUTPUT -p tcp --sport 18443 --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 500 2>/dev/null || \
  sudo -n iptables -t mangle -A OUTPUT -p tcp --sport 18443 --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 500
sudo -n iptables -t mangle -S | grep 18443
