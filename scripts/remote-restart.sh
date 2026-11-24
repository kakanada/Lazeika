#!/bin/bash
set -euo pipefail
sudo -n systemctl stop myproxy.service
mv -f /home/agent/myproxy/myproxy-server.new /home/agent/myproxy/myproxy-server
chmod 755 /home/agent/myproxy/myproxy-server
sudo -n systemctl start myproxy.service
sleep 1
systemctl is-active myproxy.service
KEY=$(tr -d '\r\n' < /home/agent/myproxy/data/management.key)
curl -sS -m 8 -H "X-API-Key: ${KEY}" -H 'Content-Type: application/json' \
  --data '{"public_port":"18443"}' \
  http://127.0.0.1:19090/v1/settings
echo
curl -sk -m 8 -o /dev/null -w 'admin:%{http_code}\n' https://127.0.0.1:18443/admin
curl -sk -m 8 -o /dev/null -w 'portal:%{http_code}\n' https://127.0.0.1:18443/portal
