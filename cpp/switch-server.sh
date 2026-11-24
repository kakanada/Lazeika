#!/bin/bash
set -euo pipefail
test -x "$HOME/myproxy-cpp/cpp/build/myproxy-server"
cp "$HOME/myproxy-cpp/cpp/build/myproxy-server" "$HOME/myproxy/myproxy-server-cpp"
chmod 755 "$HOME/myproxy/myproxy-server-cpp"
rm -rf "$HOME/myproxy/web"
cp -a "$HOME/myproxy-cpp/web" "$HOME/myproxy/web"
sudo -n tee /etc/systemd/system/myproxy.service >/dev/null <<'EOF'
[Unit]
Description=myproxy node
After=network-online.target
[Service]
User=agent
Group=agent
WorkingDirectory=/home/agent/myproxy
ExecStart=/home/agent/myproxy/myproxy-server-cpp -data /home/agent/myproxy/data -listen :18443 -manage 127.0.0.1:19090 -web /home/agent/myproxy/web -peer-port 18443
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
EOF
sudo -n systemctl daemon-reload
sudo -n systemctl restart myproxy.service
sleep 1
systemctl is-active myproxy.service
journalctl -u myproxy.service -n 30 --no-pager
curl -sk -m 8 -o /dev/null -w 'admin:%{http_code}\n' https://127.0.0.1:18443/admin
KEY=$(tr -d '\r\n' < "$HOME/myproxy/data/management.key")
curl -s -m 8 -H "X-API-Key: ${KEY}" http://127.0.0.1:19090/v1/health
echo
sudo -n docker ps --format '{{.Names}} {{.Status}}'
