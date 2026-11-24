#!/bin/bash
set -e
sudo -n cp /root/cert/vm33512.vpsone.xyz/fullchain.pem /home/agent/myproxy/data/certs/server.crt
sudo -n cp /root/cert/vm33512.vpsone.xyz/privkey.pem /home/agent/myproxy/data/certs/server.key
sudo -n chown agent:agent /home/agent/myproxy/data/certs/server.crt /home/agent/myproxy/data/certs/server.key
sudo -n chmod 600 /home/agent/myproxy/data/certs/server.key
cd "$HOME/myproxy-cpp/cpp"
make -j1
sudo -n systemctl stop myproxy
cp build/myproxy-server "$HOME/myproxy/myproxy-server-cpp"
sudo -n systemctl start myproxy
sleep 1
systemctl is-active myproxy
openssl x509 -in "$HOME/myproxy/data/certs/server.crt" -noout -issuer -subject -dates
KEY=$(tr -d '\n' < "$HOME/myproxy/data/management.key")
curl -sS -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d '{"profiles":"http2_site,background_sync,video,api_chat","allow_relay":true,"allow_exit":true}' \
  http://127.0.0.1:19090/admin/api/settings
echo
