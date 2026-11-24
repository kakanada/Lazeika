set -e
mkdir -p "$HOME/myproxy-cpp" "$HOME/myproxy/data/certs" "$HOME/myproxy/web"
tar -xf "$HOME/deploy.tgz" -C "$HOME/myproxy-cpp"
cd "$HOME/myproxy-cpp/cpp"
make -j1
cp build/myproxy-server "$HOME/myproxy/myproxy-server-cpp"
rm -rf "$HOME/myproxy/web"
mkdir -p "$HOME/myproxy/web"
cp -a "$HOME/myproxy-cpp/web/." "$HOME/myproxy/web/"
if [ ! -f "$HOME/myproxy/data/certs/server.crt" ]; then
  openssl req -x509 -newkey rsa:2048 \
    -keyout "$HOME/myproxy/data/certs/server.key" \
    -out "$HOME/myproxy/data/certs/server.crt" \
    -days 825 -nodes \
    -subj "/CN=45.83.26.150" \
    -addext "subjectAltName=IP:45.83.26.150"
fi
sudo -n tee /etc/systemd/system/myproxy.service >/dev/null << 'EOF'
[Unit]
Description=myproxy node
After=network-online.target
[Service]
User=agent
Group=agent
WorkingDirectory=/home/agent/myproxy
ExecStart=/home/agent/myproxy/myproxy-server-cpp -data /home/agent/myproxy/data -listen :18443 -manage 127.0.0.1:19090 -web /home/agent/myproxy/web -peer-port 18443 -domain 45.83.26.150 -ip 45.83.26.150
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
EOF
sudo -n systemctl daemon-reload
sudo -n systemctl enable --now myproxy
sleep 1
systemctl is-active myproxy
ss -lnt | grep 18443 || true
journalctl -u myproxy -n 40 --no-pager
