set -e
mkdir -p "$HOME/myproxy-cpp" "$HOME/myproxy/web"
tar -xf "$HOME/deploy.tgz" -C "$HOME/myproxy-cpp"
cd "$HOME/myproxy-cpp/cpp"
make -j1
sudo -n systemctl stop myproxy
cp build/myproxy-server "$HOME/myproxy/myproxy-server-cpp"
rm -rf "$HOME/myproxy/web"
mkdir -p "$HOME/myproxy/web"
cp -a "$HOME/myproxy-cpp/web/." "$HOME/myproxy/web/"
sudo -n systemctl start myproxy
sleep 1
systemctl is-active myproxy
ss -lnt | grep -E ':18443|:443 ' || true
