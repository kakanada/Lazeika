#!/bin/bash
set -eu
echo '=== dns ==='
for name in llight3d.ru www.llight3d.ru vm33512.vpsone.xyz; do
  echo "-- $name"
  nslookup "$name" 1.1.1.1 | sed -n '1,20p'
done
echo '=== cert lines ==='
sudo -n grep -n -E 'ssl_certificate |server_name |listen ' \
  /etc/nginx/sites-enabled/amnezia \
  /etc/nginx/sites-enabled/wgdashboard \
  /etc/nginx/conf.d/shop-dev.conf \
  /etc/nginx/sites-enabled/default \
  /etc/nginx/sites-enabled/llight3d-http.conf
echo '=== db ==='
sudo -n ls -l /etc/x-ui/x-ui.db /usr/local/x-ui/db/x-ui.db 2>/dev/null || true
sudo -n python3 - <<'PY'
import sqlite3, os
for p in ['/etc/x-ui/x-ui.db','/usr/local/x-ui/db/x-ui.db']:
    if not os.path.exists(p):
        continue
    print('DB', p)
    c=sqlite3.connect(p)
    print(c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall())
PY
