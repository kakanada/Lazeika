#!/bin/bash
KEY=$(tr -d '\n' < "$HOME/myproxy/data/management.key")
echo -n "client_delete "
curl -sS -H "X-API-Key: $KEY" -H 'Content-Type: application/json' -d '{"id":4}' http://127.0.0.1:19090/admin/api/clients/delete
echo
echo -n "names "
curl -sS -H "X-API-Key: $KEY" http://127.0.0.1:19090/admin/api/clients | python3 -c 'import json,sys; cs=json.load(sys.stdin); print(",".join(c["username"] for c in cs))'
