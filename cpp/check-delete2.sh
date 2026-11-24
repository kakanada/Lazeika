#!/bin/bash
set -e
KEY=$(tr -d '\n' < "$HOME/myproxy/data/management.key")
H="X-API-Key: $KEY"
ID=$(python3 -c "import json; print(json.load(open('/tmp/created.json'))['client']['id'])")
PUB=$(python3 -c "import json; print(json.load(open('/tmp/created.json'))['client']['slots'][0]['public_id'])")
echo "id=$ID"
echo -n "slot_delete "
curl -sS -H "$H" -H 'Content-Type: application/json' -d "{\"public_id\":\"$PUB\"}" http://127.0.0.1:19090/admin/api/slots/delete
echo
echo -n "slots_left "
python3 -c "import json,os,urllib.request; key=open('/home/agent/myproxy/data/management.key').read().strip(); req=urllib.request.Request('http://127.0.0.1:19090/admin/api/clients', headers={'X-API-Key':key}); cs=json.load(urllib.request.urlopen(req)); row=next(c for c in cs if c['id']==$ID); print(len(row['slots']))"
echo -n "client_delete "
curl -sS -H "$H" -H 'Content-Type: application/json' -d "{\"id\":$ID}" http://127.0.0.1:19090/admin/api/clients/delete
echo
echo -n "gone "
python3 -c "import json,urllib.request; key=open('/home/agent/myproxy/data/management.key').read().strip(); req=urllib.request.Request('http://127.0.0.1:19090/admin/api/clients', headers={'X-API-Key':key}); cs=json.load(urllib.request.urlopen(req)); print(all(c['id']!=$ID for c in cs), ','.join(c['username'] for c in cs))"
