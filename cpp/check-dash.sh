#!/bin/bash
KEY=$(tr -d '\n' < "$HOME/myproxy/data/management.key")
curl -sS -H "X-API-Key: $KEY" http://127.0.0.1:19090/admin/api/dashboard
echo
