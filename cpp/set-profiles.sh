#!/bin/bash
KEY=$(tr -d '\n' < "$HOME/myproxy/data/management.key")
curl -sS -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d '{"profiles":"http2_site,background_sync,video,api_chat","allow_relay":true,"allow_exit":true}' \
  http://127.0.0.1:19090/admin/api/settings
echo
