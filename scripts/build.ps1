$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$go = "C:\Users\Denis\sdk\go\bin\go.exe"
if (-not (Test-Path $go)) { $go = "go" }
New-Item -ItemType Directory -Force -Path "$root\bin" | Out-Null
& $go build -o "$root\bin\myproxy-server.exe" "$root\cmd\server"
& $go build -o "$root\bin\myproxy-client.exe" "$root\cmd\client"
& $go build -o "$root\bin\myproxy-watchdog.exe" "$root\cmd\watchdog"
Write-Host "built into $root\bin"
