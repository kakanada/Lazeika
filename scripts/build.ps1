$ErrorActionPreference = "Stop"
# Go-legacy переехал в legacy/ — там же go.mod, поэтому сборка идёт с -C legacy
# и путями пакетов относительно legacy/.
$root = Split-Path -Parent $PSScriptRoot
$go = "C:\Users\Denis\sdk\go\bin\go.exe"
if (-not (Test-Path $go)) { $go = "go" }
New-Item -ItemType Directory -Force -Path "$root\bin" | Out-Null

function Build-Go($name, $pkg) {
    & $go build -C "$root\legacy" -o "$root\bin\$name.exe" $pkg
    if ($LASTEXITCODE -ne 0) { throw "сборка $name не удалась (код $LASTEXITCODE)" }
}

Build-Go "myproxy-client" "./cmd/client"
Build-Go "myproxy-watchdog" "./cmd/watchdog"

# cmd/server не собирается: он импортирует myproxy/web, а web/embed.go остался
# в корне вместе со страницами (ими пользуется C++-сервер). Чтобы цель снова
# заработала, страницы и embed.go нужно перенести внутрь legacy/.
# & $go build -C "$root\legacy" -o "$root\bin\myproxy-server.exe" ./cmd/server

Write-Host "built into $root\bin"
