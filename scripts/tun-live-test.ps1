# Живой тест TUN-режима «Лазейки». Требует установленной службы LazeykaTun.
$ErrorActionPreference = 'Continue'
$bin = 'F:\my_proxy\cpp\build-win\myproxy-tun.exe'
$out = Join-Path $env:USERPROFILE 'lazeyka-tun-test.txt'
$lines = New-Object System.Collections.Generic.List[string]
function Say($s) { $lines.Add($s); Write-Host $s }
function ProxyState { $p = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'; "ProxyEnable=$($p.ProxyEnable) ProxyServer=$($p.ProxyServer)" }
function TunRoutes { Get-NetRoute -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1','128.0.0.0/1') } | Select-Object DestinationPrefix,NextHop,ifIndex }
function TunAdapter { Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -match 'Wintun|Lazeyka' } | Select-Object Name,InterfaceDescription,Status,ifIndex }

Say '=== ДО включения TUN ==='
Say ('proxy: ' + (ProxyState))
Say ('dns: ' + ((Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses } | ForEach-Object { "$($_.InterfaceAlias)=$($_.ServerAddresses -join ',')" }) -join '; '))
& $bin --status | ForEach-Object { Say $_ }
if ((& $bin --status 2>&1) -match 'не установлена') {
    Say 'СЛУЖБА НЕ УСТАНОВЛЕНА: нажмите «Установить службу» в окне клиента и подтвердите UAC.'
    $lines | Set-Content -Encoding UTF8 $out
    exit 2
}

Say ''
Say 'Включите TUN в окне клиента и нажмите Enter'
Read-Host | Out-Null
Say ''
Say '=== TUN ВКЛЮЧЁН ==='
Say ('proxy: ' + (ProxyState))
TunAdapter | ForEach-Object { Say ("adapter: $($_.Name) | $($_.InterfaceDescription) | $($_.Status) | if=$($_.ifIndex)") }
TunRoutes | ForEach-Object { Say ("route: $($_.DestinationPrefix) -> $($_.NextHop) if=$($_.ifIndex)") }
Say ('dns: ' + ((Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses } | ForEach-Object { "$($_.InterfaceAlias)=$($_.ServerAddresses -join ',')" }) -join '; '))
foreach ($u in @('https://example.com','https://github.com')) { Say ("$u -> " + (& curl.exe -s -o NUL -w '%{http_code}' --max-time 25 $u 2>$null)) }
Say ('ip: ' + (& curl.exe -s --max-time 25 https://api.ipify.org 2>$null))
Say ('ping: ' + ((& ping.exe -n 2 -w 2000 8.8.8.8 2>&1 | Select-String 'TTL=') -join ' | '))
Say ('tracert: ' + ((& tracert.exe -d -h 5 -w 1500 example.com 2>&1) -join ' / '))
Say ('ipv6 (ожидается ошибка): ' + (& curl.exe -6 -s -o NUL -w '%{http_code}' --max-time 10 https://example.com 2>&1))

Say ''
Say 'Выключите TUN в окне клиента и нажмите Enter'
Read-Host | Out-Null
Say ''
Say '=== ПОСЛЕ выключения ==='
Say ('proxy: ' + (ProxyState))
TunRoutes | ForEach-Object { Say ("route ещё есть: $($_.DestinationPrefix)") }
Say ('direct example: ' + (& curl.exe -s -o NUL -w '%{http_code}' --max-time 25 https://example.com 2>$null))
& $bin --status | ForEach-Object { Say $_ }

Say ''
Say '=== Сбой клиента ==='
Get-Process myproxy -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.Id -Force }
Start-Sleep -Seconds 3
Say ('proxy после kill: ' + (ProxyState))
Say ('direct example: ' + (& curl.exe -s -o NUL -w '%{http_code}' --max-time 25 https://example.com 2>$null))

$lines | Set-Content -Encoding UTF8 $out
Write-Host "Отчёт: $out"
