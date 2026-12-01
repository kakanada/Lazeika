# Автономный тест TUN-режима с гарантированным восстановлением сети.
# Логи: %LOCALAPPDATA%\Lazeyka\tun-run-latest.log
$ErrorActionPreference = 'Continue'

$outDir = Join-Path $env:LOCALAPPDATA 'Lazeyka'
New-Item -ItemType Directory -Force $outDir | Out-Null
$log = Join-Path $outDir 'tun-run-latest.log'
$client = 'F:\my_proxy\cpp\build-win\myproxy.exe'
$tun = 'C:\Program Files\Lazeyka\myproxy-tun.exe'
$cmd = Join-Path $outDir 'elevated.cmd'
$reg = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
Set-Content -Path $log -Value '' -Encoding UTF8

function Say([string]$s) {
    $line = (Get-Date).ToString('HH:mm:ss') + ' ' + $s
    Add-Content -Path $log -Value $line -Encoding UTF8
    Write-Output $line
}

function RunElevated([string]$body, [string]$marker) {
    Remove-Item $marker -ErrorAction SilentlyContinue
    @('@echo off', $body, "echo done %TIME% > `"$marker`"") | Set-Content -Encoding ASCII $cmd
    Start-ScheduledTask -TaskName 'LazeykaElevated' -ErrorAction SilentlyContinue
    $deadline = (Get-Date).AddSeconds(90)
    while (-not (Test-Path $marker) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
    if (Test-Path $marker) { Remove-Item $marker -Force -ErrorAction SilentlyContinue; return $true }
    return $false
}

function StopClients {
    Get-Process myproxy -ErrorAction SilentlyContinue | ForEach-Object {
        Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
    }
}

function RestoreAll([string]$why) {
    Say ("restore: " + $why)
    StopClients
    RunElevated "`"$tun`" --restore >nul 2>&1" (Join-Path $outDir 'm-restore.txt') | Out-Null
    Set-ItemProperty $reg -Name ProxyEnable -Value 0 -Type DWord -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    Say ('after restore proxy=' + (Get-ItemProperty $reg).ProxyEnable + ' ' + (Get-ItemProperty $reg).ProxyServer)
}

Say '=== TUN test start ==='
$tunUp = $false

try {
    StopClients
    Set-ItemProperty $reg -Name ProxyEnable -Value 0 -Type DWord -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2

    RunElevated "sc stop LazeykaTun >nul 2>&1`r`ntimeout /t 2 /nobreak >nul`r`nsc start LazeykaTun >nul 2>&1" (Join-Path $outDir 'm-svc.txt') | Out-Null
    Say 'service restarted'
    Start-Sleep -Seconds 3
    Say ('status: ' + ((& $tun --status 2>&1) -join ' | '))

    $env:LZ_TUN_KEEP = '1'
    Start-Process -FilePath $client -ArgumentList '--connect', '--tun-on' | Out-Null
    Say 'client started (--connect --tun-on, LZ_TUN_KEEP=1)'

    $deadline = (Get-Date).AddSeconds(55)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 2
        $r = @(Get-NetRoute -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1', '128.0.0.0/1') })
        if ($r.Count -ge 2) { $tunUp = $true; break }
    }
    Say ('TUN routes: ' + $tunUp)

    if ($tunUp) {
        Start-Sleep -Seconds 10
        Say '--- routes ---'
        Get-NetRoute -ErrorAction SilentlyContinue |
            Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1', '128.0.0.0/1') } |
            ForEach-Object { Say ('  ' + $_.DestinationPrefix + ' -> ' + $_.NextHop + ' if=' + $_.ifIndex) }
        Say '--- arp/neighbors ---'
        Get-NetNeighbor -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -like '10.77.*' } |
            ForEach-Object { Say ('  ' + $_.IPAddress + ' ' + $_.LinkLayerAddress + ' ' + $_.State) }
        Say '--- local ping 10.77.0.1 ---'
        (& ping.exe -n 1 -w 1500 10.77.0.1 2>&1) | Select-String 'TTL=|loss|Недоступен|General' | ForEach-Object { Say ('  ' + $_.Line) }
        Say '--- http by ip ---'
        Say ('  http://1.1.1.1 -> ' + (& curl.exe -s -o NUL -w '%{http_code} %{time_total}' --max-time 6 http://1.1.1.1/ 2>$null))
        Say '--- dns via 10.77.0.1 ---'
        Say ('  ' + (((& nslookup.exe example.com 10.77.0.1 2>&1) | Select-Object -Last 2) -join ' / '))
        Say '--- ping 8.8.8.8 ---'
        (& ping.exe -n 1 -w 1500 8.8.8.8 2>&1) | Select-String 'TTL=|loss' | ForEach-Object { Say ('  ' + $_.Line) }
        Say '--- https direct ---'
        Say ('  https://example.com -> ' + (& curl.exe -s -o NUL -w '%{http_code} %{time_total}' --max-time 8 https://example.com/ 2>$null))
        Say '--- exit ip ---'
        Say ('  ' + (& curl.exe -s --max-time 8 https://api.ipify.org 2>$null))
        Say '--- client log ---'
        Get-Content (Join-Path $env:APPDATA 'myproxy\qt.log') -Encoding UTF8 -Tail 400 |
            Select-String -Pattern 'Туннель|Маршрут' |
            Select-Object -Last 20 |
            ForEach-Object { Say ('  ' + $_.Line) }
        Say '--- service log ---'
        Get-Content 'C:\ProgramData\Lazeyka\tun-helper.log' -Encoding Unicode -ErrorAction SilentlyContinue |
            Select-Object -Last 14 |
            ForEach-Object { Say ('  ' + $_) }
    } else {
        Say '--- client log (why not enabled) ---'
        Get-Content (Join-Path $env:APPDATA 'myproxy\qt.log') -Encoding UTF8 -Tail 400 |
            Select-String -Pattern 'Туннель|Авто-включение' |
            Select-Object -Last 16 |
            ForEach-Object { Say ('  ' + $_.Line) }
        Say '--- service log ---'
        Get-Content 'C:\ProgramData\Lazeyka\tun-helper.log' -Encoding Unicode -ErrorAction SilentlyContinue |
            Select-Object -Last 12 |
            ForEach-Object { Say ('  ' + $_) }
    }
} catch {
    Say ('ERROR: ' + $_.Exception.Message)
} finally {
    RestoreAll 'finally'
    Start-Process -FilePath $client -ArgumentList '--connect' | Out-Null
    Start-Sleep -Seconds 12
    Set-ItemProperty $reg -Name ProxyEnable -Value 1 -Type DWord -ErrorAction SilentlyContinue
    Set-ItemProperty $reg -Name ProxyServer -Value '127.0.0.1:1080' -Type String -ErrorAction SilentlyContinue
    Say ('final proxy=' + (Get-ItemProperty $reg).ProxyEnable + ' ' + (Get-ItemProperty $reg).ProxyServer)
    Say ('proxy check: ' + (& curl.exe -s -o NUL -w '%{http_code}' -x http://127.0.0.1:1080 -m 15 https://example.com/ 2>$null))
    Say ('=== TUN test done, tunnel was up: ' + $tunUp + ' ===')
}
