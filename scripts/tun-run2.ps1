# Копия каркаса scripts/tun-run.ps1 (блок finally сохранён) с проверками
# выборочной маршрутизации: сайт из правил -> адрес сервера, сайт вне правил ->
# обычный IP. Логи: %LOCALAPPDATA%\Lazeyka\tun-run2-latest.log
$ErrorActionPreference = 'Continue'

$outDir = Join-Path $env:LOCALAPPDATA 'Lazeyka'
New-Item -ItemType Directory -Force $outDir | Out-Null
$log = Join-Path $outDir 'tun-run2-latest.log'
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

Say '=== TUN selective routing test start ==='
$tunUp = $false

try {
    StopClients
    Set-ItemProperty $reg -Name ProxyEnable -Value 0 -Type DWord -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2

    # Обновляем службу свежим бинарником (только через LazeykaElevated).
    RunElevated @"
sc stop LazeykaTun >nul 2>&1
timeout /t 2 /nobreak >nul
copy /Y "F:\my_proxy\cpp\build-win\myproxy-tun.exe" "C:\Program Files\Lazeyka\myproxy-tun.exe" >nul
copy /Y "F:\my_proxy\cpp\build-win\wintun.dll" "C:\Program Files\Lazeyka\wintun.dll" >nul
sc start LazeykaTun >nul 2>&1
"@ (Join-Path $outDir 'm-svc.txt') | Out-Null
    Say 'service updated + restarted'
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
        Start-Sleep -Seconds 12
        Say '--- routes 0/1 128/1 ---'
        Get-NetRoute -ErrorAction SilentlyContinue |
            Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1', '128.0.0.0/1') } |
            ForEach-Object { Say ('  ' + $_.DestinationPrefix + ' -> ' + $_.NextHop + ' if=' + $_.ifIndex) }
        Say '--- exit ip (ipify, вне правил) ---'
        Say ('  api.ipify.org -> ' + (& curl.exe -s --max-time 12 https://api.ipify.org 2>$null))
        Say '--- exit ip (ifconfig.me, вне правил) ---'
        Say ('  ifconfig.me -> ' + (& curl.exe -s --max-time 12 https://ifconfig.me/ip 2>$null))
        Say '--- сайт ИЗ правил, видны выходной IP (Cloudflare trace) ---'
        $t1 = & curl.exe -s --max-time 15 https://discord.com/cdn-cgi/trace 2>$null
        Say ('  discord.com/cdn-cgi/trace -> ' + (($t1 | Select-String -Pattern '^ip=') -join ' '))
        $t2 = & curl.exe -s --max-time 15 https://chatgpt.com/cdn-cgi/trace 2>$null
        Say ('  chatgpt.com/cdn-cgi/trace -> ' + (($t2 | Select-String -Pattern '^ip=') -join ' '))
        Say '--- сайт ИЗ правил: github.com ---'
        Say ('  https://github.com -> ' + (& curl.exe -s -o NUL -w '%{http_code} %{time_total}' --max-time 15 https://github.com/ 2>$null))
        Say '--- сайт ВНЕ правил: yandex.ru ---'
        $ya = & curl.exe -s --max-time 15 https://yandex.ru/internet 2>$null
        $yaIp = ([regex]::Matches(($ya -join ' '), '\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}') | ForEach-Object { $_.Value } | Select-Object -First 3) -join ', '
        Say ('  yandex.ru -> ' + $yaIp)
        Say '--- сайт ВНЕ правил: 2ip ---'
        $ip2 = & curl.exe -s --max-time 15 https://2ip.ru/ 2>$null
        $ip2Ip = ([regex]::Matches(($ip2 -join ' '), '\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}') | ForEach-Object { $_.Value } | Select-Object -First 3) -join ', '
        Say ('  2ip.ru -> ' + $ip2Ip)
        Say '--- /32 обходные (не TUN) ---'
        Get-NetRoute -ErrorAction SilentlyContinue |
            Where-Object { $_.DestinationPrefix -like '*/32' -and $_.NextHop -ne '0.0.0.0' } |
            Select-Object -First 20 |
            ForEach-Object { Say ('  ' + $_.DestinationPrefix + ' -> ' + $_.NextHop + ' if=' + $_.ifIndex) }
        Say '--- client log ---'
        Get-Content (Join-Path $env:APPDATA 'myproxy\qt.log') -Encoding UTF8 -Tail 500 |
            Select-String -Pattern 'Туннель|Маршрут|напрямую' |
            Select-Object -Last 30 |
            ForEach-Object { Say ('  ' + $_.Line) }
        Say '--- service log ---'
        Get-Content 'C:\ProgramData\Lazeyka\tun-helper.log' -Encoding Unicode -ErrorAction SilentlyContinue |
            Select-Object -Last 16 |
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
    Say ('=== TUN selective test done, tunnel was up: ' + $tunUp + ' ===')
}
