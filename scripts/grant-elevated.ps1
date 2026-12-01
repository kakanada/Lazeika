# Одноразовый скрипт: даёт агенту возможность выполнять привилегированные
# действия без повторных запросов UAC.
#
# Запускать ОДИН РАЗ от имени администратора (правой кнопкой по PowerShell ->
# "Запуск от имени администратора"), затем выполнить:
#   powershell -NoProfile -ExecutionPolicy Bypass -File F:\my_proxy\scripts\grant-elevated.ps1
#
# Что делает:
#   1) создаёт каталог %LOCALAPPDATA%\Lazeyka (его пишет агент без админа);
#   2) регистрирует задачу планировщика "LazeykaElevated" с максимальными
#      правами, интерактивную (работает, пока вы вошли в систему) — запуск
#      задачи выполняется без UAC;
#   3) выдаёт вашему пользователю права на запись в C:\ProgramData\Lazeyka
#      (чтобы агент мог класть туда файлы для службы);
#   4) проверяет, что задача действительно выполняется с повышенными правами;
#   5) оставляет elevated.cmd пустым — агент сам пишет туда команды перед
#      очередным запуском задачи.
#
# Удалить в любой момент (от администратора):
#   schtasks /Delete /TN LazeykaElevated /F
#   icacls C:\ProgramData\Lazeyka /remove:g "%USERNAME%"
#
# ВНИМАНИЕ: пока задача существует, любой процесс под вашей учётной записью
# может выполнить произвольную команду с правами администратора. Не оставляйте
# задачу, если она больше не нужна.

$ErrorActionPreference = 'Stop'

$me = whoami
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host 'Нужны права администратора. Запустите скрипт от имени администратора.' -ForegroundColor Red
    exit 1
}

$user = "$env:USERDOMAIN\$env:USERNAME"
$workDir = Join-Path $env:LOCALAPPDATA 'Lazeyka'
New-Item -ItemType Directory -Force $workDir | Out-Null

# Только владелец может менять содержимое каталога.
icacls $workDir /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" | Out-Null

$cmdPath = Join-Path $workDir 'elevated.cmd'
$marker = Join-Path $workDir 'elevation-check.txt'

# Каталог данных службы: пишем в него без админа (служба читает как SYSTEM).
$dataDir = 'C:\ProgramData\Lazeyka'
New-Item -ItemType Directory -Force $dataDir | Out-Null
icacls $dataDir /grant "$($env:USERNAME):(OI)(CI)M" | Out-Null

# Регистрируем задачу с максимальными правами, интерактивный вход.
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c `"$cmdPath`""
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
Register-ScheduledTask -TaskName 'LazeykaElevated' -Action $action -Principal $principal -Settings $settings -Force | Out-Null

# Проверка: запускаем задачу и смотрим, что процесс получил высокий уровень целостности.
Remove-Item $marker -ErrorAction SilentlyContinue
@(
    '@echo off',
    "whoami > `"$marker`" 2>&1",
    "echo --- >> `"$marker`"",
    "whoami /groups >> `"$marker`" 2>&1"
) | Set-Content -Encoding ASCII $cmdPath

Start-ScheduledTask -TaskName 'LazeykaElevated'
$deadline = (Get-Date).AddSeconds(25)
while (-not (Test-Path $marker) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }

$ok = $false
$detail = 'задача не запустилась за 25 секунд'
if (Test-Path $marker) {
    $text = Get-Content $marker -Raw
    # S-1-16-12288 = High Mandatory Level, S-1-16-16384 = System Mandatory Level
    if ($text -match 'S-1-16-12288' -or $text -match 'S-1-16-16384') {
        $ok = $true
        $detail = 'повышенные права подтверждены'
    } else {
        $detail = 'задача запустилась, но без повышенных прав (проверьте UAC/политику)'
    }
}

# Оставляем пустую заготовку: команды будет писать агент.
'@echo off' | Set-Content -Encoding ASCII $cmdPath

Write-Host ''
if ($ok) {
    Write-Host ('Готово: {0}. {1}.' -f 'LazeykaElevated', $detail) -ForegroundColor Green
    Write-Host 'Теперь агент может выполнять привилегированные команды без UAC:'
    Write-Host '  записать команды в %LOCALAPPDATA%\Lazeyka\elevated.cmd'
    Write-Host '  и запустить: schtasks /Run /TN LazeykaElevated'
} else {
    Write-Host ('Не удалось подтвердить повышение прав: {0}' -f $detail) -ForegroundColor Red
    Write-Host 'Проверьте, что UAC включён и вы вошли как администратор. Можно попробовать'
    Write-Host 'запускать агент от имени администратора (правой кнопкой -> Запуск от имени администратора).'
    exit 1
}

Write-Host ''
Write-Host 'Удалить доступ: schtasks /Delete /TN LazeykaElevated /F' -ForegroundColor Yellow
