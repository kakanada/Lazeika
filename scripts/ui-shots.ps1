# Снимки экранов приложений с эмулятора в shots\new.
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\ui-shots.ps1
#   ... -Only client | -Only admin | -Only all
#
# Нажимает не по координатам, а по подписи элемента из uiautomator: вёрстка
# может меняться, подписи остаются.
param(
    [ValidateSet('all', 'client', 'admin')][string]$Only = 'all'
)
$ErrorActionPreference = 'Continue'
$adb = 'F:\my_proxy\tools\platform-tools\adb.exe'
$out = 'F:\my_proxy\shots\new'
New-Item -ItemType Directory -Force $out | Out-Null
$tmp = Join-Path $env:TEMP '_ui_dump.xml'

function Dump {
    & $adb shell uiautomator dump /sdcard/_ui.xml > $null 2> $null
    Remove-Item $tmp -ErrorAction SilentlyContinue
    & $adb pull /sdcard/_ui.xml $tmp > $null 2> $null
    if (-not (Test-Path $tmp)) { return $null }
    try { return [xml](Get-Content $tmp -Raw -Encoding UTF8) } catch { return $null }
}

function Shot([string]$name) {
    & $adb shell screencap -p /sdcard/_shot.png > $null 2> $null
    $file = Join-Path $out "$name.png"
    Remove-Item $file -ErrorAction SilentlyContinue
    & $adb pull /sdcard/_shot.png $file > $null 2> $null
    # Дерево элементов кладём рядом: по нему видно размеры и подписи.
    & $adb shell uiautomator dump /sdcard/_ui.xml > $null 2> $null
    $xml = Join-Path $out "$name.xml"
    Remove-Item $xml -ErrorAction SilentlyContinue
    & $adb pull /sdcard/_ui.xml $xml > $null 2> $null
    Write-Output "  $name.png"
}

function TapText([string]$text, [int]$wait = 1000) {
    $xml = Dump
    if (-not $xml) { Write-Output "  !! нет дерева элементов"; return $false }
    $node = $null
    foreach ($n in $xml.SelectNodes('//node')) {
        if ($n.text -eq $text -or $n.GetAttribute('content-desc') -eq $text) { $node = $n; break }
    }
    if (-not $node) { Write-Output "  !! не найден элемент: $text"; return $false }
    $b = $node.GetAttribute('bounds')
    if ($b -notmatch '\[(\d+),(\d+)\]\[(\d+),(\d+)\]') { return $false }
    $x = [int](([int]$Matches[1] + [int]$Matches[3]) / 2)
    $y = [int](([int]$Matches[2] + [int]$Matches[4]) / 2)
    & $adb shell input tap $x $y > $null 2> $null
    Start-Sleep -Milliseconds $wait
    return $true
}

function StartApp([string]$pkg, [string[]]$extra = @()) {
    & $adb shell am force-stop $pkg > $null 2> $null
    $a = @('shell', 'am', 'start', '-n', "$pkg/.MainActivity") + $extra
    & $adb @a > $null 2> $null
    Start-Sleep -Seconds 3
    $xml = Dump
    if ($xml -and $xml.OuterXml -match 'Обучение') { TapText 'Пропустить' 700 > $null }
}

if ($Only -in @('all', 'client')) {
    Write-Output 'клиент:'
    StartApp 'ru.lazeyka.app'
    Shot 'client-connect'
    $pages = [ordered]@{
        'client-servers'  = 'Серверы'
        'client-chains'   = 'Цепочки'
        'client-settings' = 'Настройки'
        'client-logs'     = 'Журнал'
    }
    foreach ($k in $pages.Keys) {
        TapText 'Меню' 900 > $null
        TapText $pages[$k] 1400 > $null
        Shot $k
    }
    StartApp 'ru.lazeyka.app'
    TapText 'Меню' 900 > $null
    Shot 'client-drawer'
    & $adb shell input keyevent KEYCODE_BACK > $null 2> $null
}

if ($Only -in @('all', 'admin')) {
    Write-Output 'админка:'
    $screens = [ordered]@{
        'admin-dashboard'   = 'dashboard'
        'admin-servers'     = 'servers'
        'admin-clients'     = 'clients'
        'admin-config'      = 'config'
        'admin-connections' = 'connections'
        'admin-logs'        = 'logs'
        'admin-filter'      = 'filter'
        'admin-update'      = 'update'
        'admin-webaccess'   = 'webaccess'
        'admin-help'        = 'help'
    }
    foreach ($k in $screens.Keys) {
        StartApp 'ru.lazeyka.admin' @('--es', 'screen', $screens[$k])
        Shot $k
    }
    StartApp 'ru.lazeyka.admin'
    TapText 'Меню' 900 > $null
    Shot 'admin-drawer'
    & $adb shell input keyevent KEYCODE_BACK > $null 2> $null
}
Write-Output 'готово'
