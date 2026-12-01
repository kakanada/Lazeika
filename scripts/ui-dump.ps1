# Снимок интерфейса приложения с эмулятора: PNG + дерево элементов (uiautomator).
# Использование: powershell -File scripts\ui-dump.ps1 -Pkg ru.lazeyka.app -Name client-connect
param(
    [Parameter(Mandatory = $true)][string]$Pkg,
    [Parameter(Mandatory = $true)][string]$Name,
    [string]$Screen = '',
    [switch]$Tour
)
$ErrorActionPreference = 'Continue'
$adb = 'F:\my_proxy\tools\platform-tools\adb.exe'
$out = 'F:\my_proxy\shots\new'
New-Item -ItemType Directory -Force $out | Out-Null

$act = "$Pkg/.MainActivity"
$args = @('shell', 'am', 'start', '-n', $act)
if ($Pkg -eq 'ru.lazeyka.admin') {
    if ($Screen) { $args += @('--es', 'screen', $Screen) }
    if ($Tour) { $args += @('--ez', 'tour', 'true') }
}
& $adb @args | Out-Null
Start-Sleep -Seconds 3

# Убираем обучение, если оно вылезло поверх экрана.
if (-not $Tour) {
    & $adb shell input keyevent KEYCODE_BACK | Out-Null
    Start-Sleep -Milliseconds 400
    & $adb shell input keyevent KEYCODE_BACK | Out-Null
    Start-Sleep -Milliseconds 400
    & $adb shell am start -n $act | Out-Null
    Start-Sleep -Seconds 2
}

& $adb exec-out screencap -p > (Join-Path $out "$Name.png")
& $adb shell uiautomator dump /sdcard/ui.xml | Out-Null
& $adb pull /sdcard/ui.xml (Join-Path $out "$Name.xml") | Out-Null
Write-Output ("saved " + (Join-Path $out $Name) + ".png/.xml")
