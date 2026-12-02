# Проверка TUN: безопасный прогон

TUN заворачивает весь IPv4 машины маршрутами `0.0.0.0/1` и `128.0.0.0/1`.
При поломке цепочки интернета нет вообще, поэтому тест делает только робот и
только с проверенной страховкой. Устройство режима — `docs/TUN-РЕЖИМ.md`,
разбор дефектов — `docs/ОТЛАДКА-TUN.md`.

## 1. Жёсткие правила

- Только `scripts/tun-run.ps1` (или его копия, §6). Вручную маршруты,
  адаптер и DNS не править никогда.
- Никогда не оставлять запущенный клиент с `--tun-on`. Робот гасит его сам в
  `finally`, но проверка после прогона (§4) обязательна.
- Не запускать тест параллельно с другим агентом, сборкой или чужим TUN:
  два процесса борются за маршруты, адаптер и снимок сети.
- Не запускать, когда нужен стабильный интернет (созвон, загрузка, чужая
  работа). Телефон пользователя не трогать: TUN — только Windows-клиент.

## 2. Проверка страховки ДО прогона

Страховка — задача планировщика `LazeykaElevated` с `--restore`: она вернёт
сеть без UAC, если робот умрёт.

```powershell
Get-ScheduledTask -TaskName 'LazeykaElevated' | Select-Object TaskName,State  # State = Ready
Get-Content "$env:LOCALAPPDATA\Lazeyka\elevated.cmd"   # строка с --restore
Test-Path 'C:\Program Files\Lazeyka\myproxy-tun.exe'   # True
Get-Service LazeykaTun | Select-Object Name,Status     # Running
& 'C:\Program Files\Lazeyka\myproxy-tun.exe' --status
# ожидается: «Режим TUN: выключен», «Снимок сети: нет», «Грязный флаг: нет»
```

Нет задачи или `--restore` — прогон не начинать: сначала
`scripts/grant-elevated.ps1` от администратора (один раз, вручную).

Состояние сети до прогона, чтобы было с чем сравнивать:

```powershell
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' |
  Select-Object ProxyEnable,ProxyServer
Get-NetRoute | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1','128.0.0.0/1') }
Get-Process myproxy -ErrorAction SilentlyContinue
```

## 3. Прогон

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File F:\my_proxy\scripts\tun-run.ps1
```

Что делает робот: гасит клиентов и прокси, через задачу `LazeykaElevated`
перезапускает службу `LazeykaTun`, поднимает клиент как `myproxy.exe --connect
--tun-on` с `LZ_TUN_KEEP=1`, до 55 с ждёт оба маршрута, снимает
маршруты/ARP/ping/HTTP/DNS/выходной IP, а в `finally` делает `--restore`,
возвращает прокси `127.0.0.1:1080` и печатает проверку. Прогон идёт несколько
минут: запускать фоном и не дублировать.

Лог: `%LOCALAPPDATA%\Lazeyka\tun-run-latest.log`. Ключевые строки —
`TUN routes: True`, `https://example.com -> 200`,
`=== TUN test done, tunnel was up: True ===`, `proxy check: 200`.

## 4. Проверка ПОСЛЕ прогона

```powershell
# 1) прокси вернулся: ожидается 1 и 127.0.0.1:1080
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' |
  Select-Object ProxyEnable,ProxyServer
# 2) интернет через прокси живой: ожидается 200
& curl.exe -s -o NUL -w '%{http_code}' -x http://127.0.0.1:1080 -m 15 https://example.com/
# 3) маршрутов TUN не осталось: ожидается 0
@(Get-NetRoute | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1','128.0.0.0/1') }).Count
# 4) грязного флага нет: ожидается False
Test-Path 'C:\ProgramData\Lazeyka\tun-dirty.flag'
& 'C:\Program Files\Lazeyka\myproxy-tun.exe' --status
# 5) процессов с --tun-on нет
Get-CimInstance Win32_Process -Filter "Name='myproxy.exe'" | Select-Object ProcessId,CommandLine
```

Требуется: прокси `1` / `127.0.0.1:1080`, `curl` отдаёт `200`, маршрутов `0/1`
и `128/1` — ноль, `tun-dirty.flag` отсутствует, `--status` пишет «Режим TUN:
выключен», ни у одного процесса в `CommandLine` нет `--tun-on`.

## 5. Если сеть потеряна

```powershell
Start-ScheduledTask -TaskName 'LazeykaElevated'
Start-Sleep -Seconds 10
& 'C:\Program Files\Lazeyka\myproxy-tun.exe' --status
```

Порядок действий: сначала это; затем `Test-Path 'C:\ProgramData\Lazeyka\tun-dirty.flag'`
(флаг означает, что прошлый сеанс не вернул сеть); затем
`Get-Process myproxy | Stop-Process -Force` и повторный `--status`.
`--restore` с правами администратора и кнопка «Восстановить сеть» в карточке
делают то же самое. Если сеть не вернулась — не править маршруты вручную, а
писать в отчёт, что именно осталось.

## 6. Длинный прогон

Копия скрипта с увеличенными задержками — единственный допустимый способ
смотреть долгую работу. `finally` с `RestoreAll` сохранять обязательно:

```powershell
Copy-Item F:\my_proxy\scripts\tun-run2.ps1 "$env:LOCALAPPDATA\Lazeyka\tun-long.ps1"
# в копии: заменить ожидание маршрутов AddSeconds(55) -> своё, паузы после
# поднятия Start-Sleep -Seconds 10..12 -> больше; блок finally не трогать
powershell -NoProfile -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\Lazeyka\tun-long.ps1"
```

Удалять `try/finally`, менять `RestoreAll 'finally'` и убирать возврат прокси
нельзя: без этого сеть останется в туннеле после прогона. Лог копии —
`tun-run2-latest.log`, писать его имя в отчёт.

## 7. Выборочная маршрутизация

Правила задаются маршрутом (программа, сайт, адрес). Поток под правило идёт в
цепочку, поток вне правил — напрямую. Если правил нет вообще, в туннель
уходит всё.

Проверка — по выходному IP, а не «на глаз»:

```powershell
# сайт ИЗ правил: виден выходной IP узла
& curl.exe -s --max-time 15 https://discord.com/cdn-cgi/trace | Select-String '^ip='
# сайт ВНЕ правил: виден реальный IP машины
& curl.exe -s --max-time 12 https://api.ipify.org
```

Ожидается: у сайта из правил `ip=` — адрес узла
(`185.164.163.90`, `85.209.194.33`, `45.83.26.150`), у сайта вне правил —
домашний адрес машины. Совпадение выходных IP означает, что правила не
применяются. Готовый набор таких проверок есть в `scripts/tun-run2.ps1`.

## 8. Чек-лист

- [ ] Прочитаны §1–§2 и `docs/ОТЛАДКА-TUN.md` §«Правила безопасности».
- [ ] Другой агент TUN не гоняет; стабильный интернет сейчас не нужен.
- [ ] `LazeykaElevated` в состоянии `Ready`, в `elevated.cmd` есть `--restore`.
- [ ] Служба `LazeykaTun` — `Running`; `--status` без грязного флага.
- [ ] Снято состояние сети до прогона (прокси, маршруты, процессы).
- [ ] Прогон только через `scripts/tun-run.ps1` (или копию из §6).
- [ ] В логе есть `tunnel was up: True` и `https://example.com -> 200`.
- [ ] После прогона: прокси `1`/`127.0.0.1:1080`, `curl` через прокси `200`.
- [ ] После прогона: маршрутов `0/1` и `128/1` — ноль.
- [ ] После прогона: `tun-dirty.flag` нет, `--tun-on` процессов нет.
- [ ] Для выборочной маршрутизации сняты выходные IP из правил и вне правил.
- [ ] В отчёт приложен фрагмент лога и вывод проверок; `tun-raw-*.bin` не приложен.
