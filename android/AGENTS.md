# AGENTS.md — Android-клиент «Лазейка»

Этот файл дополняет корневой `AGENTS.md`. Здесь — только то, что важно при
работе с `android/`. Подробное описание устройства, страниц и известных
ошибок — в `docs/ТЕЛЕФОН.md`; протокол — в `docs/протокол-общения.txt`.

---

## 1. Что это

Отдельное приложение, не правка Windows-клиента. Пакет `ru.lazeyka.app`,
видимое имя «Лазейка», только портретная ориентация. Захватывает IPv4 через
`VpnService`, поднимает tun `10.77.0.2/32`, MTU 1280, DNS `10.77.0.1`,
исключает само себя из VPN.

Текущая версия: `versionName 0.6`, `versionCode 5`, minSdk 29, targetSdk 33,
compileSdk 34. Release-подписи нет.

---

## 2. Что нельзя ломать

- Пока пользователь не нажал «Подключить», VPN не поднят и телефон ходит в
  сеть как обычно.
- Своё приложение (`ru.lazeyka.app`) исключено из tun. Иначе получится цикл
  «туннель → свой же туннель».
- Часовой пояс телефона приложение не меняет.
- Чужой VPN не трогать. `onRevoke()` должен корректно выключать туннель.
- Если процесс упал, Android сам убирает tun; после падения телефон должен
  вернуться в обычную сеть.
- `state.json`, QR и текст `mpx-slot-v1` содержат секрет слота. Не вставлять
  их в чат, коммит, issue и документацию. Один слот может работать сразу на
  телефоне и на ПК.
- Протокол MPX1 не менять без правки `docs/протокол-общения.txt` и
  совместимости с сервером и Windows-клиентом.

---

## 3. Сборка, установка, отладка

Окружение на этом компьютере:

```
JAVA_HOME = F:\my_proxy\tools\jdk-17.0.21.1+2
SDK       = C:\asdk   (android/local.properties: sdk.dir=C:\\asdk)
Gradle    = C:\gradle-8.10.2\bin\gradle.bat
adb       = F:\my_proxy\tools\platform-tools\adb.exe
```

Сборка:

```powershell
$env:JAVA_HOME = 'F:\my_proxy\tools\jdk-17.0.21.1+2'
& C:\gradle-8.10.2\bin\gradle.bat -p F:\my_proxy\android assembleDebug --console=plain
```

APK: `android/app/build/outputs/apk/debug/app-debug.apk`.

Установка и запуск — по умолчанию на эмуляторе:

```powershell
$adb = 'F:\my_proxy\tools\platform-tools\adb.exe'
& $adb devices -l
& $adb -s emulator-5554 install -r F:\my_proxy\android\app\build\outputs\apk\debug\app-debug.apk
& $adb -s emulator-5554 shell am start -n ru.lazeyka.app/.MainActivity
```

Тесты по умолчанию идут на эмуляторе: `C:\asdk`, AVD `lazeyka33`
(`emulator-5554`). Запуск эмулятора:
`& C:\asdk\emulator\emulator.exe -avd lazeyka33`. Телефон пользователя не
трогать: установка на реальный телефон — только по прямой просьбе
пользователя, настройки устройства не менять.

Реальный телефон для проверки, когда о нём попросят: realme RMX3151,
Android 13 (API 33), серийный `RWH6NFNBXK45AQSK`. Debug-сборка позволяет
`run-as`:

```powershell
& $adb -s emulator-5554 shell run-as ru.lazeyka.app ls -la files
& $adb -s emulator-5554 shell run-as ru.lazeyka.app cat files/state.json
```

Вывод `state.json` содержит настоящие ключи. Не публиковать.

Логи падений:

```powershell
& $adb -s emulator-5554 logcat -d -t 300 | Select-String 'AndroidRuntime|ru.lazeyka'
```

---

## 4. Архитектура

```
MainActivity (DrawerLayout: CONNECT/SERVERS/CHAINS/SETTINGS/LOGS)
      |
      v
AppState (servers, chains, reannounce, bypass)  <--> files/state.json
      |
      v
Engine.tick() --announce--> H2Post --TLS/ALPN h2--> узел :18443
      |                        MPX1: announce / ack / session
      v
TunnelService (VpnService)
      |
      v
TunNat (userspace IPv4)
      |-- TCP --> route() --> Engine.openFlow() --> Flow (HTTP/2)
      |-- TCP --> route() --> прямой Socket (protected)
      |-- UDP 53 --> DNS-прокси на 1.1.1.1
      |-- UDP другое --> напрямую или дроп
```

Файлы: `MainActivity.kt` (весь UI кодом, без XML), `Engine.kt` (объявление,
сессия, проба, `reconnect`, `linkState`), `H2.kt` (ручной HTTP/2 + HPACK),
`Wire.kt` (кадры), `Crypto.kt` (ChaCha20-Poly1305, HKDF-SHA3), `Model.kt`
(модель, `state.json`, разбор ключей, правила), `Tun.kt` (TCP/UDP/DNS),
`TunnelService.kt`, `Probe.kt`, `Diag.kt` (диагностика скорости по Intent
extra `diag`, в интерфейсе её не видно).

---

## 5. Правила интерфейса

- Виджеты строятся кодом; XML-разметки нет. Держитесь существующих
  `label()`, `button()`, `row()`, `col()`, `muted()`.
- Страницы: `CONNECT`, `SERVERS`, `CHAINS`, `SETTINGS`, `LOGS`. Заголовок
  меняется в `titleOf()`.
- `AppState.gen` — счётчик изменений. Если он изменился, `tick` перерисовывает
  страницу; живые поля обновляются по `tag` (`conn-status`, `conn-power`,
  `flag-*` и т. п.). Новые живые поля тоже помечайте тегом.
- Тёмная тема: фон `#12151c`, карточки `#1c2230`, текст `#e8edf5`, акцент
  `#e0a15a`, «работает» `#9ddeb6`, ошибка `#f0b4b0`.
- Тексты — по-русски, обращение к человеку, без технического жаргона в
  пользовательских сообщениях.
- После изменения модели или настроек вызывайте `AppState.save(ctx)` и
  `AppState.touch()`, иначе UI не обновится.

---

## 6. Сеть и протокол

- Объявление: `Engine.announce()`. Тело — кадр `kAnnounce` (26 байт
  заголовка + JSON), при необходимости добитый `kPad` до размера профиля.
- Ответ — `kAnnounceAck` или `kError`. Таймаут ответа — 8 секунд.
- Сессия: `wrap = HKDF(secret, "sess:" + hex(chain_id))`, открыть
  `session`, должно получиться 32 байта.
- `auth`-билет: `HKDF(secret, "auth")`, AD = `chain_id`, внутри `slot`,
  `ts`, `nonce`, `hop_index`. Расхождение часов — не больше 120 секунд.
- `H2Post` проверяет цепочку сертификатов системным хранилищем, но не
  включает проверку имени хоста. IP вместо домена не поддерживается:
  `SNIHostName` бросит исключение.
- Сервер забывает цепочку после 150 секунд без объявлений, `kControl` и
  `kData`. Клиент объявляется не реже раза в минуту, поэтому 600 в UI
  безопасны.
- У сервера может быть поле `ip`: тогда TCP идёт по нему, а домен остаётся
  для TLS (SNI и сертификат). Смотри `ServerInfo.connectHost()`.
- Один слот может держать несколько живых цепочек одновременно: так один ключ
  работает и на телефоне, и на компьютере. Старые цепочки того же слота не
  удаляются при появлении новой — их убирает общая чистка по 150 секундам без
  объявлений, `kControl` и `kData`.

---

## 7. Известные ловушки

Подробности и приоритеты — `docs/ТЕЛЕФОН.md` §10. Кратко:

- `/proc/net/tcp` на Android 13 недоступен приложению, поэтому правила по
  приложениям не работают. Нужен `ConnectivityManager.getConnectionOwnerUid`.
- `editHop`: выбранные сервер и домен не применяются по «ОК»; нужно нажать
  «Добавить сервер в это звено». Заменить единственный сервер через диалог
  нельзя.
- При неудачной ротации восстанавливаются `id`/`session`/`ready`, но не
  `pick`/`sig`.
- `linkState()` показывает «работает», если готова хотя бы одна цепочка.
- Если подходящая цепочка не готова, TCP получает RST, UDP — дроп. При
  `fallback` это временно лишает телефон обычного интернета.
- UDP через цепочку не проксируется; QUIC/HTTP3 идут напрямую или падают на
  TCP.
- IPv6 не захватывается: добавлен только `0.0.0.0/0`.
- TCP-стек упрощён: нет ACK/повторов/перестановки/окна/half-close.
- HTTP/2 flow control не пополняется; большие загрузки могут встать.
- DNS жёстко на `1.1.1.1`, AAAA синтетически пустой, кэш имён не истекает.
- `stopWithTask="false"`: свайп из недавних не выключает VPN.
- `POST_NOTIFICATIONS` объявлен, но не запрашивается.

Не «исправляйте» это вслепую: сначала проверьте на эмуляторе и опишите
поведение до/после.

---

## 8. Минимальная проверка после правок

1. `assembleDebug` проходит.
2. APK ставится поверх старой версии на эмуляторе, приложение открывается.
3. VPN выключен — телефон в сети, обычные сайты открываются.
4. VPN включён, цепочка готова — подходящий трафик идёт через неё.
5. «Отключить» — VPN снят, обычная сеть вернулась.
6. В журнале нет неожиданных ошибок; `logcat` не показывает падений.
7. Если меняли `state.json`/ключи — старые данные читаются, новые
   сохраняются после перезапуска.

Перед коммитом: `git status` и `git diff` только по своим файлам. Сборку,
`local.properties`, `state.json` и `tools/` не коммитить.
