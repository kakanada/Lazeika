## Отдел: Android-клиент

**Что делает:** мобильный клиент «Лазейки» (`ru.lazeyka.app`) — объявление,
сессия, ручной HTTP/2 поверх TLS, кадры MPX1, userspace-сеть в `VpnService`.

**Код отдела (физические пути):**

- `android/` — Gradle-проект целиком
- `android/app/src/main/java/ru/lazeyka/app/` — `MainActivity.kt` (интерфейс,
  меню, диалоги), `Engine.kt` (объявление, сессия, проба, reconnect), `H2.kt`,
  `Wire.kt`, `Crypto.kt`, `Model.kt`, `Tun.kt`, `TunnelService.kt`, `Probe.kt`,
  `Diag.kt`
- `android/local.properties` — `sdk.dir=C:\asdk`

**Сборка и проверка:**

```powershell
$env:JAVA_HOME = 'F:\my_proxy\tools\jdk-17.0.21.1+2'
& C:\gradle-8.10.2\bin\gradle.bat -p F:\my_proxy\android assembleDebug --console=plain
```

Результат: `android/app/build/outputs/apk/debug/app-debug.apk`.

Установка на эмулятор (`C:\asdk`, AVD `lazeyka33`) и запуск:

```powershell
$adb = 'F:\my_proxy\tools\platform-tools\adb.exe'
& $adb install -r F:\my_proxy\android\app\build\outputs\apk\debug\app-debug.apk
& $adb shell am start -n ru.lazeyka.app/.MainActivity
```

Проверка руками, обязательная после правок: VPN выключен — обычный интернет;
включён — трафик подходящей цепочки идёт через неё; «Отключить» возвращает
обычную сеть. На реальный телефон ставить только по прямой просьбе
пользователя. Автотестов в проекте нет.

**Границы ответственности:**

Входит: приложение `ru.lazeyka.app`, его интерфейс, движок, `Tun`, `H2`.

Не входит: админка узлов (`ru.lazeyka.panel` — отдел `android-admin`), сервер
и ПК-клиент. Протокол MPX1 не меняется в одиночку: правка кадров требует
изменений на сервере, в ПК-клиенте и в `docs/протокол-общения.txt`.

**Выпуск обновлений:** любая версия должна ставиться поверх любой предыдущей.
Подпись APK не менять без ротации ключа и `SigningCertificateLineage`.
Порядок — `docs/ОБНОВЛЕНИЯ-ПРИЛОЖЕНИЙ.md`, `docs/PLAY-PROTECT.md`,
устройство приложения — `docs/ТЕЛЕФОН.md`.

**Журнал отдела:** `JOURNAL.md` (рядом)
