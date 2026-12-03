# Лазейка (myproxy)

Своя сеть обхода ограничений: клиент заворачивает трафик в HTTPS/HTTP2 и
собственный протокол MPX1, цепочка из нескольких узлов передаёт его дальше,
последний узел выходит в интернет. Готовые VPN/прокси-протоколы (VLESS,
Reality, VMess, Hysteria и подобные) не используются — только собственная
оболочка MPX1.

Проект личный: три VPS, один владелец. Всё описание — по-русски.

## Что в репозитории

| Часть | Где | Что делает |
|---|---|---|
| Сервер узла (C++/Qt6) | `cpp/src/server.cpp` + модули `cpp/src/*.cpp` | TLS на `:18443`, HTTP/2, MPX1, цепочки, слоты, админ-API, кабинет, заглушка, раздача обновлений |
| Windows-клиент | `cpp/src/desktop.cpp` + модули `cpp/src/client_*.cpp`, `cpp/build-win/` | окно, цепочки, системный прокси, TUN (Wintun), маскировка |
| Android-клиент | `android/` (Kotlin, `ru.lazeyka.app`) | VpnService, выборочная маршрутизация, обновление из приложения |
| Android-админка | `android-admin/` (Kotlin, `ru.lazeyka.panel`) | управление узлами с телефона: обзор, серверы, клиенты, подключения, фильтр, веб-панель |
| Веб-панель и кабинет | `web/panel/`, `cpp/src/portal.cpp` | админка узла в браузере (три темы) и кабинет пользователя |
| Установка узла с нуля | `server-kit/` | `install.sh`, юнит systemd, страницы, проверки — без секретов |
| Отделы | `departments/{server,desktop,android-client,android-admin}/` | по папке на отдел: `README.md` (что за отдел, файлы, сборка, проверка) и `JOURNAL.md` (журнал) |
| Документация | `docs/` | протокол, архитектура, развёртывание, клиенты, команда, передача проекта |

## Структура проекта

Корень держим без свалки — код по папкам, документы в `docs/`, отделы в
`departments/`, секреты в `secrets/` (в git не входит).

```
android/         Android-клиент            android-admin/  Android-админка
cpp/             сервер и Windows-клиент   server-kit/     установка узла с нуля
web/             панель, кабинет, заглушка scripts/        служебные скрипты
docs/            документация             departments/    отделы и их журналы
secrets/         пароли и ключи (gitignored)
legacy/          ранний Go-сервер и Docker-план, не развивать
tools/, backup/  JDK, adb, локальный архив (в git не входят)
```

Ранний Go-прототип и Docker-план лежат в `legacy/` — `cmd/`, `internal/`,
`Dockerfile`, `docker-compose.yml`, `go.mod`, `opencode.json` (см.
`legacy/README.md`). Рабочий сервер — C++ в `cpp/`. Этим каталогам не
следовать.

## Текущие версии

| Компонент | Версия | Где задаётся |
|---|---|---|
| Сервер | 0.5.11 | `cpp/src/update.cpp` (`kServerVersion`), `server-kit/VERSION` |
| ПК-клиент | 01.95 | `cpp/build-win/app_version.h` (`APP_VERSION`), счётчик `cpp/src/app_build.txt` |
| Android-клиент | 0.9 / код 8 | `android/app/build.gradle.kts` |
| Android-админка | 0.21 / код 21 | `android-admin/app/build.gradle.kts` |

Версия сервера на всех трёх узлах — 0.5.11; клиент 0.9/8 и админка 0.21/21
раздаются всеми узлами через `/api/v1/app/*` и `/api/v1/admin-app/*`.

## Узлы и адреса

| Узел | IP | Имена | Роль |
|---|---|---|---|
| VPS 1 | 185.164.163.90 | `vps1.llight3d.ru` | обычный узел |
| VPS 2 | 85.209.194.33 | `vps2.llight3d.ru` | узел; там же внутренний сайт «Змейка» на `:127.0.0.1:8443` |
| VPS 3 | 45.83.26.150 | `llight3d.ru`, `www.llight3d.ru`, `vps3.llight3d.ru` | источник обновлений ПО (`/api/v1/release`) |

Порт службы — `:18443` по TLS (менять нельзя без прямой просьбы). Порт 443,
nginx и xray на узлах не трогаются. Сертификаты Let's Encrypt продлены до
1 марта 2027.

## Сборка

### Сервер (собирается на Linux-узле, не на Windows)

```sh
cd ~/myproxy-cpp/cpp
make -j1
```

Нужны OpenSSL, SQLite, pthread и Qt6 Core (`qt6-base-dev` при сборке,
`libqt6core6` в рантайме). `-j1` — не случайность: на узлах мало памяти.

Установка узла с нуля — `server-kit/README.md`; порядок выкладки —
`cpp/AGENTS.md`; подробности — `docs/РАЗВЁРТЫВАНИЕ.md`.

### Windows-клиент

```powershell
$env:PATH = 'C:\Qt\Tools\mingw1310_64\bin;' + $env:PATH
cmake --build cpp\build-win --config Release
```

Перед линковкой остановить работающий `myproxy.exe`. Рядом с бинарником
должны лежать `wintun.dll` и TLS-бэкенд Qt (`build-win/tls/*`).

### Android-клиент и админка

```powershell
$env:JAVA_HOME = 'F:\my_proxy\tools\jdk-17.0.21.1+2'
& C:\gradle-8.10.2\bin\gradle.bat -p F:\my_proxy\android assembleDebug --console=plain
& C:\gradle-8.10.2\bin\gradle.bat -p F:\my_proxy\android-admin assembleRelease --console=plain
```

APK: `android/app/build/outputs/apk/debug/app-debug.apk`,
`android-admin/app/build/outputs/apk/release/app-release.apk`. Установка — на
эмулятор (`C:\asdk`, AVD `lazeyka33`, adb `F:\my_proxy\tools\platform-tools\adb.exe`);
на реальный телефон — только по прямой просьбе владельца.

Подписи: клиент — отладочный ключ (`debuggable=true`, ключ и флаг
согласованы), админка — свой release-ключ `CN=Lazeyka` плюс
`SigningCertificateLineage` со старым ключом, чтобы обновление ставилось
поверх всех прежних версий. Порядок выпуска —
`docs/ОБНОВЛЕНИЯ-ПРИЛОЖЕНИЙ.md`.

## Где релизы

- Android-клиент и Android-админка: <https://github.com/kakanada/lazeyka-mobile>
  (теги `vX.Y`, ассеты `lazeyka-*.apk`).
- Windows-клиент и TUN-служба: <https://github.com/kakanada/lazeyka-desktop>.
- Сервер и установка узла: <https://github.com/kakanada/Lazeika> (этот
  репозиторий; архив `server-kit/` — в релизах).

Внутри сети обновления раздаются не с GitHub, а с узлов: `/api/v1/version`,
`/api/v1/release` (+`.sha256`), `/api/v1/app/version|release.apk`,
`/api/v1/admin-app/version|release.apk`.

## С чего начать чтение

1. `docs/КОМАНДА.md` — кто чем занимается: дирижёр, руководители отделов,
   работники; модели; передача поколения.
2. `docs/ПЛЕЙБУК.md` — порядок работы и критерии готовности.
3. `docs/АГЕНТАМ.md` — передача проекта: состояние, версии, как обновлять.
4. `docs/состояние.txt` — что где лежит, узлы, ограничения.
5. `docs/РАЗРАБОТКА.md` — архитектура сервера, модули, MPX1.
6. `docs/протокол-общения.txt` — байты протокола.
7. `docs/РАЗВЁРТЫВАНИЕ.md` — установка узла, обновление, бэкап.
8. `docs/ДОСТУП.md` — адреса панелей и как войти (без паролей).

Правила для агентов — `AGENTS.md`, `android/AGENTS.md`, `cpp/AGENTS.md`.
Работа по отделу — `departments/<отдел>/README.md` и `JOURNAL.md`.

## Безопасность

Пароли, SSH-ключи и содержимое `secrets/` (в том числе `secrets/ДОСТУП.txt`),
`state.json` с телефона не публикуются. `management.key` узла равносилен
паролю веб-панели:
`/admin/api/web-access` отдаёт пароль администратора открытым текстом по
этому ключу. Сборочные каталоги, логи и скрипты с живыми паролями в git не
попадают (`.gitignore`, раздел 6 в `AGENTS.md`).
