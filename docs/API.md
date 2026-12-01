# API

Два независимых API. Сервер не управляет цепочками. Клиент объявляет их сам.

Документ соответствует серверу 0.5.10 (`kServerVersion` в `cpp/src/update.cpp`).

## Панель сервера

База: `https://<домен-узла>:18443`

Заголовок управления, если вызов не из браузера: `X-API-Key: <содержимое data/management.key на этом узле>`. Ключ только на сервере, в репозиторий не кладётся.

Сессия браузера: `POST` логина отвечает `Set-Cookie: mpx=...; HttpOnly; Secure; SameSite=Lax`. Повторный заход и обновление страницы шлют эту куку. Десять неудачных входов с одного IP (админ и кабинет считаются вместе) блокируют вход с этого IP на 10 минут. Ответ `429` и текст: «Слишком много неудачных попыток. Вход с этого IP заблокирован на 10 минут.»

### Админ

| Метод | Путь | Тело | Результат |
|---|---|---|---|
| POST | `/admin/api/login` | `{"password":"..."}` | `200 {"ok":"1"}` и кука, либо `401`, либо `429` |
| POST | `/admin/api/password` | `{"old":"...","new":"..."}` | смена пароля, новый не короче 8 символов |
| GET, POST | `/admin/api/web-access` | `POST {"password":"..."}` | данные для входа в веб-панель; только с админ-ключом `X-API-Key` (без него или с чужим — `401`), короткий пароль — `400`, см. ниже |
| GET, POST | `/admin/api/settings` | поля `display_name`, `domains`, `ips`, `public_port`, `connect_ip`, `profiles`, `allow_relay`, `allow_exit`, `cover_kind`, `cover_name`, `redirect_host`, `redirect_port`, `update_url` | текущие настройки узла. Только для чтения добавлены `version`, `os`, `uptime_seconds`, `swap_total_kb`, `swap_used_kb`, `domains_list`, `ips_list` |
| GET, POST | `/admin/api/clients` | `{"username","password","note","slots"}` | список или новый клиент. У клиента есть `state` (`подключено`, `переподключается`, `ожидает`, `не подключено`), `ip`, `last_seen`, общий `up_bytes`/`down_bytes` и текущие `up_bps`/`down_bps`, гео `lat`/`lon`/`place`/`city`/`country`. У каждого слота — `public_id`, `key`, `label`, `admin_label`, `admin_note`, `name` (эффективное имя) |
| POST | `/admin/api/clients/label` | `{"public_id":"slt_...","admin_label":"...","admin_note":"..."}` или `{"id":N,"admin_label":"...","admin_note":"..."}` | принудительное имя админа и/или локальная заметка. Пустая строка снимает значение. `admin_note` отдаётся только в админских ответах |
| GET | `/admin/api/dashboard` | — | загрузка узла, скорости и ряд `series` из 300 точек (5 минут, раз в секунду): `[выгрузка, загрузка]` в байтах/с, новее справа. Ещё отдаёт `display_name`, `domains`/`domains_list`, `ips`/`ips_list`, `connect_ip`, `public_port`, `version`, `os`, `uptime_seconds`, `cpu_cores`, `load_avg`, `swap_total_kb`, `swap_used_kb`, `time_unix`, `time_utc` и `tz` (`UTC`) |
| GET | `/admin/api/chains` | — | цепочки на узле: `up_bytes`/`down_bytes` сколько прошло, `up_bps`/`down_bps` скорость выгрузки и загрузки, а для карты — `label`/`admin_label`/`name` подключения, `client` (логин), `ip` (публичный IP клиента), `lat`/`lon`/`place`/`city`/`country` |
| GET | `/admin/api/log` | — | кольцевой журнал узла: у каждой записи `t` (ISO-8601 UTC, например `2026-11-29T00:21:08Z`), `ts` (то же в unix time), `level`, `msg` |

`ips_list` — все IPv4-адреса интерфейсов узла, `domains_list` — домены из
настройки `domains` по одному. Строки `ips` и `domains` оставлены для старых
страниц и клиентов.

### Доступ к веб-панели

`GET /admin/api/web-access` (заголовок `X-API-Key` с ключом управления,
кука панели не принимается) отдаёт JSON, по которому мобильная админка
показывает адреса и данные для входа. Без ключа или с чужим ключом — `401
unauthorized`:

```json
{
  "admin_url": "https://llight3d.ru:18443/admin",
  "portal_url": "https://llight3d.ru:18443/portal",
  "login": "admin",
  "api_key": "<ключ управления этого узла>",
  "key": "<то же значение, старое имя поля>",
  "has_password": true
}
```

Адреса собираются по хосту текущего запроса: `Host` в HTTP/1.1 или
`:authority` в HTTP/2; если хост не пришёл, берётся `connect_ip`, затем
первый IP из `ips`, затем первый домен. Схема всегда `https`, порт — из
`Host` либо `public_port`. `login` — `admin_login` из настроек, по умолчанию
`admin`. Сам пароль сервер не отдаёт: в базе только его хеш, поэтому в ответе
`has_password`. `api_key` — содержимое `data/management.key`, его можно
скопировать в телефон. Ответ идёт с `Cache-Control: no-store`. Ключ и пароль
в журнал не пишутся.

`POST /admin/api/web-access` с `{"password":"..."}` (та же авторизация)
задаёт или меняет пароль администратора без старого пароля: он не короче
8 и не длиннее 200 символов. Ответ `{"ok":"1","has_password":true}`; короткий
пароль — `400`. Старый способ со старым паролем — `POST /admin/api/password`.

`profiles` — список через запятую. Рабочие: `http2_site`, `background_sync`,
`video`, `api_chat`. Узел берёт их по кругу на каждое объявление.
`http3_site` сохраняется, но QUIC этот узел не поднимает.

### Имена подключений

Слот (подключение) может иметь имя, заданное пользователем (`label`), и
принудительное имя админа (`admin_label`). Эффективное имя `name` считается
так: `admin_label` → `label` → «Слот N». Пользователь меняет только `label`
своих слотов через кабинет; админ — `admin_label` и `admin_note`. Заметка
админа (`admin_note`) в клиентский API не попадает никогда.

### Время в API

Серверная сторона живёт в UTC, местного времени в ответах нет. Все метки
времени отдаются как ISO-8601 с `Z` и/или unix time; клиент сам переводит
их в свой часовой пояс. Это касается `/admin/api/log`, `/admin/api/dashboard`
и строк `update.log` в `/admin/api/version` (этот файл тоже ведётся в UTC).


### Кабинет

| Метод | Путь | Тело | Результат |
|---|---|---|---|
| POST | `/portal/api/login` | `{"username","password"}` | кука и ключи слотов |
| GET | `/portal/api/session` | кука | то же без пароля, для обновления страницы |
| POST | `/portal/api/slots/label` | `{"public_id":"slt_...","label":"..."}` | сохранить имя своего подключения; пустая строка сбрасывает. Чужие слоты недоступны |
| GET | `/portal/api/qr?slot=<public_id>` | кука | SVG с ключом |
| GET | `/portal/api/config` | кука | JSON для приложения; в `servers[]` есть `label` и `slot_name` |

В ответах кабинета у каждого слота: `public_id`, `key`, `label` (имя от
пользователя), `name` (эффективное имя), `online`, `state`, `up_bytes` и
`down_bytes` (сколько прошло), `last_seen` (unix time), `chains` (сколько
живых цепочек). `admin_label` и `admin_note` кабинету не отдаются никогда.

Ключ слота — текст `mpx-slot-v1` с полями `server_id`, `domain`, `slot_public`, `slot_key`.

## Обновление Android-клиента

Без авторизации. Отдаётся любым узлом из его `data/release/`; источник —
третий узел, на узлы 1 и 2 файлы копируются отдельно.

| Метод | Путь | Результат |
|---|---|---|
| GET | `/api/v1/app/version` | JSON `{"app","version","version_code","apk","sha256","size"}` из `data/release/app.json`; нет файла — 404 |
| GET | `/api/v1/app/release.apk` | `data/release/lazeyka.apk`, `application/vnd.android.package-archive`, `Cache-Control: no-store`; нет файла — 404 |

`app.json` пишется при выпуске: `app` — `lazeyka-android`, `version` —
`versionName` APK, `version_code` — `versionCode`, `apk` — путь
`/api/v1/app/release.apk` (можно полный https-адрес), `sha256` и `size` — от
самого файла APK. Пути `/api/v1/app/...` входят в `served_locally()`, поэтому
маскировка их не перехватывает.

## Обновление Android-админки

Устроено так же, как обновление клиента, но файлы свои и без авторизации.
Источник — также третий узел, на узлы 1 и 2 файлы копируются отдельно.

| Метод | Путь | Результат |
|---|---|---|
| GET | `/api/v1/admin-app/version` | JSON `{"app","version","version_code","apk","sha256","size"}` из `data/release/admin-app.json`, `Cache-Control: no-store`; нет файла — 404 |
| GET | `/api/v1/admin-app/release.apk` | `data/release/admin-app.apk`, `application/vnd.android.package-archive`, `Cache-Control: no-store`; нет файла — 404 |

`admin-app.json` пишется при выпуске админки: `app` — `lazeyka-admin`,
`version` — `versionName` APK, `version_code` — `versionCode`, `apk` — путь
`/api/v1/admin-app/release.apk` (можно полный https-адрес), `sha256` и
`size` — от самого файла APK. `sha256` и `size` должны совпадать с реальным
`admin-app.apk`: приложение сверяет контрольную сумму (а размер — как
запасную проверку), и при расхождении обновление не установится. Пути
`/api/v1/admin-app/...` входят в `served_locally()`, маскировка их не
перехватывает.

## Локальный API приложения

Слушает только `127.0.0.1:19080`. Заголовок `X-API-Key` из `%APPDATA%\myproxy\client-api.key`.

| Метод | Путь | Тело | Результат |
|---|---|---|---|
| GET | `/v1/state` | — | серверы, цепочки, включено ли подключение |
| POST | `/v1/servers` | текст ключа `mpx-slot-v1` | добавить сервер в список. В цепочку он сам не попадает |
| POST | `/v1/connect` | `{"enabled":true}` или `{"enabled":false}` | объявлять цепочки или остановиться |

Цепочка собирается в окне: серверы слева, звенья слева направо, двойной щелчок по звену. Галка «Каждые 3 минуты…» меняет, с какого сервера цепочка начинается.
