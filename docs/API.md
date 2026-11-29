# API

Два независимых API. Сервер не управляет цепочками. Клиент объявляет их сам.

## Панель сервера

База: `https://<домен-узла>:18443`

Заголовок управления, если вызов не из браузера: `X-API-Key: <содержимое data/management.key на этом узле>`. Ключ только на сервере, в репозиторий не кладётся.

Сессия браузера: `POST` логина отвечает `Set-Cookie: mpx=...; HttpOnly; Secure; SameSite=Lax`. Повторный заход и обновление страницы шлют эту куку. Десять неудачных входов с одного IP (админ и кабинет считаются вместе) блокируют вход с этого IP на 10 минут. Ответ `429` и текст: «Слишком много неудачных попыток. Вход с этого IP заблокирован на 10 минут.»

### Админ

| Метод | Путь | Тело | Результат |
|---|---|---|---|
| POST | `/admin/api/login` | `{"password":"..."}` | `200 {"ok":"1"}` и кука, либо `401`, либо `429` |
| POST | `/admin/api/password` | `{"old":"...","new":"..."}` | смена пароля, новый не короче 8 символов |
| GET, POST | `/admin/api/settings` | поля `display_name`, `domains`, `ips`, `public_port`, `connect_ip`, `profiles`, `allow_relay`, `allow_exit`, `cover_kind`, `cover_name`, `redirect_host`, `redirect_port`, `update_url` | текущие настройки узла |
| GET, POST | `/admin/api/clients` | `{"username","password","note","slots"}` | список или новый клиент. У клиента есть `state` (`подключено`, `переподключается`, `ожидает`, `не подключено`), `ip`, `last_seen`, общий `up_bytes`/`down_bytes` и текущие `up_bps`/`down_bps` |
| GET | `/admin/api/dashboard` | — | загрузка узла, скорости и ряд `series` из 300 точек (5 минут, раз в секунду): `[выгрузка, загрузка]` в байтах/с, новее справа. Ещё отдаёт `display_name`, `domains`, `ips`, `connect_ip`, `version`, `time_unix`, `time_utc` и `tz` (`UTC`) |
| GET | `/admin/api/chains` | — | цепочки на узле: `up_bytes`/`down_bytes` сколько прошло, `up_bps`/`down_bps` скорость выгрузки и загрузки |
| GET | `/admin/api/log` | — | кольцевой журнал узла: у каждой записи `t` (ISO-8601 UTC, например `2026-11-29T00:21:08Z`), `ts` (то же в unix time), `level`, `msg` |

`profiles` — список через запятую. Рабочие: `http2_site`, `background_sync`,
`video`, `api_chat`. Узел берёт их по кругу на каждое объявление.
`http3_site` сохраняется, но QUIC этот узел не поднимает.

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
| GET | `/portal/api/qr?slot=<public_id>` | кука | SVG с ключом |
| GET | `/portal/api/config` | кука | JSON для приложения |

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

## Локальный API приложения

Слушает только `127.0.0.1:19080`. Заголовок `X-API-Key` из `%APPDATA%\myproxy\client-api.key`.

| Метод | Путь | Тело | Результат |
|---|---|---|---|
| GET | `/v1/state` | — | серверы, цепочки, включено ли подключение |
| POST | `/v1/servers` | текст ключа `mpx-slot-v1` | добавить сервер в список. В цепочку он сам не попадает |
| POST | `/v1/connect` | `{"enabled":true}` или `{"enabled":false}` | объявлять цепочки или остановиться |

Цепочка собирается в окне: серверы слева, звенья слева направо, двойной щелчок по звену. Галка «Каждые 3 минуты…» меняет, с какого сервера цепочка начинается.
