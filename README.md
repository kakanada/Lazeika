# myproxy

Личная децентрализованная прокси-сеть: автономные Docker-узлы, цепочки на клиенте, маскировка под HTTPS-сайт, Windows TUN/SOCKS + watchdog.

Домены подставляются позже. Пока узлы поднимаются с self-signed TLS (`insecure_tls` на клиенте).

## Состав

| Бинарь | Назначение |
|--------|------------|
| `myproxy-server` | Узел: decoy-сайт, панели, цепочки, выход в интернет |
| `myproxy-client` | Консольный клиент (SOCKS5, локальное API) |
| `myproxy-watchdog` | Следит за клиентом, чинит маршруты, перезапускает |

## Сервер

```bash
docker compose up -d --build
```

- Сайт / панель: `https://<host>/` и `/admin`, `/portal`
- Management API: `http://127.0.0.1:9090/v1/...` заголовок `X-API-Key`
- Пароль админа: `server-data/admin.password` (только при первом старте)
- Ключ API: `server-data/management.key` (не коммитить)

Создать клиента: админка или

```bash
curl -k -H "X-API-Key: $(cat server-data/management.key)" \
  -H "Content-Type: application/json" \
  -d '{"username":"u","password":"p","note":"me","slots":2}' \
  http://127.0.0.1:9090/v1/clients
```

## Клиент (Windows)

```powershell
.\bin\myproxy-watchdog.exe
# или напрямую:
.\bin\myproxy-client.exe -import key.txt
```

SOCKS5: `127.0.0.1:1080`  
Локальное API: `http://127.0.0.1:1874/v1/status` с `X-API-Key` из `%AppData%\myproxy\management.key`

Watchdog снимает снимок маршрутов, при падении клиента восстанавливает интернет и запускает клиент снова. Чистое завершение клиента (`Ctrl+C` / `/v1/disconnect`) гасит watchdog.

## Решения по протоколу

См. `docs/DECISIONS.md`.
