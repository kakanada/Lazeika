> **Исторический документ.** Описывает ранний этап, текущему состоянию не соответствует. Актуальное — `docs/состояние.txt` и `docs/АГЕНТАМ.md`.

# Implementation decisions (v1)

Этот файл описывает ранний план, не текущую программу. Часть решений уже другая: сервер на C++, порт 18443, окно называется «Лазейка», TUN не сделан. Для продолжения читать `docs/состояние.txt`, `docs/как-продолжить.txt` и `docs/протокол-общения.txt`.

Spec gaps are closed here. Change only if a later version needs it.

## Protocol

- Wire magic: `MPX1`.
- Chain ID: 16 random bytes.
- Slot keys: 32-byte secrets, shown as `mpk1.` + base32.
- Session key: 32 bytes from last hop CSPRNG.
- AEAD: ChaCha20-Poly1305. Nonce: 12 random bytes prefixed to ciphertext.
- Announce travels hop-to-hop over TLS 1.3. Session key returns on that same reverse path (TLS already protects hops). Client receives `AEAD(HKDF(slot_key_of_first_hop, chain_id, "sess"), session_key)`.
- Any hop can decrypt payload (matches spec). This is a personal proxy, not onion anonymity.
- Per-hop auth blob: `AEAD(HKDF(slot_key, "auth"), {chain_id, hop_index, unix_ts, nonce})`. Timestamp skew ±120s.
- One active chain per slot. Second announce with same slot is rejected until idle timeout.
- Chain idle timeout: 150s. Client reannounce default: 60s.
- Inter-server forward: HTTPS to next hop domain, same HTTP/2 camouflage path family.

## Camouflage (v1)

Enabled profiles: `http2_site`, `api_chat`. Others are stored in config but not selected.
- `http2_site`: HTTP/2 POST to decoy asset paths (`/static/js/app-*.js` style) with browser-like headers.
- `api_chat`: HTTP/2 POST `/api/v1/sync` with JSON envelope wrapping ciphertext.

TLS is terminated in the Go process (not nginx) so decoy and proxy share :443.

## Server

- SQLite for admins, clients, slots, domains/IPs, settings.
- First boot creates admin password (printed once) and management API key file `/data/management.key`.
- Can be relay, exit, or both (`allow_relay`, `allow_exit`).
- Multiple bind IPs / hostnames: SNI + Host must match a configured domain; chain uses server_id not a single hostname.

## Client / watchdog

- Console client is the core. GUI (later) talks to the same local control socket.
- TUN via wintun when present; otherwise SOCKS5 `127.0.0.1:1080` still works.
- Watchdog snapshots routes/DNS, starts client, heartbeats via named pipe. Unexpected death → restore snapshot, log, restart client. Clean client exit → watchdog exits.
- Default route is `0.0.0.0/1` + `128.0.0.0/1` via TUN so the original default remains as fallback after restore.
- Exclude server IPs from TUN so the chain itself is not looped.

## Management API

- Listen `127.0.0.1:9090` by default (remote use via SSH tunnel). Optional bind `0.0.0.0` with TLS.
- Header `X-API-Key`.
- Key is generated locally, never committed.
