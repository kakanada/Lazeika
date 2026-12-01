#pragma once
// Версия ПО, выпуск бинарника и обновление с узла-источника.
#include "http_server.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace mpx {

// Версия ПО узла. Узел 3 (45.83.26.150) раздаёт её как актуальную.
// 0.5.0 — протокол v2: мультиплексирование, профили, cover_kind.
// 0.5.2 — версия и итог обновления видны в админке и мобильной панели.
// 0.5.3 — журнал и служебное время только в UTC, у каждого узла своё имя.
// 0.5.4 — раздача Android-клиента: /api/v1/app/version и /api/v1/app/release.apk.
// 0.5.5 — шейпер TLS-записей: исходящие данные уходят записями 12–16 КиБ
//         (у профиля «сайт» — 1–4 КиБ), а не по кадру 8 КБ на SSL_write.
// 0.5.6 — имена подключений: label от пользователя, принудительное имя и
//         локальная заметка админа; подробности узла (swap, все IP, ОС,
//         аптайм) и данные для карты подключений (IP клиента, гео).
// 0.5.7 — подробный журнал с уровнями debug/info/warning/error/critical:
//         стабильные маркеры и UTC-время в journalctl, level/t/ts и фильтры
//         в /admin/api/log, отбор по уровням в веб-панели и мобильной админке.
// 0.5.8 — раздача обновлений админ-приложения и данные входа в веб-панель.
// 0.5.9 — монолит server.cpp разложен по модулям (app, util, logging, sysinfo,
//         net, sessions, filters, profiles, cover, tls_shaper, chains,
//         http_server, admin_api, portal, update, proxy_h2), новый код на Qt;
//         протокол и API не менялись.
// 0.5.10 — возвращены раздача админ-приложения (/api/v1/admin-app/...) и
//          данные входа в веб-панель (/admin/api/web-access), потерянные
//          при модуляризации; API прежний.
// 0.5.11 — единый браузерный TLS-профиль (TLS 1.3/1.2, тикеты, ALPN h2)
//          и поведение обычного HTTPS-сервера на TCP-пробы без TLS.
extern const char* kServerVersion;

std::vector<int> version_parts(const std::string& v);
bool version_newer(const std::string& a, const std::string& b);

// Отдаваемый бинарник: data/release/myproxy-server, иначе собственный файл.
std::string release_binary();

// Короткий GET по https через curl (QProcess, без shell).
std::string fetch_url_text(const std::string& url, int timeout_sec);
std::string json_version_of(const std::string& text);

// Последние строки журнала обновления. update-self.sh пишет его в каталог
// узла (~/myproxy/update.log), а не в data/, поэтому смотрим оба места.
std::vector<std::string> update_log_tail(size_t max_lines);

// /api/v1/version, /api/v1/release*, /api/v1/app*, /admin/api/version,
// /admin/api/update. Возвращает true, если путь обслужен.
bool update_handle(HttpCtx& q);

}  // namespace mpx
