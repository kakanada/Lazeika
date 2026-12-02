#include "cover.hpp"

#include "util.hpp"

#include <QHash>
#include <QMutex>
#include <QMutexLocker>
#include <QString>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace mpx {

std::string cover_kind() {
    std::string k = trim(G->store.get("cover_kind", "site"));
    if (k != "site" && k != "api" && k != "game" && k != "video" && k != "off") k = "site";
    return k;
}

bool cover_kind_ok(const std::string& k) {
    return k == "site" || k == "api" || k == "game" || k == "video" || k == "off";
}

std::string cover_name() {
    const std::string n = one_line(trim(G->store.get("cover_name")));
    return utf8_truncate(n, 64);
}

bool redirect_on() {
    return !trim(G->store.get("redirect_host")).empty();
}

// Маскировочный сервис бывает и на TLS-порту: обычная картина — локальный
// nginx на 443 с сертификатом. Если идти туда открытым HTTP, nginx отвечает
// 400 «The plain HTTP request was sent to HTTPS port», и это единственное,
// что видит случайный посетитель. Схему задаёт redirect_scheme («http» или
// «https»); пустое значение угадываем по порту, чтобы старые настройки
// (redirect_host=127.0.0.1, redirect_port=443) заработали без правки.
bool redirect_tls() {
    const std::string s = lower_copy(trim(G->store.get("redirect_scheme")));
    if (s == "https") return true;
    if (s == "http") return false;
    const int port = std::atoi(G->store.get("redirect_port", "80").c_str());
    return port == 443 || port == 8443 || port == 9443;
}

// Пути, которые узел обслуживает сам и никогда не отдаёт в redirect:
// админка, портал, панель, версия и релиз (клиента и админ-приложения).
// Цепочки на POST /api/v1/* разбираются в HTTP/2-потоке до этой развилки.
bool served_locally(const std::string& path) {
    return path == "/api/v1/version" || path == "/api/v1/release" ||
           path == "/api/v1/release.sha256" || path.rfind("/api/v1/app/", 0) == 0 ||
           path.rfind("/api/v1/admin-app/", 0) == 0 || path == "/v1/health" ||
           path == "/admin" || path == "/admin/" || path.rfind("/admin/", 0) == 0 ||
           path == "/portal" || path == "/portal/" || path.rfind("/portal/", 0) == 0 ||
           path.rfind("/panel/", 0) == 0;
}

// Один раз при старте и при смене настроек, а не на каждый запрос.
void log_cover_config() {
    // Здесь же пересобираются правила фильтра заглушки: функция вызывается
    // ровно в тех случаях, когда настройки маскировки могли измениться.
    cover_filter_reload();
    const std::string host = trim(G->store.get("redirect_host"));
    std::string line = "Маскировка: cover=" + cover_kind();
    if (!host.empty())
        line += ", редирект " + std::string(redirect_tls() ? "https://" : "http://") + host + ":" +
                G->store.get("redirect_port", "80");
    else
        line += ", локальные ответы";
    line += cover_filter_summary();
    G->add_log("info", line);
}

// Заглушка для трафика без ключа, когда redirect_host не задан.
// Набор ответов детерминированный и правдоподобный; слов myproxy/not found
// в теле нет, кроме режима off (это прежнее поведение).
HttpOut cover_response(const std::string& path) {
    HttpOut r;
    const std::string kind = cover_kind();
    const std::string name = cover_name();
    auto json = [&](int st, const std::string& body) {
        r.status = st;
        r.type = "application/json";
        r.body = body;
        r.extra = "Cache-Control: no-store\r\n";
        return r;
    };
    auto name_field = [&] { return name.empty() ? std::string() : ",\"name\":" + jstr(name).dump(); };
    if (kind == "off") {
        r.status = 404;
        r.type = "text/plain; charset=utf-8";
        r.body = "not found";
        return r;
    }
    if (kind == "site") {
        if (path == "/" || path == "/index.html") {
            r.type = "text/html; charset=utf-8";
            r.extra = "Cache-Control: no-cache\r\n";
            r.body = read_file(G->web_root + "/decoy/index.html");
            return r;
        }
        if (path.rfind("/assets/", 0) == 0) {
            // без выхода за каталог заглушки
            if (path.find("..") != std::string::npos || path.find('\\') != std::string::npos) {
                r.status = 404;
                r.type = "text/plain";
                return r;
            }
            r.type = ctype_for(path);
            r.extra = "Cache-Control: public, max-age=86400\r\n";
            r.body = read_file(G->web_root + "/decoy" + path);
            if (r.body.empty()) r.status = 404;
            return r;
        }
        if (path == "/favicon.ico") {
            r.status = 204;
            r.type = "image/x-icon";
            return r;
        }
        r.status = 404;
        r.type = "text/html; charset=utf-8";
        r.body = "<!doctype html><html><head><title>404</title></head><body><h1>404</h1></body></html>";
        r.extra = "Cache-Control: no-store\r\n";
        return r;
    }
    if (kind == "api") {
        if (path == "/health") return json(200, "{\"status\":\"ok\"}");
        if (path == "/api/v1/status")
            return json(200, "{\"status\":\"ok\",\"version\":\"1.0\"" + name_field() + "}");
        if (path == "/robots.txt") {
            r.type = "text/plain";
            r.body = "User-agent: *\nDisallow:\n";
            r.extra = "Cache-Control: public, max-age=3600\r\n";
            return r;
        }
        if (path == "/favicon.ico") {
            r.status = 204;
            r.type = "image/x-icon";
            return r;
        }
        return json(404, "{\"error\":\"not_found\"}");
    }
    if (kind == "game") {
        if (path == "/api/v1/launcher/config")
            return json(200,
                        "{\"launcher\":{\"version\":\"1.0.0\",\"news\":\"/api/v1/news\"" +
                            name_field() + "}}");
        if (path == "/api/v1/news") return json(200, "{\"items\":[]}");
        if (path == "/favicon.ico") {
            r.status = 204;
            r.type = "image/x-icon";
            return r;
        }
        return json(404, "{\"error\":\"not_found\"}");
    }
    if (kind == "video") {
        if (path == "/" || path == "/index.html") {
            r.type = "text/html; charset=utf-8";
            r.extra = "Cache-Control: no-cache\r\n";
            const std::string title = name.empty() ? "Media" : html_escape(name);
            r.body = "<!doctype html><html><head><title>" + title + "</title></head><body><h1>" +
                     title + "</h1></body></html>";
            return r;
        }
        if (path == "/manifest")
            return json(200, "{\"manifest\":\"main\",\"segments\":[]" + name_field() + "}");
        if (path == "/favicon.ico") {
            r.status = 204;
            r.type = "image/x-icon";
            return r;
        }
        return json(404, "{\"error\":\"not_found\"}");
    }
    return json(404, "{\"error\":\"not_found\"}");
}

// ---------------------------------------------------------------------------
// Фильтр заглушки
// ---------------------------------------------------------------------------

namespace {

// Список правил разбираем и по строкам, и по запятым: пользователь может
// вписать всё в одну строку, и это должно работать.
std::vector<std::string> split_any(const std::string& text) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : text) {
        if (c == '\n' || c == '\r' || c == ',' || c == ' ' || c == '\t' || c == ';') {
            if (!trim(cur).empty()) out.push_back(trim(cur));
            cur.clear();
            continue;
        }
        cur.push_back(c);
    }
    if (!trim(cur).empty()) out.push_back(trim(cur));
    return out;
}

// ВАЖНО: ';' считается разделителем списка, поэтому пояснения к правилам
// пишутся после '#'. Строка, которую не удалось разобрать, отклоняется с
// ошибкой, а не пропускается молча: тихая потеря правила опаснее отказа.

std::string upper_copy(std::string s) {
    for (char& c : s)
        if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
    return s;
}

// Адресное правило: сеть и длина маски. any — «любой адрес».
struct IpRule {
    uint32_t base = 0;
    int bits = 32;
    bool any = false;
};

// Разобранные настройки фильтра. Пересобираются в cover_filter_reload().
struct CoverFilter {
    bool loaded = false;
    bool listen_all = true;
    bool allow_mode = true;
    std::vector<IpRule> ips;
    std::vector<std::string> domains;
    std::vector<std::string> countries;
};

QMutex filter_mu;
CoverFilter filter_;

// Отрезать у строки комментарий после # — в списках удобно оставлять
// пояснения к правилам.
std::string strip_comment(const std::string& line) {
    auto pos = line.find('#');
    return trim(pos == std::string::npos ? line : line.substr(0, pos));
}

// Убрать хвост ":порт" у IPv4-записи. У IPv6 двоеточий много — её не трогаем.
std::string strip_port(const std::string& s) {
    const auto colon = s.find(':');
    if (colon == std::string::npos || s.find(':', colon + 1) != std::string::npos) return s;
    const std::string port = s.substr(colon + 1);
    if (port.empty()) return s;
    for (char c : port)
        if (c < '0' || c > '9') return s;
    return s.substr(0, colon);
}

// "1.2.3.4", "1.2.3.0/24", "any", "*". Пустой список правил не даёт.
bool parse_ip_rule(const std::string& raw, IpRule* out) {
    std::string s = lower_copy(strip_port(strip_comment(raw)));
    if (s.empty()) return false;
    if (s == "any" || s == "*" || s == "0.0.0.0/0") {
        out->any = true;
        out->base = 0;
        out->bits = 0;
        return true;
    }
    std::string addr = s;
    int bits = 32;
    const auto slash = s.find('/');
    if (slash != std::string::npos) {
        addr = trim(s.substr(0, slash));
        const std::string tail = trim(s.substr(slash + 1));
        if (tail.empty()) return false;
        for (char c : tail)
            if (c < '0' || c > '9') return false;
        bits = std::atoi(tail.c_str());
        if (bits < 0 || bits > 32) return false;
    }
    in_addr a{};
    if (inet_pton(AF_INET, addr.c_str(), &a) != 1) return false;
    const uint32_t host = ntohl(a.s_addr);
    const uint32_t mask = bits == 0 ? 0u : (0xffffffffu << (32 - bits));
    out->any = bits == 0;
    out->base = host & mask;
    out->bits = bits;
    return true;
}

// Домен в нижнем регистре, без пробелов, порта и точек по краям.
// Запись "*." принимается наравне с самим доменом: правило и так покрывает
// и домен, и его поддомены.
std::string norm_domain(const std::string& raw) {
    std::string s = lower_copy(strip_comment(raw));
    s = strip_port(s);
    while (!s.empty() && s.back() == '.') s.pop_back();
    // Ведущая точка — как её пишут в некоторых файлах, «все поддомены»:
    // смысл тот же, поэтому просто убираем, иначе правило не совпадёт никогда.
    const auto first = s.find_first_not_of('.');
    if (s[0] == '.') s = first == std::string::npos ? std::string() : s.substr(first);
    return s;
}

bool parse_domain_rule(const std::string& raw, std::string* out) {
    std::string s = norm_domain(raw);
    if (s.empty()) return false;
    if (s[0] == '*') {
        if (s.size() < 3 || s[1] != '.') return false;
        s = s.substr(2);
    }
    for (char c : s) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' ||
                        c == '_';
        if (!ok) return false;
    }
    if (s.find('.') == std::string::npos) return false;
    *out = s;
    return true;
}

bool parse_country(const std::string& raw, std::string* out) {
    const std::string s = lower_copy(trim(raw));
    if (s.size() != 2) return false;
    for (char c : s)
        if (c < 'a' || c > 'z') return false;
    *out = upper_copy(s);
    return true;
}

// Список адресов: по одному в строке, плюс запятые — на случай, если
// пользователь вписал всё в одну строку.
void parse_ip_list(const std::string& text, std::vector<IpRule>* out) {
    for (auto& part : split_any(text)) {
        IpRule r;
        if (parse_ip_rule(part, &r)) out->push_back(r);
    }
}

void parse_domain_list(const std::string& text, std::vector<std::string>* out) {
    for (auto& part : split_any(text)) {
        std::string d;
        if (parse_domain_rule(part, &d)) out->push_back(d);
    }
}

void parse_country_list(const std::string& text, std::vector<std::string>* out) {
    for (auto& part : split_any(text)) {
        std::string c;
        if (parse_country(part, &c)) out->push_back(c);
    }
}

bool ip_in(const IpRule& r, uint32_t host) {
    if (r.any) return true;
    const uint32_t mask = r.bits == 0 ? 0u : (0xffffffffu << (32 - r.bits));
    return (host & mask) == r.base;
}

bool domain_matches(const std::string& rule, const std::string& host) {
    if (host == rule) return true;
    // rule — сам домен: поддомены тоже считаются своими.
    if (host.size() > rule.size() && host.compare(host.size() - rule.size(), rule.size(), rule) == 0 &&
        host[host.size() - rule.size() - 1] == '.')
        return true;
    return false;
}

}  // namespace

void cover_filter_reload() {
    CoverFilter f;
    f.listen_all = G->store.get("cover_listen_all", "1") != "0";
    f.allow_mode = lower_copy(trim(G->store.get("cover_mode", "allow"))) != "deny";
    parse_ip_list(G->store.get("cover_ip_allow"), &f.ips);
    parse_domain_list(G->store.get("cover_domain_allow"), &f.domains);
    parse_country_list(G->store.get("cover_country_allow"), &f.countries);
    f.loaded = true;
    QMutexLocker lock(&filter_mu);
    filter_ = f;
}

namespace {

CoverFilter filter_copy() {
    {
        QMutexLocker lock(&filter_mu);
        if (filter_.loaded) return filter_;
    }
    // Первый вызов после старта: правила ещё не собраны.
    cover_filter_reload();
    QMutexLocker lock(&filter_mu);
    return filter_;
}

}  // namespace

bool cover_filter_pass_ip(const std::string& ip, std::string* why) {
    const CoverFilter f = filter_copy();
    if (f.listen_all) return true;
    if (f.ips.empty() && f.countries.empty()) return true;

    in_addr a{};
    const bool have_ip = inet_pton(AF_INET, ip.c_str(), &a) == 1;
    bool ip_hit = false;
    if (have_ip) {
        const uint32_t host = ntohl(a.s_addr);
        for (const auto& r : f.ips)
            if (ip_in(r, host)) {
                ip_hit = true;
                break;
            }
    }
    // Страна — тот же признак, что и адрес: достаточно совпасть любому списку.
    bool country_hit = false;
    if (!ip_hit && !f.countries.empty()) {
        bool known = false;
        const std::string code = cover_country_of(ip, &known);
        if (known && !code.empty())
            country_hit = std::find(f.countries.begin(), f.countries.end(), code) != f.countries.end();
    }
    const bool hit = ip_hit || country_hit;
    if (f.allow_mode) {
        if (hit) return true;
        if (why) *why = "адрес " + ip + " не в списке";
        return false;
    }
    if (hit) {
        if (why) *why = "адрес " + ip + " в списке исключений";
        return false;
    }
    return true;
}

bool cover_filter_pass_name(const std::string& host, std::string* why) {
    const CoverFilter f = filter_copy();
    if (f.listen_all || f.domains.empty()) return true;
    const std::string h = norm_domain(host);
    bool hit = false;
    for (const auto& d : f.domains)
        if (!h.empty() && domain_matches(d, h)) {
            hit = true;
            break;
        }
    if (f.allow_mode) {
        if (hit) return true;
        if (why) *why = "имя " + (h.empty() ? std::string("(без SNI)") : h) + " не в списке";
        return false;
    }
    if (hit) {
        if (why) *why = "имя " + h + " в списке исключений";
        return false;
    }
    return true;
}

std::string cover_filter_state() {
    return std::string(G->store.get("cover_listen_all", "1") == "0" ? "0" : "1") + "|" +
           lower_copy(trim(G->store.get("cover_mode", "allow"))) + "|" +
           G->store.get("cover_ip_allow") + "|" + G->store.get("cover_domain_allow") + "|" +
           G->store.get("cover_country_allow");
}

// Строка для журнала: что фильтр пропускает итого. Считается по уже
// разобранным правилам, а не по тексту настройки.
std::string cover_filter_summary() {
    cover_filter_reload();
    QMutexLocker lock(&filter_mu);
    if (filter_.listen_all) return "; фильтр заглушки выключен (слушать всех)";
    std::string s = "; фильтр заглушки " + std::string(filter_.allow_mode ? "allow" : "deny") +
                    ": адресов " + std::to_string(filter_.ips.size()) + ", стран " +
                    std::to_string(filter_.countries.size()) + ", доменов " +
                    std::to_string(filter_.domains.size());
    if (filter_.allow_mode && filter_.ips.empty() && filter_.countries.empty() &&
        filter_.domains.empty())
        s += " (списки пусты — отвечаем всем)";
    return s;
}

std::string cover_filter_validate(const std::string& key, const std::string& text) {
    if (text.size() > 200000) return "слишком длинный список";
    if (key == "cover_mode") {
        const std::string v = lower_copy(trim(text));
        return (v == "allow" || v == "deny") ? std::string() : "bad cover_mode";
    }
    if (key == "cover_ip_allow") {
        for (auto& part : split_any(text)) {
            IpRule r;
            if (!parse_ip_rule(part, &r)) return "не понять адрес: " + part;
        }
        return {};
    }
    if (key == "cover_domain_allow") {
        for (auto& part : split_any(text)) {
            std::string d;
            if (!parse_domain_rule(part, &d)) return "не понять домен: " + part;
        }
        return {};
    }
    if (key == "cover_country_allow") {
        for (auto& part : split_any(text)) {
            std::string c;
            if (!parse_country(part, &c)) return "не понять страну: " + part;
        }
        return {};
    }
    return {};
}

// ---------------------------------------------------------------------------
// Страна клиента
//
// Базы GeoIP (maxmind/ip2location) на узлах нет — проверено: каталогов
// /usr/share/GeoIP и /var/lib/GeoIP нет, из пакетов стоит только
// libmaxminddb0 как зависимость nginx, но самой базы и заголовков для сборки
// тоже нет. Поэтому страна запрашивается у ip-api.com по открытому HTTP и
// кэшируется в памяти. Кэш живёт, пока живёт процесс; удачные ответы — 6
// часов, неудачи — 5 минут, чтобы не долбить сервис при обрыве связи.
// ---------------------------------------------------------------------------

namespace {

struct GeoEntry {
    std::string code;  // пусто — страна неизвестна
    bool known = false;
    std::chrono::steady_clock::time_point until;
};

QMutex geo_mu;
QHash<QString, GeoEntry> geo_cache;
std::chrono::steady_clock::time_point geo_warn_at;

// Служебные адреса гео не имеют: узел спрашивает сам себя и локальную сеть.
bool is_local_ip(const std::string& ip) {
    return ip.rfind("127.", 0) == 0 || ip.rfind("10.", 0) == 0 || ip.rfind("192.168.", 0) == 0 ||
           ip.rfind("172.16.", 0) == 0 || ip.rfind("172.17.", 0) == 0 ||
           ip.rfind("172.18.", 0) == 0 || ip.rfind("172.19.", 0) == 0 ||
           ip.rfind("172.2", 0) == 0 || ip.rfind("172.30.", 0) == 0 ||
           ip.rfind("172.31.", 0) == 0 || ip == "::1" || ip == "0.0.0.0";
}

// Один запрос к ip-api.com. Возвращает код страны или пустую строку.
std::string geo_lookup(const std::string& ip) {
    const int fd = connect_timeout("ip-api.com", 80, 2000);
    if (fd < 0) return {};
    const std::string req = "GET /json/" + ip +
                            "?fields=status,countryCode HTTP/1.1\r\nHost: ip-api.com\r\n"
                            "User-Agent: myproxy-node\r\nConnection: close\r\n\r\n";
    size_t off = 0;
    bool sent = true;
    while (off < req.size()) {
        const ssize_t n = ::send(fd, req.data() + off, req.size() - off, MSG_NOSIGNAL);
        if (n <= 0) {
            sent = false;
            break;
        }
        off += (size_t)n;
    }
    std::string resp;
    if (sent) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2500);
        char buf[2048];
        while (resp.size() < 65536) {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  deadline - std::chrono::steady_clock::now()).count();
            if (left <= 0) break;
            pollfd p{fd, POLLIN, 0};
            const int r = ::poll(&p, 1, (int)left);
            if (r <= 0) break;
            const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
            if (n <= 0) break;
            resp.append(buf, buf + n);
        }
    }
    ::close(fd);
    // Достаём "countryCode":"XX" — больше от ответа ничего не нужно.
    const auto pos = resp.find("\"countryCode\":\"");
    if (pos == std::string::npos) return {};
    const auto from = pos + 15;
    const auto end = resp.find('"', from);
    if (end == std::string::npos || end - from != 2) return {};
    return upper_copy(resp.substr(from, 2));
}

}  // namespace

std::string cover_country_of(const std::string& ip, bool* known) {
    if (known) *known = false;
    if (ip.empty() || is_local_ip(ip)) {
        // Свой и локальный адрес: страну не спрашиваем, ограничение по
        // стране на него не действует.
        if (known) *known = false;
        return {};
    }
    const QString key = QString::fromStdString(ip);
    const auto now = std::chrono::steady_clock::now();
    {
        QMutexLocker lock(&geo_mu);
        auto it = geo_cache.find(key);
        if (it != geo_cache.end() && now < it->until) {
            if (known) *known = it->known;
            return it->code;
        }
    }
    // Сеть — уже без замка: запрос занимает до 2-3 секунд, держать на нём
    // остальные соединения нельзя.
    const std::string code = geo_lookup(ip);
    GeoEntry e;
    e.code = code;
    e.known = !code.empty();
    e.until = now + (e.known ? std::chrono::hours(6) : std::chrono::minutes(5));
    {
        QMutexLocker lock(&geo_mu);
        if (geo_cache.size() > 4096) geo_cache.clear();
        geo_cache.insert(key, e);
        if (!e.known && (geo_warn_at.time_since_epoch().count() == 0 ||
                         now - geo_warn_at > std::chrono::minutes(10))) {
            geo_warn_at = now;
            G->log_warn("Геофильтр: не удалось определить страну для " + ip +
                        ", проверка по стране пропущена");
        }
    }
    if (known) *known = e.known;
    return code;
}

}  // namespace mpx
