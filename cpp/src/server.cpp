#include "crypto.hpp"
#include "h2client.hpp"
#include "json.hpp"
#include "store.hpp"
#include "wire.hpp"
#include "qrcodegen.hpp"

#include <nghttp2/nghttp2.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/sha.h>

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/statvfs.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <deque>
#include <set>
#include <sstream>
#include <thread>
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
// 0.5.8 — раздача обновлений админ-приложения (/api/v1/admin-app/...) и
//         данные входа в веб-панель (/admin/api/web-access): адреса панели и
//         кабинета по текущему хосту, логин, админ-API-ключ и has_password;
//         этим же путём пароль администратора можно задать или сменить.
const char* kServerVersion = "0.5.8";

std::vector<int> version_parts(const std::string& v) {
    std::vector<int> out;
    std::string cur;
    for (char c : v) {
        if (c >= '0' && c <= '9') cur.push_back(c);
        else if (c == '.') { out.push_back(cur.empty() ? 0 : std::atoi(cur.c_str())); cur.clear(); }
        else break;
    }
    out.push_back(cur.empty() ? 0 : std::atoi(cur.c_str()));
    return out;
}

bool version_newer(const std::string& a, const std::string& b) {
    if (a.empty() || b.empty()) return false;
    std::vector<int> x = version_parts(a), y = version_parts(b);
    size_t n = std::max(x.size(), y.size());
    for (size_t i = 0; i < n; i++) {
        int xi = i < x.size() ? x[i] : 0;
        int yi = i < y.size() ? y[i] : 0;
        if (xi != yi) return xi > yi;
    }
    return false;
}namespace {
struct App;
extern App* G;

std::string read_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::string trim(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
    size_t i = 0;
    while (i < s.size() && s[i] == ' ') i++;
    return s.substr(i);
}

// Время серверной стороны всегда UTC, без местного пояса. В API отдаём
// ISO-8601 с Z, чтобы клиент однозначно понял, как перевести его к себе.
std::string iso_utc(int64_t at) {
    if (at <= 0) return {};
    std::time_t tt = (std::time_t)at;
    std::tm tmv{};
    gmtime_r(&tt, &tmv);
    char buf[24];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tmv);
    return buf;
}

int64_t now_unix() {
    return (int64_t)std::time(nullptr);
}

bool is_proxy_path(const std::string& path) {
    return path.rfind("/static/js/chunk-", 0) == 0 || path.rfind("/api/v1/", 0) == 0 || path.rfind("/video/", 0) == 0 ||
           path.rfind("/cdn/v2/", 0) == 0 || path.rfind("/audio/", 0) == 0;
}

thread_local std::string req_ip = "0.0.0.0";

std::string peer_ip(int fd) {
    sockaddr_storage ss{};
    socklen_t sl = sizeof(ss);
    if (getpeername(fd, (sockaddr*)&ss, &sl) != 0) return "0.0.0.0";
    char buf[64];
    if (ss.ss_family == AF_INET) {
        inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(&ss)->sin_addr, buf, sizeof(buf));
        return buf;
    }
    if (ss.ss_family == AF_INET6) {
        inet_ntop(AF_INET6, &reinterpret_cast<sockaddr_in6*>(&ss)->sin6_addr, buf, sizeof(buf));
        return buf;
    }
    return "0.0.0.0";
}

struct LoginGate {
    int fails = 0;
    std::chrono::steady_clock::time_point banned_until{};
};
std::map<std::string, LoginGate> login_gates;
std::mutex login_mu;

enum class Gate { Ok, Bad, Banned };

Gate login_gate(bool password_ok) {
    std::lock_guard<std::mutex> g(login_mu);
    auto now = std::chrono::steady_clock::now();
    auto& slot = login_gates[req_ip];
    if (slot.banned_until > now) return Gate::Banned;
    if (password_ok) {
        slot.fails = 0;
        return Gate::Ok;
    }
    if (++slot.fails >= 10) {
        slot.fails = 0;
        slot.banned_until = now + std::chrono::minutes(10);
        return Gate::Banned;
    }
    return Gate::Bad;
}

const char* kBanned = "Слишком много неудачных попыток. Вход с этого IP заблокирован на 10 минут.";

std::string cookie_header(const std::string& tok) {
    return "Set-Cookie: mpx=" + tok + "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=3600\r\n";
}

thread_local std::string refresh_cookie;
std::map<std::string, int64_t> cookie_seen;
void remember_cookie(const std::string& tok, const std::string& role);
void load_sessions();
bool session_live(const std::string& tok);

std::string ctype_for(const std::string& path) {
    if (path.size() >= 5 && path.substr(path.size() - 5) == ".html") return "text/html; charset=utf-8";
    if (path.size() >= 4 && path.substr(path.size() - 4) == ".css") return "text/css";
    if (path.size() >= 3 && path.substr(path.size() - 3) == ".js") return "text/javascript";
    if (path.size() >= 4 && path.substr(path.size() - 4) == ".png") return "image/png";
    return "application/octet-stream";
}

// Уровни журнала. В JSON и фильтрах — полные имена (warning, critical),
// в журнале службы — короткие стабильные маркеры: по ним удобно искать
// `journalctl -u myproxy | grep '\[ERROR\]'`.
const char* log_marker(const std::string& level) {
    if (level == "debug") return "DEBUG";
    if (level == "warning") return "WARN";
    if (level == "error") return "ERROR";
    if (level == "critical") return "CRIT";
    return "INFO";
}

int log_rank(const std::string& level) {
    if (level == "debug") return 10;
    if (level == "info") return 20;
    if (level == "warning") return 30;
    if (level == "error") return 40;
    if (level == "critical") return 50;
    return 20;
}

// Одна запись журнала: уровень, текст и время записи (unix, UTC).
struct LogEntry {
    std::string level;
    std::string msg;
    int64_t at = 0;
};

struct App {
    Store store;
    std::string data_dir;
    std::string web_root;
    std::string peer_port = "18443";
    bool insecure = true;
    std::string mgmt_key;
    std::mutex mu;
    std::map<std::string, std::string> cookies;
    struct Chain {
        std::array<uint8_t, 16> id{};
        Bytes session;
        std::string next;
        bool exit = false;
        bool degraded = false;
        std::string profile;
        std::string slot;
        std::string skip_mode = "auto";
        int max_n = 1, max_m = 2, skipped = 0, skip_run = 0;
        struct HopAddr {
            std::string domain, port, ip;
            std::string skip_mode = "auto";
            int max_n = 1, max_m = 2;
            int skipped = 0, skip_run = 0;
        };
        std::vector<HopAddr> rest;
        std::chrono::steady_clock::time_point seen = std::chrono::steady_clock::now();
        uint64_t generation = 0;
        uint64_t up_bytes = 0;
        uint64_t down_bytes = 0;
        uint64_t snap_up = 0;
        uint64_t snap_down = 0;
        uint64_t up_bps = 0;
        uint64_t down_bps = 0;
    };
    std::map<std::string, Chain> chains;
    uint64_t total_up = 0;
    uint64_t total_down = 0;
    uint64_t snap_up = 0;
    uint64_t snap_down = 0;
    uint64_t up_bps = 0;
    uint64_t down_bps = 0;
    std::chrono::steady_clock::time_point rate_at{};
    struct RatePoint { uint64_t up = 0, down = 0; };
    std::deque<RatePoint> series;
    struct SlotLive {
        std::string ip;
        int conns = 0;
        int64_t last_unix = 0;
        bool ever = false;
        uint64_t up = 0;
        uint64_t down = 0;
        uint64_t generation = 0;
    };
    std::map<std::string, SlotLive> slots_live;
    struct GeoFix {
        bool pending = false;
        bool ready = false;
        double lat = 0;
        double lon = 0;
        std::string place;
        std::string city;
        std::string country;
    };
    std::map<std::string, GeoFix> geo;
    struct NetFilter {
        std::vector<std::string> domains;
        std::vector<std::string> ips;
    };
    NetFilter pass_filter, exit_filter;
    uint64_t pass_blocked = 0;
    uint64_t exit_blocked = 0;
    std::vector<LogEntry> log;
    // Журнал — подробный, с уровнями. Тело записи никогда не содержит ключей,
    // паролей, cookie и содержимого слотов: только адреса, профили, причины.
    // Пишем в кольцо (2000 записей — столько же, сколько было до 0.5.7) и в
    // stderr/journald в виде `[INFO] 2026-11-30T02:00:00Z сообщение`.
    void add_log(const std::string& level, const std::string& msg) {
        int64_t at = now_unix();
        {
            std::lock_guard<std::mutex> g(mu);
            log.push_back({level, msg, at});
            if (log.size() > 2000) log.erase(log.begin(), log.begin() + (log.size() - 2000));
        }
        std::cerr << "[" << log_marker(level) << "] " << iso_utc(at) << " " << msg << "\n";
    }
    void log_debug(const std::string& m) { add_log("debug", m); }
    void log_info(const std::string& m) { add_log("info", m); }
    void log_warn(const std::string& m) { add_log("warning", m); }
    void log_error(const std::string& m) { add_log("error", m); }
    void log_critical(const std::string& m) { add_log("critical", m); }
    // Доступ к страницам и API — debug. Опрос панели (dashboard/log/clients)
    // идёт каждые ~3 секунды, поэтому одинаковый запрос с того же IP пишем в
    // журнал не чаще раза в минуту, иначе подробности вытеснят предупреждения.
    std::map<std::string, int64_t> access_last;
    void log_access(const std::string& method, const std::string& path, int status,
                    long long ms, const std::string& via) {
        int64_t now = now_unix();
        std::string key = req_ip + "|" + path;
        bool poll = path.rfind("/admin/api/", 0) == 0 || path.rfind("/api/v1/", 0) == 0 ||
                    path.rfind("/portal/", 0) == 0 || path.rfind("/panel/", 0) == 0;
        int64_t min_gap = poll ? 60 : 1;
        {
            std::lock_guard<std::mutex> g(mu);
            auto it = access_last.find(key);
            if (it != access_last.end() && now - it->second < min_gap) return;
            access_last[key] = now;
            if (access_last.size() > 4096) access_last.clear();
        }
        std::string line = "HTTP " + method + " " + path + " -> " +
                           (status > 0 ? std::to_string(status) : std::string("проксировано")) + " " +
                           std::to_string(ms) + " мс, " + req_ip + " (" + via + ")";
        if (ms >= 1000) line += ", медленно";
        log_debug(line);
        // Ответ 5xx — уже сбой, а не подробность: кроме debug оставляем error.
        if (status >= 500) log_error(line);
    }
};

App* G = nullptr;

std::string lower_copy(std::string s) {
    for (char& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

// Значение параметра запроса: %XX и + раскодировать, чтобы `level=warning%2Cerror`
// и `level=warning,error` понимались одинаково.
std::string url_decode(std::string s) {
    std::string out;
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '+' ) { out.push_back(' '); continue; }
        if (s[i] == '%' && i + 2 < s.size()) {
            auto hex = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            int a = hex(s[i + 1]), b = hex(s[i + 2]);
            if (a >= 0 && b >= 0) { out.push_back((char)(a * 16 + b)); i += 2; continue; }
        }
        out.push_back(s[i]);
    }
    return out;
}

// Короткие и старые имена уровней понимаются наравне с полными:
// ?level=warn,err,dbg — то же, что ?level=warning,error,debug.
std::string log_level_canon(const std::string& raw) {
    std::string v = lower_copy(trim(raw));
    if (v == "warn" || v == "warning") return "warning";
    if (v == "err" || v == "error") return "error";
    if (v == "dbg" || v == "debug") return "debug";
    if (v == "crit" || v == "critical") return "critical";
    if (v == "info") return "info";
    if (v == "all" || v == "*") return "all";
    return {};
}

std::string filter_token(std::string s) {
    if (!s.empty() && s.back() == '\r') s.pop_back();
    s = trim(s);
    auto hash = s.find('#');
    if (hash != std::string::npos) s = s.substr(0, hash);
    s = trim(s);
    if (s.size() >= 2 && s[0] == '*' && s[1] == '.') s = s.substr(2);
    while (!s.empty() && s.back() == '.') s.pop_back();
    return lower_copy(s);
}

App::NetFilter parse_filter(const std::string& domains, const std::string& ips) {
    App::NetFilter f;
    auto take = [&](const std::string& text, std::vector<std::string>& into) {
        std::string line;
        std::istringstream in(text);
        while (std::getline(in, line)) {
            std::string t = filter_token(line);
            if (!t.empty()) into.push_back(t);
        }
    };
    take(domains, f.domains);
    take(ips, f.ips);
    return f;
}

bool looks_ip(const std::string& s) {
    auto slash = s.find('/');
    std::string addr = slash == std::string::npos ? s : s.substr(0, slash);
    in_addr v4{};
    in6_addr v6{};
    return inet_pton(AF_INET, addr.c_str(), &v4) == 1 || inet_pton(AF_INET6, addr.c_str(), &v6) == 1;
}

bool ip_match(const std::string& host, const std::string& rule) {
    auto slash = rule.find('/');
    std::string addr = slash == std::string::npos ? rule : rule.substr(0, slash);
    in_addr hip{}, rip{};
    if (inet_pton(AF_INET, host.c_str(), &hip) == 1 && inet_pton(AF_INET, addr.c_str(), &rip) == 1) {
        int bits = 32;
        if (slash != std::string::npos) {
            bits = std::atoi(rule.c_str() + slash + 1);
            if (bits < 0 || bits > 32) return false;
        }
        uint32_t mask = bits == 0 ? 0u : (0xFFFFFFFFu << (32 - bits));
        return (ntohl(hip.s_addr) & mask) == (ntohl(rip.s_addr) & mask);
    }
    in6_addr h6{}, r6{};
    if (slash == std::string::npos && inet_pton(AF_INET6, host.c_str(), &h6) == 1 && inet_pton(AF_INET6, addr.c_str(), &r6) == 1)
        return std::memcmp(&h6, &r6, sizeof(h6)) == 0;
    return false;
}

bool domain_hit(const std::string& host, const std::string& rule) {
    if (host.empty() || rule.empty()) return false;
    if (host == rule) return true;
    return host.size() > rule.size() && host[host.size() - rule.size() - 1] == '.' &&
           host.compare(host.size() - rule.size(), rule.size(), rule) == 0;
}

bool host_listed(const std::string& host_raw, const App::NetFilter& f) {
    std::string host = filter_token(host_raw);
    if (host.empty()) return false;
    for (const auto& d : f.domains) {
        if (looks_ip(d)) {
            if (ip_match(host, d)) return true;
            continue;
        }
        if (domain_hit(host, d)) return true;
    }
    for (const auto& ip : f.ips)
        if (ip_match(host, ip)) return true;
    return false;
}

bool addr_listed(const std::string& ip, const App::NetFilter& f) {
    for (const auto& d : f.domains)
        if (looks_ip(d) && ip_match(ip, d)) return true;
    for (const auto& x : f.ips)
        if (ip_match(ip, x)) return true;
    return false;
}

std::string host_of_target(const std::string& target) {
    if (target.empty()) return {};
    if (target.front() == '[') {
        auto end = target.find(']');
        if (end != std::string::npos) return target.substr(1, end - 1);
    }
    auto colon = target.rfind(':');
    if (colon != std::string::npos && colon > 0) {
        std::string port = target.substr(colon + 1);
        bool digits = !port.empty() && std::all_of(port.begin(), port.end(), [](unsigned char c) { return std::isdigit(c) != 0; });
        if (digits) return target.substr(0, colon);
    }
    return target;
}

void reload_filters() {
    std::string pd = G->store.get("filter_pass_domains");
    std::string pi = G->store.get("filter_pass_ips");
    std::string ed = G->store.get("filter_exit_domains");
    std::string ei = G->store.get("filter_exit_ips");
    App::NetFilter pass = parse_filter(pd, pi);
    App::NetFilter exit = parse_filter(ed, ei);
    std::lock_guard<std::mutex> g(G->mu);
    G->pass_filter = std::move(pass);
    G->exit_filter = std::move(exit);
}

bool filter_hit(const std::string& host, bool exit_side) {
    App::NetFilter f;
    {
        std::lock_guard<std::mutex> g(G->mu);
        f = exit_side ? G->exit_filter : G->pass_filter;
    }
    if (!host_listed(host, f)) return false;
    std::lock_guard<std::mutex> g(G->mu);
    if (exit_side) G->exit_blocked++;
    else G->pass_blocked++;
    return true;
}

void remember_cookie(const std::string& tok, const std::string&) {
    int64_t now = (int64_t)std::time(nullptr);
    cookie_seen[tok] = now;
    std::ofstream out(G->data_dir + "/sessions.txt", std::ios::trunc);
    std::lock_guard<std::mutex> g(G->mu);
    for (auto& kv : G->cookies) {
        int64_t seen = cookie_seen.count(kv.first) ? cookie_seen[kv.first] : now;
        if (now - seen > 3600) continue;
        out << kv.first << " " << kv.second << " " << seen << "\n";
    }
}

void load_sessions() {
    std::ifstream in(G->data_dir + "/sessions.txt");
    std::string tok, role;
    int64_t seen = 0;
    int64_t now = (int64_t)std::time(nullptr);
    std::lock_guard<std::mutex> g(G->mu);
    while (in >> tok >> role >> seen) {
        if (now - seen > 3600) continue;
        G->cookies[tok] = role;
        cookie_seen[tok] = seen;
    }
}

bool session_live(const std::string& tok) {
    std::lock_guard<std::mutex> g(G->mu);
    int64_t now = (int64_t)std::time(nullptr);
    auto it = cookie_seen.find(tok);
    if (it == cookie_seen.end()) cookie_seen[tok] = now;
    if (now - cookie_seen[tok] > 3600) {
        cookie_seen.erase(tok);
        G->cookies.erase(tok);
        return false;
    }
    cookie_seen[tok] = now;
    refresh_cookie = tok;
    return true;
}

std::string first_domain() {
    std::string d = G->store.get("domains");
    auto c = d.find(',');
    d = trim(c == std::string::npos ? d : d.substr(0, c));
    return d.empty() ? "localhost" : d;
}

std::string one_line(std::string s) {
    s.erase(std::remove_if(s.begin(), s.end(), [](unsigned char c) { return c == '\n' || c == '\r'; }), s.end());
    return s;
}

std::string format_key(const std::string& pub, const uint8_t sec[32]) {
    std::string ip = trim(G->store.get("connect_ip"));
    return "mpx-slot-v1\nserver_id=" + G->store.get("server_id") +
           "\nname=" + one_line(G->store.get("display_name", "node")) +
           "\ndomain=" + first_domain() +
           "\nport=" + G->store.get("public_port", G->peer_port) +
           (ip.empty() ? "" : "\nip=" + ip) +
           "\nslot_public=" + pub + "\nslot_key=" + encode_key(sec) + "\n";
}

std::string qr_svg(const std::string& text) {
    auto qr = qrcodegen::QrCode::encodeText(text.c_str(), qrcodegen::QrCode::Ecc::MEDIUM);
    int n = qr.getSize(), scale = 4, border = 2, dim = (n + border * 2) * scale;
    std::string svg = "<svg xmlns='http://www.w3.org/2000/svg' width='" + std::to_string(dim) + "' height='" + std::to_string(dim) + "'>";
    svg += "<rect width='100%' height='100%' fill='white'/>";
    for (int y = 0; y < n; y++)
        for (int x = 0; x < n; x++)
            if (qr.getModule(x, y))
                svg += "<rect x='" + std::to_string((x + border) * scale) + "' y='" + std::to_string((y + border) * scale) +
                       "' width='" + std::to_string(scale) + "' height='" + std::to_string(scale) + "' fill='black'/>";
    svg += "</svg>";
    return svg;
}

std::string role_of(const std::string& cookie) {
    if (cookie.empty()) return {};
    std::string role;
    {
        std::lock_guard<std::mutex> g(G->mu);
        auto it = G->cookies.find(cookie);
        if (it == G->cookies.end()) return {};
        role = it->second;
    }
    if (!session_live(cookie)) return {};
    return role;
}

std::string cookie_token(const std::string& headers) {
    auto p = headers.find("cookie:");
    if (p == std::string::npos) p = headers.find("Cookie:");
    if (p == std::string::npos) return {};
    auto line = headers.substr(p, headers.find('\n', p) - p);
    auto m = line.find("mpx=");
    if (m == std::string::npos) return {};
    m += 4;
    auto e = line.find(';', m);
    return trim(line.substr(m, e == std::string::npos ? std::string::npos : e - m));
}

bool admin_ok(const std::string& headers, const std::string& api_key) {
    if (!api_key.empty() && api_key == G->mgmt_key) return true;
    return role_of(cookie_token(headers)) == "admin";
}

// Шейпер TLS-записей.
// Раньше каждый SSL_write отправлял ровно один кадр MPX1, собранный из
// одного recv() на 8192 байта: на проводе это давало записи ~8 КБ с шагом
// 1308 Б и ни одной записи 16 КиБ. Границы TLS-записей протоколу безразличны,
// поэтому открытый текст можно резать иначе: копим байты и отдаём их
// записями 12–16 КиБ (у профиля «сайт» — 1–4 КиБ). Байты внутри (кадры
// MPX1, HTTP/2) и их порядок не меняются — меняются только размеры записей.
class TlsShaper {
public:
    enum Mode { kLarge, kSite };

    explicit TlsShaper(SSL* ssl = nullptr, Mode m = kLarge) : ssl_(ssl), mode_(m) { pick_target(); }

    void set_ssl(SSL* ssl) { ssl_ = ssl; }
    Mode mode() const { return mode_; }
    void set_mode(Mode m) {
        if (m == mode_ && target_) return;
        mode_ = m;
        pick_target();
    }
    size_t target() const { return target_; }
    size_t pending() const { return buf_.size(); }
    // Добивка хвоста до полной записи (профиль «видео»).
    bool wants_padding() const { return pad_; }
    void set_padding(bool on) { pad_ = on; }
    long long age_ms() const {
        if (buf_.empty()) return 0;
        return (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - since_).count();
    }
    void feed(const uint8_t* p, size_t n) {
        if (n == 0) return;
        if (buf_.empty()) since_ = std::chrono::steady_clock::now();
        buf_.insert(buf_.end(), p, p + n);
    }
    // 1 — что-то отправлено, 0 — записи ещё не полные, -1 — ошибка SSL.
    int pump_full() {
        int any = 0;
        while (buf_.size() >= target_) {
            if (!write_exact(buf_.data(), target_)) return -1;
            buf_.erase(buf_.begin(), buf_.begin() + (std::ptrdiff_t)target_);
            any = 1;
            pick_target();
        }
        return any;
    }
    // Короткая запись в конце пачки: хвост 0–200 Б — нормальная картина.
    int flush_tail() {
        if (buf_.empty()) return 0;
        if (!write_exact(buf_.data(), buf_.size())) return -1;
        buf_.clear();
        pick_target();
        return 1;
    }

private:
    bool write_exact(const uint8_t* p, size_t n) {
        if (!ssl_) return false;
        size_t off = 0;
        while (off < n) {
            int w = SSL_write(ssl_, p + off, (int)(n - off));
            if (w <= 0) return false;
            off += (size_t)w;
        }
        return true;
    }
    void pick_target() {
        Bytes r = random_bytes(4);
        uint32_t v = ((uint32_t)r[0] << 24) | ((uint32_t)r[1] << 16) | ((uint32_t)r[2] << 8) | r[3];
        if (mode_ == kSite) {
            // Сайт: 1–4 КиБ со случайным шагом, как ответы HTTP/2-сайта.
            target_ = 1024 + (v % (4096 - 1024 + 1));
            target_ += (v >> 12) % 101;
        } else {
            // Видео и остальные профили: около половины записей — полные
            // 16 КиБ, остальные 12–16 КиБ со случайным шагом и хвостом 0–200 Б.
            if ((v % 100) < 45) target_ = 16384;
            else target_ = 12288 + (v % (16184 - 12288 + 1)) + (v >> 12) % 201;
        }
    }
    SSL* ssl_ = nullptr;
    std::vector<uint8_t> buf_;
    size_t target_ = 0;
    Mode mode_ = kLarge;
    bool pad_ = false;
    std::chrono::steady_clock::time_point since_{};
};

class SslPipe : public BytePipe {
public:
    SSL_CTX* ctx = nullptr;
    SSL* ssl = nullptr;
    int fd = -1;
    ~SslPipe() override { close(); }
    bool connect_to(const std::string& host, const std::string& port, const std::string& sni = "") {
        addrinfo hints{};
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        if (getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0) return false;
        fd = ::socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (fd < 0 || ::connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
            freeaddrinfo(res);
            return false;
        }
        freeaddrinfo(res);
        ctx = SSL_CTX_new(TLS_client_method());
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
        const unsigned char alpn[] = "\x02h2";
        SSL_CTX_set_alpn_protos(ctx, alpn, sizeof(alpn) - 1);
        ssl = SSL_new(ctx);
        shaper_.set_ssl(ssl);
        SSL_set_tlsext_host_name(ssl, (sni.empty() ? host : sni).c_str());
        SSL_set_fd(ssl, fd);
        if (SSL_connect(ssl) != 1) return false;
        return true;
    }
    int read_some(uint8_t* buf, int cap, int timeout_ms) override {
        // Недописанную запись не держим дольше kHoldMs: короткий запрос
        // (объявление, ответ) не должен ждать накопления полной записи.
        int wait_ms = timeout_ms;
        if (shaper_.pending()) {
            if (!relay_ || shaper_.age_ms() >= kHoldMs) {
                if (shaper_.flush_tail() < 0) return -1;
            } else {
                int left = (int)(kHoldMs - shaper_.age_ms());
                if (left < 1) left = 1;
                if (wait_ms <= 0 || wait_ms > left) wait_ms = left;
            }
        }
        pollfd p{fd, POLLIN, 0};
        if (SSL_pending(ssl) == 0) {
            int rc = poll(&p, 1, wait_ms);
            if (rc == 0) return 0;
            if (rc < 0) return -1;
        }
        int n = SSL_read(ssl, buf, cap);
        return n > 0 ? n : -1;
    }
    int write_all(const uint8_t* buf, int n) override {
        shaper_.feed(buf, (size_t)n);
        if (shaper_.pump_full() < 0) return -1;
        // Разовое сообщение (объявление при пересылке) отправляем сразу,
        // релейный канал копит байты до полной записи.
        if (!relay_ && shaper_.flush_tail() < 0) return -1;
        return n;
    }
    // Дослать накопленное в шейпере: force — сейчас, иначе когда вышло время
    // удержания (вызывает цикл serve_h2). Для релея force не дробит поток.
    void flush_pending(bool force) {
        if (!shaper_.pending()) return;
        if (relay_ && shaper_.age_ms() < kHoldMs && shaper_.pending() < shaper_.target()) return;
        if (!force && shaper_.age_ms() < kHoldMs && shaper_.pending() < shaper_.target()) return;
        shaper_.flush_tail();
    }
    void set_relay(bool on) { relay_ = on; }
    void set_mode(TlsShaper::Mode m) { shaper_.set_mode(m); }
    bool has_pending() const { return shaper_.pending() > 0; }
    long long pending_age_ms() const { return shaper_.age_ms(); }
    void close() override {
        if (ssl && shaper_.pending()) shaper_.flush_tail();
        shaper_.set_ssl(nullptr);
        if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); ssl = nullptr; }
        if (ctx) { SSL_CTX_free(ctx); ctx = nullptr; }
        if (fd >= 0) { ::close(fd); fd = -1; }
    }

private:
    static constexpr long long kHoldMs = 6;
    TlsShaper shaper_;
    bool relay_ = false;
};

bool dial_hop(const std::string& addr, const std::string& sni, const std::string& port, const std::string& path, const std::string& ctype, const Bytes& req, Bytes& resp) {
    SslPipe pipe;
    if (!pipe.connect_to(addr, port.empty() ? G->peer_port : port, sni.empty() ? addr : sni)) return false;
    H2Post post(&pipe);
    if (!post.open(sni.empty() ? addr : sni, path, ctype)) return false;
    if (!req.empty() && !post.write(req.data(), req.size())) return false;
    uint8_t buf[8192];
    for (int i = 0; i < 50; i++) {
        int n = post.read_some(buf, sizeof(buf), 200);
        if (n > 0) resp.insert(resp.end(), buf, buf + n);
        if (resp.size() >= 26) {
            Bytes copy = resp;
            Frame f;
            if (take_frame(copy, f)) return true;
        }
        if (n < 0) return !resp.empty();
    }
    return !resp.empty();
}

// Таблица профилей маскировки. Держим её одной структурой: по ней считаются
// диапазон добивки, путь и тип для исходящего POST и проверяется список
// профилей из настроек. kPad получатель выбрасывает, поэтому старые клиенты
// и узлы совместимы с любым размером добивки.
struct ProfileSpec {
    const char* name;
    int pad_min;  // байт, вместе с 26-байтовыми заголовками кадров
    int pad_max;
    const char* path_kind;
    const char* ctype;
};

const ProfileSpec kProfileTable[] = {
    {"http2_site", 900, 1400, "chunk", "application/javascript"},
    {"background_sync", 300, 900, "sync", "application/json"},
    {"video", 1150, 1400, "segment", "video/mp4"},
    {"api_chat", 200, 700, "chat", "application/json"},
    {"game_launcher", 300, 650, "launcher", "application/json"},
    {"audio_stream", 250, 750, "audio", "audio/mp4"},
};

const ProfileSpec* profile_spec(const std::string& name) {
    for (const auto& p : kProfileTable)
        if (name == p.name) return &p;
    return nullptr;
}

std::vector<std::string> profile_list() {
    std::string raw = G->store.get("profiles", "http2_site,background_sync,video,api_chat");
    std::vector<std::string> ok;
    std::string cur;
    auto push = [&](std::string t) {
        while (!t.empty() && (t.front() == ' ' || t.front() == '\n')) t.erase(t.begin());
        while (!t.empty() && (t.back() == ' ' || t.back() == '\n')) t.pop_back();
        if (profile_spec(t) && std::find(ok.begin(), ok.end(), t) == ok.end()) ok.push_back(t);
    };
    for (char c : raw) {
        if (c == ',') { push(cur); cur.clear(); }
        else cur.push_back(c);
    }
    push(cur);
    if (ok.empty()) ok.push_back("http2_site");
    return ok;
}

bool profile_allowed(const std::string& name) {
    if (!profile_spec(name)) return false;
    auto ok = profile_list();
    return std::find(ok.begin(), ok.end(), name) != ok.end();
}

std::string pick_profile() {
    auto ok = profile_list();
    static std::atomic<uint32_t> turn{0};
    return ok[turn.fetch_add(1) % ok.size()];
}

std::string camouflage_path(const std::string& profile) {
    int n = 1 + (random_bytes(1)[0] % 40);
    const ProfileSpec* spec = profile_spec(profile);
    std::string kind = spec ? spec->path_kind : "chunk";
    if (kind == "sync") return "/api/v1/sync";
    if (kind == "chat") return "/api/v1/messages?cursor=" + std::to_string(n);
    if (kind == "segment") return "/video/segment-" + std::to_string(2400 + n) + ".m4s";
    if (kind == "launcher") return "/api/v1/launcher/config";
    // Путь аудио держим под /api/v1/: так его примут и старые узлы в цепочке
    // (у них в is_proxy_path нет /audio/), и новые.
    if (kind == "audio") return "/api/v1/audio/stream-" + std::to_string(2400 + n) + ".m4s";
    return "/static/js/chunk-" + std::to_string(2400 + n) + ".js";
}

std::string camouflage_type(const std::string& profile) {
    const ProfileSpec* spec = profile_spec(profile);
    return spec ? spec->ctype : "application/octet-stream";
}

// Добивка до случайного размера из диапазона профиля: на проводе перестаёт
// быть узнаваемым точный размер тела. Верхний предел 1400 — чтобы не выйти
// за MTU и не дробить POST на лишние пакеты.
void pad_for_profile(Bytes& out, const std::array<uint8_t, 16>& chain, const std::string& profile) {
    const ProfileSpec* spec = profile_spec(profile);
    int lo = spec ? spec->pad_min : 900;
    int hi = spec ? spec->pad_max : 1400;
    if (hi < lo) std::swap(lo, hi);
    if (hi > 1400) hi = 1400;
    Bytes r = random_bytes(2);
    uint32_t span = (uint32_t)(hi - lo + 1);
    int target = lo + (int)((((uint32_t)r[0] << 8) | r[1]) % span);
    if (out.size() + 26 >= (size_t)target) return;
    Frame pad;
    pad.type = kPad;
    pad.chain = chain;
    pad.payload.assign((size_t)target - out.size() - 26, 0);
    append_frame(out, pad);
}

std::string make_auth(const uint8_t sec[32], const std::string& slot, const std::array<uint8_t, 16>& chain, int hop) {
    J blob = jobj({{"chain_id", jstr(b64_encode(chain.data(), 16, true))},
                   {"hop_index", jnum(hop)},
                   {"ts", jnum((int64_t)std::time(nullptr))},
                   {"nonce", jstr(b64_encode(random_bytes(12).data(), 12, true))},
                   {"slot", jstr(slot)}});
    std::string plain = blob.dump();
    Bytes key = hkdf_sha3(sec, 32, "auth");
    uint8_t k[32];
    std::memcpy(k, key.data(), 32);
    Bytes ct = seal(k, chain.data(), 16, (const uint8_t*)plain.data(), plain.size());
    return slot + "." + b64_encode(ct.data() + 0, ct.size(), false);
}

bool open_auth(const uint8_t sec[32], const std::array<uint8_t, 16>& chain, const std::string& b64, std::string& slot_out) {
    Bytes raw = b64_decode(b64);
    Bytes key = hkdf_sha3(sec, 32, "auth");
    uint8_t k[32];
    std::memcpy(k, key.data(), 32);
    Bytes plain = open_aead(k, chain.data(), 16, raw.data(), raw.size());
    if (plain.empty()) return false;
    bool ok = false;
    J j = J::parse(std::string(plain.begin(), plain.end()), &ok);
    if (!ok) return false;
    int64_t ts = j.num("ts");
    int64_t now = (int64_t)std::time(nullptr);
    if (std::llabs(now - ts) > 120) return false;
    slot_out = j.str("slot");
    return true;
}

std::string wrap_session(const uint8_t sec[32], const std::array<uint8_t, 16>& chain, const Bytes& sess) {
    Bytes key = hkdf_sha3(sec, 32, "sess:" + hex_encode(chain.data(), 16));
    uint8_t k[32];
    std::memcpy(k, key.data(), 32);
    Bytes ct = seal(k, chain.data(), 16, sess.data(), sess.size());
    return b64_encode(ct.data(), ct.size(), false);
}

struct HttpOut {
    int status = 200;
    std::string type = "application/json";
    std::string body;
    std::string extra;
};

int connect_timeout(const std::string& host, int port, int timeout_ms) {
    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0) return -1;
    int fd = -1;
    for (addrinfo* p = res; p; p = p->ai_next) {
        int s = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (s < 0) continue;
        int flags = fcntl(s, F_GETFL, 0);
        fcntl(s, F_SETFL, flags | O_NONBLOCK);
        int rc = ::connect(s, p->ai_addr, p->ai_addrlen);
        if (rc != 0 && errno == EINPROGRESS) {
            pollfd pf{s, POLLOUT, 0};
            if (poll(&pf, 1, timeout_ms) == 1) {
                int err = 0;
                socklen_t el = sizeof(err);
                getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &el);
                rc = err == 0 ? 0 : -1;
            } else {
                rc = -1;
            }
        }
        if (rc == 0) {
            fcntl(s, F_SETFL, flags);
            fd = s;
            break;
        }
        ::close(s);
    }
    freeaddrinfo(res);
    return fd;
}

// Внешний вид узла: всё, что не цепочка и не наши страницы, уходит на
// настроенный в админке адрес (redirect_host/redirect_port), если он задан.
// Один ответ читаем потоково, чтобы большие страницы и стриминг не копились
// в памяти целиком.
// WebSocket/Upgrade намеренно не поддерживаем: для маскировки хватает
// обычного HTTP, а туннель потребовал бы отдельной раскрутки кадров.
struct UpstreamStream {
    int fd = -1;
    std::string raw;
    bool head_done = false;
    bool chunked = false;
    bool no_body = false;
    bool eof = false;
    bool finished = false;
    bool failed = false;
    int status = 0;
    std::string type = "text/html; charset=utf-8";
    std::string extra;
    long long clen = -1;
    long long left = -1;
    std::chrono::steady_clock::time_point deadline{};
    std::string error;

    ~UpstreamStream() { close_fd(); }
    void close_fd() {
        if (fd >= 0) { ::close(fd); fd = -1; }
    }
    void fail(const std::string& why) {
        failed = true;
        error = why;
        close_fd();
    }

    // Подключиться к маскировочному сервису и отправить запрос. Метод, путь,
    // тело и заголовки берём у клиента; Host оставляем оригинальный.
    bool begin(const std::string& method, const std::string& path, const std::string& headers_in,
               const std::string& body, const std::string& authority) {
        std::string host = trim(G->store.get("redirect_host"));
        int port = std::atoi(G->store.get("redirect_port", "80").c_str());
        if (host.empty()) { fail("no upstream"); return false; }
        if (port <= 0) port = 80;
        // Строку запроса собираем сами: CR/LF/пробел в пути или методе
        // недопустимы (защита от подмены запроса).
        if (method.find_first_of("\r\n ") != std::string::npos ||
            path.find_first_of("\r\n ") != std::string::npos)
            { fail("bad request"); return false; }
        deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        fd = connect_timeout(host, port, 3000);
        if (fd < 0) { fail("connect"); return false; }
        std::string host_hdr = authority.empty() ? (host + (port == 80 ? "" : ":" + std::to_string(port))) : authority;
        std::string req = method + " " + path + " HTTP/1.1\r\nHost: " + host_hdr + "\r\n";
        std::istringstream hs(headers_in);
        std::string line;
        while (std::getline(hs, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty() || line[0] == ':') continue;
            auto colon = line.find(':');
            if (colon == std::string::npos) continue;
            std::string low = lower_copy(line.substr(0, colon));
            // Hop-by-hop и Host не переносим: Host уже выставлен, остальное
            // относится к конкретному соединению.
            if (low == "connection" || low == "transfer-encoding" || low == "content-length" ||
                low == "keep-alive" || low == "upgrade" || low == "te" || low == "proxy-connection" ||
                low == "expect" || low == "host")
                continue;
            req += line + "\r\n";
        }
        if (!body.empty()) req += "Content-Length: " + std::to_string(body.size()) + "\r\n";
        req += "Connection: close\r\n\r\n";
        req += body;
        size_t off = 0;
        while (off < req.size()) {
            ssize_t w = ::send(fd, req.data() + off, req.size() - off, MSG_NOSIGNAL);
            if (w <= 0) { fail("send"); return false; }
            off += (size_t)w;
        }
        no_body = method == "HEAD";
        return true;
    }

    // Разобрать заголовки ответа, как только пришёл \r\n\r\n.
    bool parse_head() {
        auto hend = raw.find("\r\n\r\n");
        if (hend == std::string::npos) return false;
        std::string head = raw.substr(0, hend);
        raw.erase(0, hend + 4);
        std::istringstream hl(head);
        std::string status_line;
        std::getline(hl, status_line);
        if (!status_line.empty() && status_line.back() == '\r') status_line.pop_back();
        auto sp = status_line.find(' ');
        if (sp == std::string::npos) { fail("bad status"); return false; }
        status = std::atoi(status_line.c_str() + sp + 1);
        if (status <= 0) { fail("bad status"); return false; }
        bool have_cl = false;
        long long cl = -1;
        std::string line;
        while (std::getline(hl, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            auto colon = line.find(':');
            if (colon == std::string::npos) continue;
            std::string low = lower_copy(line.substr(0, colon));
            std::string val = trim(line.substr(colon + 1));
            if (low == "content-type") type = val;
            else if (low == "transfer-encoding") chunked = lower_copy(val).find("chunked") != std::string::npos;
            else if (low == "content-length") { cl = std::atoll(val.c_str()); have_cl = true; }
            else if (low == "cache-control" || low == "location" || low == "etag" || low == "last-modified" ||
                     low == "content-language" || low == "content-encoding" || low == "vary")
                extra += line.substr(0, colon) + ": " + val + "\r\n";
        }
        if (status >= 100 && status < 200) {
            // промежуточный ответ (100 Continue) — заголовки следующего уже в raw
            return parse_head();
        }
        head_done = true;
        if (chunked) { left = -1; clen = -1; }
        else if (have_cl) { left = cl < 0 ? 0 : cl; clen = left; }
        else { left = -1; clen = -1; }
        if (no_body || status == 204 || status == 304) { finished = true; left = 0; }
        return true;
    }

    void read_more() {
        if (fd < 0) return;
        char buf[16384];
        ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n > 0) raw.append(buf, (size_t)n);
        else if (n == 0) { eof = true; close_fd(); }
        else if (errno != EAGAIN && errno != EINTR) fail("recv");
    }

    void check_deadline() {
        if (finished || failed) return;
        if (std::chrono::steady_clock::now() > deadline) fail("timeout");
    }

    // Подождать данные (wait_ms), разобрать и выдать готовые куски тела.
    void pump(int wait_ms, std::vector<std::string>& chunks) {
        if (finished || failed) return;
        if (fd >= 0) {
            pollfd pf{fd, POLLIN, 0};
            int rc = poll(&pf, 1, wait_ms < 0 ? 0 : wait_ms);
            if (rc < 0) { fail("poll"); return; }
            if (rc > 0) read_more();
        }
        if (failed) return;
        if (!head_done) {
            if (!parse_head()) {
                if (eof) { fail("eof before headers"); return; }
                check_deadline();
                return;
            }
        }
        if (!finished) extract(chunks);
        if (failed) return;
        if (eof && !finished) finished = true;  // обрыв до конца тела
        check_deadline();
    }

    void extract(std::vector<std::string>& chunks) {
        if (chunked) {
            while (true) {
                auto eol = raw.find("\r\n");
                if (eol == std::string::npos) return;
                std::string sz = raw.substr(0, eol);
                auto semi = sz.find(';');
                if (semi != std::string::npos) sz = sz.substr(0, semi);
                sz = trim(sz);
                char* endp = nullptr;
                long n = std::strtol(sz.c_str(), &endp, 16);
                if (sz.empty() || endp == sz.c_str() || n < 0) { fail("bad chunk"); return; }
                if (n == 0) {
                    // терминальный чанк, дальше трейлеры до пустой строки
                    size_t tail = eol + 2;
                    if (raw.size() < tail + 2) return;
                    if (raw.compare(tail, 2, "\r\n") == 0) { raw.erase(0, tail + 2); finished = true; return; }
                    auto endt = raw.find("\r\n\r\n", tail);
                    if (endt == std::string::npos) return;
                    raw.erase(0, endt + 4);
                    finished = true;
                    return;
                }
                size_t need = (size_t)n + 2;
                if (raw.size() < eol + 2 + need) return;
                chunks.emplace_back(raw.substr(eol + 2, (size_t)n));
                raw.erase(0, eol + 2 + need);
            }
        }
        if (left >= 0) {
            size_t take = std::min<size_t>(raw.size(), (size_t)left);
            if (take) { chunks.push_back(raw.substr(0, take)); raw.erase(0, take); left -= (long long)take; }
            if (left == 0) finished = true;
        } else {
            if (!raw.empty()) { chunks.push_back(std::move(raw)); raw.clear(); }
            if (eof) finished = true;
        }
    }
};

// Буферизованный вариант обратного прокси — для управляющего порта, где
// отдавать ответ потоково некому. На TLS/HTTP2-клиентов идёт потоковая ветка.
HttpOut upstream_request(const std::string& method, const std::string& path,
                         const std::string& headers_in, const std::string& body,
                         const std::string& authority = "") {
    HttpOut out;
    auto bad = [&] {
        out.status = 502;
        out.type = "text/plain; charset=utf-8";
        out.body = "upstream unavailable";
        return out;
    };
    UpstreamStream up;
    if (!up.begin(method, path, headers_in, body, authority)) return bad();
    std::vector<std::string> chunks;
    while (!up.finished && !up.failed) {
        up.pump(2000, chunks);
        for (auto& ch : chunks) {
            if (out.body.size() + ch.size() > (8u << 20)) { up.finished = true; break; }
            out.body += ch;
        }
        chunks.clear();
    }
    if (!up.head_done || (up.failed && !up.head_done)) return bad();
    out.status = up.status;
    out.type = up.type;
    out.extra = up.extra;
    return out;
}

std::string release_binary() {
    std::string own = read_file(G->data_dir + "/release/myproxy-server");
    if (!own.empty()) return own;
    return read_file("/proc/self/exe");
}

std::string fetch_url_text(const std::string& url, int timeout_sec) {
    if (url.rfind("https://", 0) != 0) return {};
    for (char c : url) {
        if (!(std::isalnum((unsigned char)c) || std::strchr(":/._-?=&%", c))) return {};
    }
    std::string cmd = "curl -fsS --max-time " + std::to_string(timeout_sec) + " '" + url + "' 2>/dev/null";
    FILE* p = popen(cmd.c_str(), "r");
    if (!p) return {};
    std::string out;
    char buf[512];
    size_t n = 0;
    while ((n = fread(buf, 1, sizeof(buf), p)) > 0) {
        out.append(buf, n);
        if (out.size() > 4096) break;
    }
    pclose(p);
    return trim(out);
}

std::string json_version_of(const std::string& text) {
    auto key = text.find("\"version\"");
    if (key == std::string::npos) return {};
    auto q1 = text.find('"', text.find(':', key) + 1);
    if (q1 == std::string::npos) return {};
    auto q2 = text.find('"', q1 + 1);
    if (q2 == std::string::npos) return {};
    return text.substr(q1 + 1, q2 - q1 - 1);
}

// Одна запись журнала в JSON: level (debug/info/warning/error/critical),
// t — UTC ISO-8601 с Z, ts — unix time, msg — текст без секретов.
// Такую же форму отдают /admin/api/log и последние записи в /admin/api/dashboard.
void write_log_entry(std::ostringstream& o, const LogEntry& e) {
    o << "{\"level\":" << jstr(e.level).dump()
      << ",\"t\":" << jstr(iso_utc(e.at)).dump()
      << ",\"ts\":" << e.at
      << ",\"msg\":" << jstr(e.msg).dump() << "}";
}

// Последние строки журнала обновления. update-self.sh пишет его в каталог
// узла (~/myproxy/update.log), а не в data/, поэтому смотрим оба места:
// старые сборки и ручные выкладки могли положить файл по-разному.
std::vector<std::string> update_log_tail(size_t max_lines) {
    std::deque<std::string> last;
    const std::string paths[] = {
        G->data_dir + "/update.log",
        G->data_dir + "/../update.log",
        G->web_root + "/../update.log",
    };
    for (const auto& path : paths) {
        std::ifstream in(path);
        if (!in) continue;
        std::string line;
        while (std::getline(in, line)) {
            if (line.empty()) continue;
            last.push_back(line);
            if (last.size() > max_lines) last.pop_front();
        }
        if (!last.empty()) break;
    }
    return std::vector<std::string>(last.begin(), last.end());
}

// ── имена подключений и сведения об узле ──

// Обрезка по границам UTF-8: max_chars — это символы, а не байты, иначе
// кириллица рвётся посередине последовательности и в JSON уходит битый UTF-8.
std::string utf8_truncate(std::string s, size_t max_chars) {
    size_t chars = 0, i = 0;
    while (i < s.size() && chars < max_chars) {
        unsigned char c = (unsigned char)s[i];
        size_t len = 1;
        if (c >= 0xF0) len = 4;
        else if (c >= 0xE0) len = 3;
        else if (c >= 0xC0) len = 2;
        if (i + len > s.size()) break;
        bool good = true;
        for (size_t k = 1; k < len; k++) {
            if (((unsigned char)s[i + k] & 0xC0) != 0x80) { good = false; break; }
        }
        if (!good) { i++; chars++; continue; }
        i += len;
        chars++;
    }
    s.resize(i);
    return s;
}

// Имя подключения — одна строка без переводов строк, обрезанная по символам.
std::string clean_label(std::string s, size_t max_len) {
    s = one_line(trim(s));
    return utf8_truncate(s, max_len);
}

// Эффективное имя: принудительное переименование админом сильнее имени от
// пользователя, а если не задано ничего — «Слот N» по порядку у клиента.
std::string slot_name(const SlotRow& s, int index) {
    std::string admin = one_line(trim(s.name_admin_override));
    if (!admin.empty()) return admin;
    std::string user = one_line(trim(s.name_user));
    if (!user.empty()) return user;
    return "Слот " + std::to_string(index + 1);
}

std::string json_str_list(const std::vector<std::string>& items) {
    std::ostringstream o;
    o << '[';
    for (size_t i = 0; i < items.size(); i++) {
        if (i) o << ',';
        o << jstr(items[i]).dump();
    }
    o << ']';
    return o.str();
}

std::vector<std::string> split_csv(const std::string& text) {
    std::vector<std::string> out;
    size_t at = 0;
    while (at <= text.size()) {
        size_t comma = text.find(',', at);
        std::string one = trim(text.substr(at, comma == std::string::npos ? std::string::npos : comma - at));
        if (!one.empty()) out.push_back(one);
        if (comma == std::string::npos) break;
        at = comma + 1;
    }
    return out;
}

// IPv4-адреса интерфейсов узла, кроме петли: админке нужны все, а не только
// connect_ip (по нему клиенты подключаются, у узла их может быть больше).
std::vector<std::string> local_ips() {
    std::vector<std::string> out;
    ifaddrs* ifa = nullptr;
    if (getifaddrs(&ifa) != 0) return out;
    for (ifaddrs* p = ifa; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        if (!(p->ifa_flags & IFF_UP)) continue;
        char buf[64];
        auto* sin = reinterpret_cast<sockaddr_in*>(p->ifa_addr);
        if (!inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) continue;
        std::string a = buf;
        if (a.rfind("127.", 0) == 0 || a == "0.0.0.0") continue;
        if (std::find(out.begin(), out.end(), a) == out.end()) out.push_back(a);
    }
    freeifaddrs(ifa);
    return out;
}

std::string os_name() {
    std::ifstream in("/etc/os-release");
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("PRETTY_NAME=", 0) != 0) continue;
        std::string v = line.substr(12);
        if (v.size() >= 2 && v.front() == '"' && v.back() == '"') v = v.substr(1, v.size() - 2);
        if (!v.empty()) return v;
    }
    utsname u{};
    if (uname(&u) == 0) return std::string(u.sysname) + " " + u.release;
    return "Linux";
}

int64_t uptime_seconds() {
    std::ifstream in("/proc/uptime");
    double up = 0;
    if (in >> up) return (int64_t)up;
    return 0;
}

// Swap в килобайтах: total и used (total - free).
void read_swap_kb(long long& total, long long& used) {
    total = 0;
    used = 0;
    std::ifstream mem("/proc/meminfo");
    std::string k, unit;
    long long v = 0;
    long long free_kb = 0;
    while (mem >> k >> v >> unit) {
        if (k == "SwapTotal:") total = v;
        if (k == "SwapFree:") free_kb = v;
    }
    if (total > 0 && free_kb >= 0 && free_kb <= total) used = total - free_kb;
}

std::string load_avg_text() {
    std::ifstream in("/proc/loadavg");
    std::string a, b, c;
    if (in >> a >> b >> c) return a + " " + b + " " + c;
    return {};
}

std::string client_view_json(const ClientRow& c) {
    auto slots = G->store.slots_for(c.id);
    bool any_live = false, any_recent = false, any_ever = false;
    std::string ip;
    int64_t best_last = -1;
    uint64_t up = 0, down = 0, up_bps = 0, down_bps = 0;
    int64_t now = (int64_t)std::time(nullptr);
    {
        std::lock_guard<std::mutex> g(G->mu);
        for (auto& sl : slots) {
            auto it = G->slots_live.find(sl.public_id);
            if (it == G->slots_live.end()) continue;
            auto& live = it->second;
            up += live.up;
            down += live.down;
            if (live.ever) any_ever = true;
            if (live.conns > 0) any_live = true;
            if (live.ever && now - live.last_unix <= 45) any_recent = true;
            if (!live.ip.empty() && live.last_unix >= best_last) {
                best_last = live.last_unix;
                ip = live.ip;
            }
        }
        auto steady = std::chrono::steady_clock::now();
        for (auto& kv : G->chains) {
            for (auto& sl : slots) {
                if (kv.second.slot != sl.public_id) continue;
                any_ever = true;
                up_bps += kv.second.up_bps;
                down_bps += kv.second.down_bps;
                if (steady - kv.second.seen < std::chrono::seconds(120)) any_live = true;
            }
        }
    }
    std::string state = "ожидает";
    if (any_live) state = "подключено";
    else if (any_recent) state = "переподключается";
    else if (any_ever) state = "не подключено";
    bool has_geo = false;
    double lat = 0, lon = 0;
    std::string place, city, country;
    if (!ip.empty()) {
        std::lock_guard<std::mutex> g(G->mu);
        auto git = G->geo.find(ip);
        if (git != G->geo.end() && git->second.ready) {
            has_geo = true;
            lat = git->second.lat;
            lon = git->second.lon;
            place = git->second.place;
            city = git->second.city;
            country = git->second.country;
        }
    }
    std::ostringstream o;
    o << "{\"id\":" << c.id << ",\"username\":" << jstr(c.username).dump() << ",\"note\":" << jstr(c.note).dump()
      << ",\"state\":" << jstr(state).dump() << ",\"ip\":" << jstr(ip).dump()
      << ",\"last_seen\":" << (best_last < 0 ? 0 : best_last)
      << ",\"up_bytes\":" << up << ",\"down_bytes\":" << down << ",\"up_bps\":" << up_bps << ",\"down_bps\":" << down_bps;
    if (has_geo)
        o << ",\"lat\":" << lat << ",\"lon\":" << lon << ",\"place\":" << jstr(place).dump()
          << ",\"city\":" << jstr(city).dump() << ",\"country\":" << jstr(country).dump();
    o << ",\"slots\":[";
    for (size_t i = 0; i < slots.size(); i++) {
        if (i) o << ',';
        uint8_t sec[32];
        std::memcpy(sec, slots[i].secret.data(), 32);
        std::string key = format_key(slots[i].public_id, sec);
        o << "{\"public_id\":" << jstr(slots[i].public_id).dump()
          << ",\"key\":" << jstr(key).dump()
          << ",\"label\":" << jstr(slots[i].name_user).dump()
          << ",\"admin_label\":" << jstr(slots[i].name_admin_override).dump()
          << ",\"admin_note\":" << jstr(slots[i].admin_note).dump()
          << ",\"name\":" << jstr(slot_name(slots[i], (int)i)).dump() << "}";
    }
    o << "]}";
    return o.str();
}

// Слоты клиента для его кабинета: имя, состояние и трафик по каждому слоту.
// admin_label/admin_note пользователю не отдаются — только эффективное name.
std::string portal_slots_json(const std::vector<SlotRow>& slots) {
    int64_t now = (int64_t)std::time(nullptr);
    std::ostringstream o;
    o << '[';
    for (size_t i = 0; i < slots.size(); i++) {
        if (i) o << ',';
        bool live = false;
        int64_t last = 0;
        uint64_t up = 0, down = 0;
        int chains = 0;
        {
            std::lock_guard<std::mutex> g(G->mu);
            auto it = G->slots_live.find(slots[i].public_id);
            if (it != G->slots_live.end()) {
                last = it->second.last_unix;
                up = it->second.up;
                down = it->second.down;
                if (it->second.conns > 0) live = true;
            }
            auto steady = std::chrono::steady_clock::now();
            for (auto& kv : G->chains) {
                if (kv.second.slot != slots[i].public_id) continue;
                chains++;
                if (steady - kv.second.seen < std::chrono::seconds(120)) live = true;
            }
        }
        std::string state = "ожидает";
        if (live) state = "подключено";
        else if (last > 0 && now - last <= 45) state = "переподключается";
        else if (last > 0) state = "не подключено";
        uint8_t sec[32];
        std::memcpy(sec, slots[i].secret.data(), 32);
        o << "{\"public_id\":" << jstr(slots[i].public_id).dump()
          << ",\"key\":" << jstr(format_key(slots[i].public_id, sec)).dump()
          << ",\"label\":" << jstr(slots[i].name_user).dump()
          << ",\"name\":" << jstr(slot_name(slots[i], (int)i)).dump()
          << ",\"online\":" << (live ? "true" : "false")
          << ",\"state\":" << jstr(state).dump()
          << ",\"up_bytes\":" << up << ",\"down_bytes\":" << down
          << ",\"last_seen\":" << last << ",\"chains\":" << chains << "}";
    }
    o << ']';
    return o.str();
}

// Ответ кабинета: всё, что нужно странице и приложению. Заметка админа и
// его переименование сюда не попадают (переименование видно только как name).
std::string portal_session_json(const ClientRow& c) {
    auto slots = G->store.slots_for(c.id);
    std::ostringstream o;
    o << "{\"username\":" << jstr(c.username).dump()
      << ",\"display_name\":" << jstr(G->store.get("display_name", "node")).dump()
      << ",\"server_id\":" << jstr(G->store.get("server_id")).dump()
      << ",\"domains\":" << json_str_list({first_domain()})
      << ",\"public_port\":" << jstr(G->store.get("public_port", G->peer_port)).dump()
      << ",\"slots\":" << portal_slots_json(slots) << "}";
    return o.str();
}

// Слоты с владельцем: для цепочек в админке нужны имена и клиент.
struct SlotIndexEntry {
    SlotRow slot;
    std::string username;
    int index = 0;
};

std::map<std::string, SlotIndexEntry> slot_index() {
    std::map<std::string, SlotIndexEntry> out;
    for (auto& c : G->store.clients()) {
        auto slots = G->store.slots_for(c.id);
        for (size_t i = 0; i < slots.size(); i++) {
            SlotIndexEntry e;
            e.slot = slots[i];
            e.username = c.username;
            e.index = (int)i;
            out[slots[i].public_id] = std::move(e);
        }
    }
    return out;
}

// Один элемент цепочки для админки. Кроме прежних полей отдаём имя
// подключения, клиента, публичный IP клиента и гео — из этого мобильная
// админка рисует общую карту и точку выбранного подключения.
// Вызывается под G->mu (читает живое состояние слотов и кэш гео).
void chain_json_fields(std::ostringstream& o, const App::Chain& ch, const std::string& id,
                       const std::map<std::string, SlotIndexEntry>& idx,
                       const std::map<std::string, App::GeoFix>& geo,
                       const std::map<std::string, App::SlotLive>& live) {
    o << "{\"id\":" << jstr(id).dump() << ",\"exit\":" << (ch.exit ? "true" : "false")
      << ",\"degraded\":" << (ch.degraded ? "true" : "false")
      << ",\"profile\":" << jstr(ch.profile).dump()
      << ",\"next\":" << jstr(ch.next).dump()
      << ",\"slot\":" << jstr(ch.slot).dump()
      << ",\"up_bytes\":" << ch.up_bytes << ",\"down_bytes\":" << ch.down_bytes
      << ",\"up_bps\":" << ch.up_bps << ",\"down_bps\":" << ch.down_bps;
    std::string label, admin_label, name = ch.slot, client;
    auto si = idx.find(ch.slot);
    if (si != idx.end()) {
        label = si->second.slot.name_user;
        admin_label = si->second.slot.name_admin_override;
        name = slot_name(si->second.slot, si->second.index);
        client = si->second.username;
    }
    o << ",\"label\":" << jstr(label).dump()
      << ",\"admin_label\":" << jstr(admin_label).dump()
      << ",\"name\":" << jstr(name).dump()
      << ",\"client\":" << jstr(client).dump();
    std::string ip;
    auto li = live.find(ch.slot);
    if (li != live.end()) ip = li->second.ip;
    o << ",\"ip\":" << jstr(ip).dump();
    if (!ip.empty()) {
        auto gi = geo.find(ip);
        if (gi != geo.end() && gi->second.ready) {
            o << ",\"lat\":" << gi->second.lat << ",\"lon\":" << gi->second.lon
              << ",\"place\":" << jstr(gi->second.place).dump()
              << ",\"city\":" << jstr(gi->second.city).dump()
              << ",\"country\":" << jstr(gi->second.country).dump();
        }
    }
    o << "}";
}

std::string cover_kind() {
    std::string k = trim(G->store.get("cover_kind", "site"));
    if (k != "site" && k != "api" && k != "game" && k != "video" && k != "off") k = "site";
    return k;
}

bool cover_kind_ok(const std::string& k) {
    return k == "site" || k == "api" || k == "game" || k == "video" || k == "off";
}

std::string cover_name() {
    std::string n = one_line(trim(G->store.get("cover_name")));
    return utf8_truncate(n, 64);
}

bool redirect_on() { return !trim(G->store.get("redirect_host")).empty(); }

// Пути, которые узел обслуживает сам и никогда не отдаёт в redirect:
// админка, портал, панель, версия и релиз (клиента и админ-приложения).
// Цепочки на POST /api/v1/* разбираются в HTTP/2-потоке до этой развилки.
bool served_locally(const std::string& path) {
    return path == "/api/v1/version" || path == "/api/v1/release" || path == "/api/v1/release.sha256" ||
           path.rfind("/api/v1/app/", 0) == 0 || path.rfind("/api/v1/admin-app/", 0) == 0 ||
           path == "/v1/health" || path == "/admin" || path == "/admin/" || path.rfind("/admin/", 0) == 0 ||
           path == "/portal" || path == "/portal/" || path.rfind("/portal/", 0) == 0 ||
           path.rfind("/panel/", 0) == 0;
}

// Один раз при старте и при смене настроек, а не на каждый запрос.
void log_cover_config() {
    std::string host = trim(G->store.get("redirect_host"));
    std::string line = "Маскировка: cover=" + cover_kind();
    if (!host.empty()) line += ", редирект " + host + ":" + G->store.get("redirect_port", "80");
    else line += ", локальные ответы";
    G->add_log("info", line);
}

std::string html_escape(const std::string& s) {
    std::string o;
    for (char c : s) {
        if (c == '<') o += "&lt;";
        else if (c == '>') o += "&gt;";
        else if (c == '&') o += "&amp;";
        else if (c == '"') o += "&quot;";
        else o += c;
    }
    return o;
}

// Заглушка для трафика без ключа, когда redirect_host не задан.
// Набор ответов детерминированный и правдоподобный; слов myproxy/not found
// в теле нет, кроме режима off (это прежнее поведение).
HttpOut cover_response(const std::string& path) {
    HttpOut r;
    std::string kind = cover_kind();
    std::string name = cover_name();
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
        if (path == "/api/v1/status") return json(200, "{\"status\":\"ok\",\"version\":\"1.0\"" + name_field() + "}");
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
            return json(200, "{\"launcher\":{\"version\":\"1.0.0\",\"news\":\"/api/v1/news\"" + name_field() + "}}");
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
            std::string title = name.empty() ? "Media" : html_escape(name);
            r.body = "<!doctype html><html><head><title>" + title + "</title></head><body><h1>" + title +
                     "</h1></body></html>";
            return r;
        }
        if (path == "/manifest") return json(200, "{\"manifest\":\"main\",\"segments\":[]" + name_field() + "}");
        if (path == "/favicon.ico") {
            r.status = 204;
            r.type = "image/x-icon";
            return r;
        }
        return json(404, "{\"error\":\"not_found\"}");
    }
    return json(404, "{\"error\":\"not_found\"}");
}

// Хост из запроса: в HTTP/1.1 это Host, в HTTP/2 — :authority. Нужен, чтобы
// /admin/api/web-access собрал адреса панели и кабинета по тому хосту, к
// которому подключился админ (имя узла или IP, с портом или без).
std::string request_host(const std::string& headers) {
    std::istringstream in(headers);
    std::string line, authority;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string name = line.substr(0, colon);
        if (name.empty() && line[0] == ':') {
            auto next = line.find(':', 1);
            if (next == std::string::npos) continue;
            name = line.substr(0, next);
            colon = next;
        }
        name = lower_copy(name);
        std::string value = trim(line.substr(colon + 1));
        if (name == "host" && !value.empty()) return value;
        if (name == ":authority" && authority.empty()) authority = value;
    }
    return authority;
}

// Внешний адрес узла для ссылок в ответах API: всегда https (TLS-порт
// :18443). Если клиент не прислал хост, берём адрес подключения, затем
// первый IP из настроек, затем первый домен. Порт из Host сохраняем как есть,
// без порта добавляем публичный (кроме 443).
std::string web_base_url(const std::string& headers) {
    std::string host = request_host(headers);
    bool valid = !host.empty() && host.size() <= 255;
    for (unsigned char c : host) {
        if (!(std::isalnum(c) || c == '.' || c == '-' || c == ':' || c == '[' || c == ']')) {
            valid = false;
            break;
        }
    }
    if (!valid) host.clear();
    if (host.empty()) {
        host = trim(G->store.get("connect_ip"));
        if (host.empty()) {
            auto ips = split_csv(G->store.get("ips"));
            if (!ips.empty()) host = ips.front();
        }
        if (host.empty()) host = first_domain();
    }
    std::string port = trim(G->store.get("public_port", G->peer_port));
    if (host.find(':') == std::string::npos && !port.empty() && port != "443") host += ":" + port;
    return "https://" + host;
}

HttpOut handle_http(const std::string& method, const std::string& path, const std::string& headers, const std::string& body) {
    HttpOut r;
    auto json_body = [&] { bool ok=false; return J::parse(body, &ok); };
    if (path == "/api/v1/version") {
        r.type = "application/json";
        r.body = std::string("{\"version\":\"") + kServerVersion + "\",\"name\":\"myproxy-server\"}";
        return r;
    }
    if (path == "/api/v1/release" || path == "/api/v1/release.sha256") {
        std::string bin = release_binary();
        if (bin.empty()) {
            r.status = 404;
            r.type = "text/plain";
            r.body = "no release";
            return r;
        }
        if (path == "/api/v1/release") {
            r.type = "application/octet-stream";
            r.body = bin;
        } else {
            r.type = "text/plain";
            r.body = sha256_hex(bin) + "  myproxy-server\n";
        }
        r.extra = "Cache-Control: no-store\r\n";
        return r;
    }
    // Android-клиент: версию, sha256 и размер держим в data/release/app.json,
    // чтобы выпускать обновление телефона без пересборки сервера. Ответ
    // собираем сами — лишние поля файла наружу не попадают.
    if (path == "/api/v1/app/version") {
        std::string meta = read_file(G->data_dir + "/release/app.json");
        bool ok = false;
        J in = J::parse(meta, &ok);
        std::string version = ok ? in.str("version") : std::string();
        if (version.empty()) {
            r.status = 404;
            r.type = "text/plain; charset=utf-8";
            r.body = "нет описания приложения";
            return r;
        }
        std::string apk = in.str("apk");
        if (apk.empty()) apk = "/api/v1/app/release.apk";
        std::string app = in.str("app");
        if (app.empty()) app = "lazeyka-android";
        std::ostringstream o;
        o << "{\"app\":" << jstr(app).dump() << ",\"version\":" << jstr(version).dump()
          << ",\"version_code\":" << in.num("version_code") << ",\"apk\":" << jstr(apk).dump()
          << ",\"sha256\":" << jstr(in.str("sha256")).dump() << ",\"size\":" << in.num("size") << "}";
        r.type = "application/json";
        r.extra = "Cache-Control: no-store\r\n";
        r.body = o.str();
        return r;
    }
    if (path == "/api/v1/app/release.apk") {
        std::string apk = read_file(G->data_dir + "/release/lazeyka.apk");
        if (apk.empty()) {
            r.status = 404;
            r.type = "text/plain; charset=utf-8";
            r.body = "нет файла обновления";
            return r;
        }
        r.type = "application/vnd.android.package-archive";
        r.extra = "Cache-Control: no-store\r\n";
        r.body = std::move(apk);
        return r;
    }
    // Админ-приложение: та же схема, что у клиента, но свои файлы в
    // data/release/admin-app.json и data/release/admin-app.apk. Версию и
    // sha256 пишет выпуск админки; ответ собираем сами, лишние поля файла
    // наружу не попадают. Пути локальные, маскировка их не перехватывает.
    if (path == "/api/v1/admin-app/version") {
        std::string meta = read_file(G->data_dir + "/release/admin-app.json");
        bool ok = false;
        J in = J::parse(meta, &ok);
        std::string version = ok ? in.str("version") : std::string();
        if (version.empty()) {
            r.status = 404;
            r.type = "text/plain; charset=utf-8";
            r.body = "нет описания админ-приложения";
            return r;
        }
        std::string apk = in.str("apk");
        if (apk.empty()) apk = "/api/v1/admin-app/release.apk";
        std::string app = in.str("app");
        if (app.empty()) app = "lazeyka-admin";
        std::ostringstream o;
        o << "{\"app\":" << jstr(app).dump() << ",\"version\":" << jstr(version).dump()
          << ",\"version_code\":" << in.num("version_code") << ",\"apk\":" << jstr(apk).dump()
          << ",\"sha256\":" << jstr(in.str("sha256")).dump() << ",\"size\":" << in.num("size") << "}";
        r.type = "application/json";
        r.extra = "Cache-Control: no-store\r\n";
        r.body = o.str();
        return r;
    }
    if (path == "/api/v1/admin-app/release.apk") {
        std::string apk = read_file(G->data_dir + "/release/admin-app.apk");
        if (apk.empty()) {
            r.status = 404;
            r.type = "text/plain; charset=utf-8";
            r.body = "нет файла обновления";
            return r;
        }
        r.type = "application/vnd.android.package-archive";
        r.extra = "Cache-Control: no-store\r\n";
        r.body = std::move(apk);
        return r;
    }
    if (path.rfind("/panel/", 0) == 0) {
        std::string rel = path.substr(7);
        if (rel.empty() || rel.find("..") != std::string::npos || rel.find('\\') != std::string::npos) {
            r.status = 404;
            return r;
        }
        r.type = ctype_for(rel);
        r.extra = "Cache-Control: public, max-age=86400\r\n";
        r.body = read_file(G->web_root + "/panel/" + rel);
        if (r.body.empty()) r.status = 404;
        return r;
    }
    if (path == "/admin" || path == "/admin/") {
        r.type = "text/html; charset=utf-8";
        r.extra = "Cache-Control: no-cache\r\n";
        r.body = read_file(G->web_root + "/panel/admin.html");
        return r;
    }
    if (path == "/portal" || path == "/portal/") {
        r.type = "text/html; charset=utf-8";
        r.extra = "Cache-Control: no-cache\r\n";
        r.body = read_file(G->web_root + "/panel/portal.html");
        return r;
    }
    std::string api_key;
    auto hk = headers.find("x-api-key:");
    if (hk == std::string::npos) hk = headers.find("X-API-Key:");
    if (hk != std::string::npos) {
        auto eol = headers.find('\n', hk);
        api_key = trim(headers.substr(hk + 10, eol - hk - 10));
    }
    // Данные для входа в веб-панель: только с админ-ключом (X-API-Key).
    // Отдаём адреса панели и кабинета по хосту текущего запроса, логин и
    // админ-API-ключ, чтобы их можно было скопировать в телефон. Пароль в
    // базе хранится только хешем, поэтому вместо него — has_password; задать
    // или сменить пароль можно этим же путём: POST {"password":"..."}.
    // Ни ключ, ни пароль в журнал не пишем.
    if (path == "/admin/api/web-access") {
        if (G->mgmt_key.empty() || api_key.empty() || api_key != G->mgmt_key) {
            r.status = 401;
            r.type = "text/plain; charset=utf-8";
            r.body = "unauthorized";
            return r;
        }
        if (method == "POST") {
            J in = json_body();
            const J* pv = in.get("password");
            if (!pv || pv->type != J::STR) {
                r.status = 400;
                r.type = "application/json";
                r.body = "{\"error\":\"need password\"}";
                return r;
            }
            std::string next = pv->s;
            if (next.size() < 8 || next.size() > 200) {
                r.status = 400;
                r.type = "application/json";
                r.body = "{\"error\":\"password must be 8..200 chars\"}";
                return r;
            }
            G->store.set_admin_password(next);
            G->add_log("info", "Пароль администратора задан через API доступа к панели: " + req_ip);
            r.type = "application/json";
            r.extra = "Cache-Control: no-store\r\n";
            r.body = "{\"ok\":\"1\",\"has_password\":true}";
            return r;
        }
        std::string base = web_base_url(headers);
        std::string login = trim(G->store.get("admin_login"));
        if (login.empty()) login = "admin";
        bool has_password = !trim(G->store.get("admin_hash")).empty() && !trim(G->store.get("admin_salt")).empty();
        std::ostringstream o;
        o << "{\"admin_url\":" << jstr(base + "/admin").dump()
          << ",\"portal_url\":" << jstr(base + "/portal").dump()
          << ",\"login\":" << jstr(login).dump()
          << ",\"api_key\":" << jstr(G->mgmt_key).dump()
          // То же значение под старым именем: так поле читает уже собранная
          // мобильная админка. Каноническое имя — api_key.
          << ",\"key\":" << jstr(G->mgmt_key).dump()
          << ",\"has_password\":" << (has_password ? "true" : "false") << "}";
        G->log_debug("Запрошены данные входа в веб-панель: " + req_ip);
        r.type = "application/json";
        r.extra = "Cache-Control: no-store\r\n";
        r.body = o.str();
        return r;
    }
    if (path == "/admin/api/password" && method == "POST") {
        if (!admin_ok(headers, api_key)) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        J in = json_body();
        std::string next = in.str("new");
        if (next.size() < 8 || !G->store.check_admin(in.str("old"))) {
            G->add_log("warning", "Смена пароля администратора отклонена: " + req_ip);
            r.status = 400; r.body = "bad password"; r.type = "text/plain"; return r;
        }
        G->store.set_admin_password(next);
        G->add_log("info", "Пароль администратора изменён: " + req_ip);
        r.body = "{\"ok\":\"1\"}";
        return r;
    }
    if (path == "/admin/api/login" && method == "POST") {
        J in = json_body();
        Gate gate = login_gate(G->store.check_admin(in.str("password")));
        if (gate == Gate::Banned) {
            G->add_log("warning", "Вход в админку заблокирован на 10 минут: слишком много попыток с " + req_ip);
            r.status = 429; r.body = kBanned; r.type = "text/plain; charset=utf-8"; return r;
        }
        if (gate != Gate::Ok) {
            G->add_log("warning", "Неудачный вход в админку с " + req_ip);
            r.status = 401; r.body = "Неверный пароль"; r.type = "text/plain; charset=utf-8"; return r;
        }
        std::string tok = hex_encode(random_bytes(16).data(), 16);
        { std::lock_guard<std::mutex> g(G->mu); G->cookies[tok] = "admin"; cookie_seen[tok] = (int64_t)std::time(nullptr); }
        remember_cookie(tok, "admin");
        G->add_log("info", "Вход в админку выполнен: " + req_ip);
        r.extra = cookie_header(tok);
        r.body = "{\"ok\":\"1\"}";
        return r;
    }
    if (path == "/admin/api/settings") {
        if (!admin_ok(headers, api_key)) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        std::string old_cover = cover_kind(), old_name = cover_name();
        std::string old_host = trim(G->store.get("redirect_host")), old_port = G->store.get("redirect_port", "80");
        if (method == "POST") {
            J in = json_body();
            // Сначала проверяем новые поля, чтобы не применить половину настроек.
            for (auto& kv : in.o) {
                if (kv.first != "cover_kind" && kv.first != "cover_name") continue;
                if (kv.second.type != J::STR ||
                    (kv.first == "cover_kind" && !cover_kind_ok(kv.second.s))) {
                    r.status = 400;
                    r.type = "application/json";
                    r.body = std::string("{\"error\":\"bad ") + kv.first + "\"}";
                    return r;
                }
            }
            for (auto& kv : in.o) {
                // Служебные поля только для чтения: клиент может прислать их
                // обратно, но в настройки они не попадают.
                if (kv.first == "version" || kv.first == "os" || kv.first == "uptime_seconds" ||
                    kv.first == "swap_total_kb" || kv.first == "swap_used_kb" || kv.first == "ips_list" ||
                    kv.first == "domains_list" || kv.first == "cpu_cores" || kv.first == "load_avg" ||
                    kv.first == "disk_total" || kv.first == "disk_used" || kv.first == "mem_total_kb" ||
                    kv.first == "mem_used_kb")
                    continue;
                if (kv.first == "cover_name") {
                    std::string v = utf8_truncate(one_line(kv.second.s), 64);
                    G->store.set(kv.first, v);
                } else if (kv.first == "cover_kind") G->store.set(kv.first, kv.second.s);
                else if (kv.second.type == J::BOOL) G->store.set(kv.first, kv.second.b ? "1" : "0");
                else if (kv.second.type == J::NUM) G->store.set(kv.first, std::to_string(kv.second.n));
                else if (kv.second.type == J::STR) G->store.set(kv.first, kv.second.s);
            }
            if (old_cover != cover_kind() || old_name != cover_name() ||
                old_host != trim(G->store.get("redirect_host")) || old_port != G->store.get("redirect_port", "80"))
                log_cover_config();
            G->log_debug("Настройки узла изменены: " + req_ip);
        }
        bool relay = G->store.get("allow_relay", "1") != "0";
        bool ex = G->store.get("allow_exit", "1") != "0";
        std::string domains_csv = G->store.get("domains");
        std::string ips_csv = G->store.get("ips");
        std::vector<std::string> ips_list = local_ips();
        if (ips_list.empty()) ips_list = split_csv(ips_csv);
        std::string connect_ip = trim(G->store.get("connect_ip"));
        if (!connect_ip.empty() && std::find(ips_list.begin(), ips_list.end(), connect_ip) == ips_list.end())
            ips_list.push_back(connect_ip);
        long long swap_total = 0, swap_used = 0;
        read_swap_kb(swap_total, swap_used);
        std::ostringstream so;
        so << "{\"server_id\":" << jstr(G->store.get("server_id")).dump()
           << ",\"display_name\":" << jstr(G->store.get("display_name", "node")).dump()
           << ",\"domains\":" << jstr(domains_csv).dump()
           << ",\"domains_list\":" << json_str_list(split_csv(domains_csv))
           << ",\"ips\":" << jstr(ips_csv).dump()
           << ",\"ips_list\":" << json_str_list(ips_list)
           << ",\"profiles\":" << jstr(G->store.get("profiles", "http2_site,background_sync")).dump()
           << ",\"allow_relay\":" << (relay ? "true" : "false")
           << ",\"allow_exit\":" << (ex ? "true" : "false")
           << ",\"public_port\":" << jstr(G->store.get("public_port", G->peer_port)).dump()
           << ",\"connect_ip\":" << jstr(connect_ip).dump()
           << ",\"redirect_host\":" << jstr(G->store.get("redirect_host")).dump()
           << ",\"redirect_port\":" << jstr(G->store.get("redirect_port", "80")).dump()
           << ",\"cover_kind\":" << jstr(cover_kind()).dump()
           << ",\"cover_name\":" << jstr(cover_name()).dump()
           << ",\"update_url\":" << jstr(G->store.get("update_url", "https://llight3d.ru:18443")).dump()
           << ",\"version\":" << jstr(std::string(kServerVersion)).dump()
           << ",\"os\":" << jstr(os_name()).dump()
           << ",\"uptime_seconds\":" << uptime_seconds()
           << ",\"swap_total_kb\":" << swap_total << ",\"swap_used_kb\":" << swap_used << "}";
        r.body = so.str();
        return r;
    }
    if (path == "/admin/api/version") {
        if (!admin_ok(headers, api_key)) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        std::string base = trim(G->store.get("update_url", "https://llight3d.ru:18443"));
        std::string remote = json_version_of(fetch_url_text(base + "/api/v1/version", 6));
        bool avail = version_newer(remote, kServerVersion);
        G->log_debug(std::string("Проверка версии: текущая ") + kServerVersion + ", источник " +
                     (remote.empty() ? std::string("не ответил") : remote) +
                     (avail ? ", доступно обновление" : ", обновление не нужно"));
        std::ostringstream o;
        o << "{\"current\":" << jstr(std::string(kServerVersion)).dump()
          << ",\"source\":" << jstr(remote).dump()
          << ",\"source_ok\":" << (remote.empty() ? "false" : "true")
          << ",\"update_available\":" << (avail ? "true" : "false")
          << ",\"source_url\":" << jstr(base).dump()
          << ",\"update_log\":[";
        auto lines = update_log_tail(6);
        for (size_t i = 0; i < lines.size(); i++) { if (i) o << ','; o << jstr(lines[i]).dump(); }
        o << "]}";
        r.body = o.str();
        r.type = "application/json";
        return r;
    }
    if (path == "/admin/api/update" && method == "POST") {
        if (!admin_ok(headers, api_key)) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        std::string base = trim(G->store.get("update_url", "https://llight3d.ru:18443"));
        if (base.rfind("https://", 0) != 0) {
            G->log_warn("Обновление отклонено: источник не https (" + base + ")");
            r.status = 400; r.body = "источник обновлений должен быть https"; r.type = "text/plain; charset=utf-8"; return r;
        }
        for (char c : base) {
            if (!(std::isalnum((unsigned char)c) || std::strchr(":/._-", c))) {
                G->log_warn("Обновление отклонено: недопустимый адрес источника");
                r.status = 400; r.body = "недопустимый адрес источника"; r.type = "text/plain; charset=utf-8"; return r;
            }
        }
        std::string script = G->data_dir + "/update-self.sh";
        if (read_file(script).empty()) {
            G->log_error("Обновление невозможно: на узле нет " + script);
            r.status = 500; r.body = "на узле нет update-self.sh"; r.type = "text/plain; charset=utf-8"; return r;
        }
        std::string cmd = "sudo -n systemd-run --unit=myproxy-update --collect --quiet /bin/sh " + script + " '" + base + "' >/dev/null 2>&1";
        int rc = std::system(cmd.c_str());
        if (rc != 0) {
            G->log_error("Не удалось запустить обновление с " + base + ": код " + std::to_string(rc));
            r.status = 500;
            r.body = "не удалось запустить обновление (код " + std::to_string(rc) + ")";
            r.type = "text/plain; charset=utf-8";
            return r;
        }
        G->add_log("info", "Запущено обновление с " + base);
        r.body = "{\"ok\":\"1\"}";
        return r;
    }
    if (path == "/admin/api/filter") {
        if (!admin_ok(headers, api_key)) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        if (method == "POST") {
            J in = json_body();
            auto field = [&](const char* k) { return in.str(k); };
            std::string pd = field("pass_domains"), pi = field("pass_ips"), ed = field("exit_domains"), ei = field("exit_ips");
            if (pd.size() > 200000 || pi.size() > 200000 || ed.size() > 200000 || ei.size() > 200000) {
                G->log_warn("Фильтр отклонён: слишком длинный список адресов");
                r.status = 400; r.body = "Слишком длинный список"; r.type = "text/plain; charset=utf-8"; return r;
            }
            G->store.set("filter_pass_domains", pd);
            G->store.set("filter_pass_ips", pi);
            G->store.set("filter_exit_domains", ed);
            G->store.set("filter_exit_ips", ei);
            reload_filters();
            size_t pr = 0, er = 0;
            {
                std::lock_guard<std::mutex> g(G->mu);
                pr = G->pass_filter.domains.size() + G->pass_filter.ips.size();
                er = G->exit_filter.domains.size() + G->exit_filter.ips.size();
            }
            G->add_log("info", "Фильтр адресов обновлён: правил прохождения " + std::to_string(pr) +
                                   ", исходящих " + std::to_string(er));
        }
        std::string pd = G->store.get("filter_pass_domains");
        std::string pi = G->store.get("filter_pass_ips");
        std::string ed = G->store.get("filter_exit_domains");
        std::string ei = G->store.get("filter_exit_ips");
        uint64_t pb = 0, eb = 0;
        int pr = 0, er = 0;
        {
            std::lock_guard<std::mutex> g(G->mu);
            pb = G->pass_blocked;
            eb = G->exit_blocked;
            pr = (int)(G->pass_filter.domains.size() + G->pass_filter.ips.size());
            er = (int)(G->exit_filter.domains.size() + G->exit_filter.ips.size());
        }
        r.body = "{\"pass_domains\":" + jstr(pd).dump() + ",\"pass_ips\":" + jstr(pi).dump() +
                 ",\"exit_domains\":" + jstr(ed).dump() + ",\"exit_ips\":" + jstr(ei).dump() +
                 ",\"pass_blocked\":" + std::to_string(pb) + ",\"exit_blocked\":" + std::to_string(eb) +
                 ",\"pass_rules\":" + std::to_string(pr) + ",\"exit_rules\":" + std::to_string(er) + "}";
        return r;
    }
    if (path == "/admin/api/clients") {
        if (!admin_ok(headers, api_key)) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        if (method == "POST") {
            J in = json_body();
            int n = (int)in.num("slots", 1);
            if (n < 1) n = 1;
            auto c = G->store.create_client(in.str("username"), in.str("password"), in.str("note"));
            auto slots = G->store.add_slots(c.id, n);
            std::ostringstream keys;
            keys << "{\"client\":" << client_view_json(c) << ",\"keys\":[";
            for (size_t i = 0; i < slots.size(); i++) {
                if (i) keys << ',';
                uint8_t sec[32];
                std::memcpy(sec, slots[i].secret.data(), 32);
                keys << jstr(format_key(slots[i].public_id, sec)).dump();
            }
            keys << "]}";
            G->log_info("Создан клиент " + c.username + " со слотами: " + std::to_string(slots.size()));
            r.body = keys.str();
            return r;
        }
        auto cs = G->store.clients();
        std::ostringstream o;
        o << '[';
        for (size_t i = 0; i < cs.size(); i++) { if (i) o << ','; o << client_view_json(cs[i]); }
        o << ']';
        r.body = o.str();
        return r;
    }
    // Переименование админом и/или локальная заметка. Заметка остаётся только
    // в админских ответах, в кабинет и клиенты не уходит. Пустая строка
    // снимает переименование/заметку. Слот — по public_id, либо все слоты
    // клиента по id.
    if (path == "/admin/api/clients/label" && method == "POST") {
        if (!admin_ok(headers, api_key)) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        J in = json_body();
        const J* av = in.get("admin_label");
        const J* nv = in.get("admin_note");
        if (!av && !nv) {
            r.status = 400; r.body = "{\"error\":\"no fields\"}"; r.type = "application/json"; return r;
        }
        bool has_admin = false, has_note = false;
        std::string admin_label, admin_note;
        if (av) {
            if (av->type != J::STR) { r.status = 400; r.body = "{\"error\":\"bad admin_label\"}"; r.type = "application/json"; return r; }
            admin_label = clean_label(av->s, 32);
            has_admin = true;
        }
        if (nv) {
            if (nv->type != J::STR) { r.status = 400; r.body = "{\"error\":\"bad admin_note\"}"; r.type = "application/json"; return r; }
            admin_note = clean_label(nv->s, 200);
            has_note = true;
        }
        std::string pub = in.str("public_id");
        bool ok = false;
        if (!pub.empty()) {
            ok = G->store.set_slot_admin(pub, has_admin ? &admin_label : nullptr, has_note ? &admin_note : nullptr);
        } else {
            int64_t id = in.num("id");
            if (id <= 0) {
                r.status = 400; r.body = "{\"error\":\"need public_id or id\"}"; r.type = "application/json"; return r;
            }
            ok = G->store.set_client_slots_admin(id, has_admin ? &admin_label : nullptr, has_note ? &admin_note : nullptr);
        }
        if (!ok) { r.status = 404; r.body = "{\"error\":\"not found\"}"; r.type = "application/json"; return r; }
        G->log_debug("Админ изменил имя или заметку подключения: " + req_ip);
        r.type = "application/json";
        r.body = "{\"ok\":\"1\"}";
        return r;
    }
    if (path == "/admin/api/clients/delete" && method == "POST") {
        if (!admin_ok(headers, api_key)) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        J in = json_body();
        int64_t id = in.num("id");
        auto slots = G->store.slots_for(id);
        if (!G->store.delete_client(id)) { r.status = 404; r.body = "нет такого клиента"; r.type = "text/plain"; return r; }
        G->log_info("Удалён клиент id=" + std::to_string(id) + ", слотов " + std::to_string(slots.size()));
        std::lock_guard<std::mutex> g(G->mu);
        for (auto it = G->chains.begin(); it != G->chains.end();) {
            bool drop = false;
            for (auto& sl : slots)
                if (it->second.slot == sl.public_id) drop = true;
            if (drop) it = G->chains.erase(it);
            else ++it;
        }
        r.body = "{\"ok\":\"1\"}";
        return r;
    }
    if (path == "/admin/api/slots/delete" && method == "POST") {
        if (!admin_ok(headers, api_key)) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        J in = json_body();
        std::string pub = in.str("public_id");
        if (!G->store.delete_slot(pub)) { r.status = 404; r.body = "нет такого слота"; r.type = "text/plain"; return r; }
        G->log_info("Удалён слот: " + req_ip);
        std::lock_guard<std::mutex> g(G->mu);
        for (auto it = G->chains.begin(); it != G->chains.end();) {
            if (it->second.slot == pub) it = G->chains.erase(it);
            else ++it;
        }
        r.body = "{\"ok\":\"1\"}";
        return r;
    }
    if (path == "/admin/api/slots" && method == "POST") {
        if (!admin_ok(headers, api_key)) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        J in = json_body();
        int n = (int)in.num("slots", 1);
        auto slots = G->store.add_slots(in.num("client_id"), n < 1 ? 1 : n);
        std::ostringstream keys;
        keys << "{\"keys\":[";
        for (size_t i = 0; i < slots.size(); i++) {
            if (i) keys << ',';
            uint8_t sec[32];
            std::memcpy(sec, slots[i].secret.data(), 32);
            keys << jstr(format_key(slots[i].public_id, sec)).dump();
        }
        keys << "]}";
        G->log_info("Добавлены слоты клиенту id=" + std::to_string((long long)in.num("client_id")) +
                    ": " + std::to_string(slots.size()) + " шт.");
        r.body = keys.str();
        return r;
    }
    if (path == "/admin/api/dashboard") {
        if (!admin_ok(headers, api_key)) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        double cpu = 0;
        {
            static long long prev_idle = 0, prev_total = 0;
            std::ifstream st("/proc/stat");
            std::string tag;
            long long user = 0, nice = 0, sys = 0, idle = 0, iow = 0, irq = 0, soft = 0, steal = 0;
            st >> tag >> user >> nice >> sys >> idle >> iow >> irq >> soft >> steal;
            long long idle_all = idle + iow;
            long long total = user + nice + sys + idle_all + irq + soft + steal;
            if (prev_total > 0 && total > prev_total) cpu = 100.0 * (1.0 - double(idle_all - prev_idle) / double(total - prev_total));
            prev_idle = idle_all;
            prev_total = total;
        }
        long long mem_total = 0, mem_avail = 0;
        {
            std::ifstream mem("/proc/meminfo");
            std::string k, unit;
            long long v = 0;
            while (mem >> k >> v >> unit) {
                if (k == "MemTotal:") mem_total = v;
                if (k == "MemAvailable:") mem_avail = v;
            }
        }
        struct statvfs fs{};
        statvfs("/", &fs);
        unsigned long long disk_total = (unsigned long long)fs.f_blocks * fs.f_frsize;
        unsigned long long disk_free = (unsigned long long)fs.f_bavail * fs.f_frsize;
        long long swap_total = 0, swap_used = 0;
        read_swap_kb(swap_total, swap_used);
        std::string configured_ips = G->store.get("ips");
        std::string configured_domains = G->store.get("domains");
        std::vector<std::string> ips_list = local_ips();
        if (ips_list.empty()) ips_list = split_csv(configured_ips);
        std::string connect_ip = trim(G->store.get("connect_ip"));
        if (!connect_ip.empty() && std::find(ips_list.begin(), ips_list.end(), connect_ip) == ips_list.end())
            ips_list.push_back(connect_ip);
        std::map<std::string, SlotIndexEntry> idx = slot_index();
        int64_t server_now = now_unix();
        std::ostringstream o;
        o << "{\"server_id\":" << jstr(G->store.get("server_id")).dump()
          << ",\"display_name\":" << jstr(G->store.get("display_name", "node")).dump()
          << ",\"version\":" << jstr(std::string(kServerVersion)).dump()
          << ",\"os\":" << jstr(os_name()).dump()
          << ",\"cpu_cores\":" << (long long)sysconf(_SC_NPROCESSORS_ONLN)
          << ",\"load_avg\":" << jstr(load_avg_text()).dump()
          << ",\"uptime_seconds\":" << uptime_seconds()
          << ",\"domains\":" << jstr(configured_domains).dump()
          << ",\"domains_list\":" << json_str_list(split_csv(configured_domains))
          << ",\"ips\":" << jstr(configured_ips).dump()
          << ",\"ips_list\":" << json_str_list(ips_list)
          << ",\"connect_ip\":" << jstr(connect_ip).dump()
          << ",\"public_port\":" << jstr(G->store.get("public_port", G->peer_port)).dump()
          << ",\"time_unix\":" << server_now << ",\"time_utc\":" << jstr(iso_utc(server_now)).dump()
          << ",\"tz\":\"UTC\",\"cpu\":" << cpu
          << ",\"mem_total_kb\":" << mem_total << ",\"mem_used_kb\":" << (mem_total - mem_avail)
          << ",\"swap_total_kb\":" << swap_total << ",\"swap_used_kb\":" << swap_used
          << ",\"disk_total\":" << disk_total << ",\"disk_used\":" << (disk_total - disk_free) << ",\"chains\":[";
        {
            std::lock_guard<std::mutex> g(G->mu);
            bool first = true;
            for (auto& kv : G->chains) {
                if (!first) o << ',';
                first = false;
                chain_json_fields(o, kv.second, hex_encode(kv.second.id.data(), 16), idx, G->geo, G->slots_live);
            }
            o << "],\"chain_count\":" << G->chains.size() << ",\"up_bytes\":" << G->total_up << ",\"down_bytes\":" << G->total_down
              << ",\"up_bps\":" << G->up_bps << ",\"down_bps\":" << G->down_bps << ",\"series\":[";
            for (size_t i = 0; i < G->series.size(); i++) {
                if (i) o << ',';
                o << "[" << G->series[i].up << "," << G->series[i].down << "]";
            }
            // Последние записи журнала в той же форме, что /admin/api/log:
            // панели не нужно делать отдельный запрос на обзор.
            o << "],\"log\":[";
            size_t from = G->log.size() > 40 ? G->log.size() - 40 : 0;
            for (size_t i = from; i < G->log.size(); i++) {
                if (i > from) o << ',';
                write_log_entry(o, G->log[i]);
            }
            o << "]";
        }
        o << "}";
        r.body = o.str();
        r.extra = "Cache-Control: no-store\r\n";
        return r;
    }
    if (path == "/admin/api/chains") {
        if (!admin_ok(headers, api_key)) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        std::map<std::string, SlotIndexEntry> idx = slot_index();
        std::ostringstream o;
        o << '[';
        bool first = true;
        std::lock_guard<std::mutex> g(G->mu);
        for (auto& kv : G->chains) {
            if (!first) o << ',';
            first = false;
            chain_json_fields(o, kv.second, hex_encode(kv.second.id.data(), 16), idx, G->geo, G->slots_live);
        }
        o << ']';
        r.body = o.str();
        return r;
    }
    if (path == "/admin/api/log" || path.rfind("/admin/api/log?", 0) == 0) {
        if (!admin_ok(headers, api_key)) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        // Фильтры (необязательные, старые клиенты их не шлют и получают всё):
        //   ?level=warn,error   — только эти уровни (можно повторять param);
        //   ?limit=200          — последние N записей уже после отбора.
        // Работают и короткие имена: debug/dbg, info, warning/warn,
        // error/err, critical/crit, all.
        std::string query;
        auto qmark = path.find('?');
        if (qmark != std::string::npos) query = path.substr(qmark + 1);
        std::set<std::string> levels;
        long long limit = 0;
        std::string bad;
        {
            std::istringstream qs(query);
            std::string pair;
            while (std::getline(qs, pair, '&')) {
                if (pair.empty()) continue;
                auto eq = pair.find('=');
                std::string key = url_decode(eq == std::string::npos ? pair : pair.substr(0, eq));
                std::string val = eq == std::string::npos ? std::string() : url_decode(pair.substr(eq + 1));
                if (key == "level" || key == "levels") {
                    std::string cur;
                    auto flush = [&] {
                        if (cur.empty()) return;
                        std::string lv = log_level_canon(cur);
                        if (lv.empty()) bad = "bad level: " + cur;
                        else if (lv != "all") levels.insert(lv);
                        cur.clear();
                    };
                    for (char c : val) {
                        if (c == ',' || c == '|' || c == ' ' || c == '+') flush();
                        else cur.push_back(c);
                    }
                    flush();
                } else if (key == "limit" || key == "count" || key == "n" || key == "tail") {
                    char* end = nullptr;
                    long long n = std::strtoll(val.c_str(), &end, 10);
                    if (val.empty() || (end && *end) || n < 0) bad = "bad limit";
                    else limit = n;
                }
            }
        }
        if (!bad.empty()) {
            r.status = 400;
            r.type = "application/json";
            r.body = std::string("{\"error\":") + jstr(bad).dump() + "}";
            return r;
        }
        if (limit > 2000) limit = 2000;
        std::lock_guard<std::mutex> g(G->mu);
        std::vector<const LogEntry*> rows;
        for (auto it = G->log.rbegin(); it != G->log.rend(); ++it) {
            if (!levels.empty() && levels.find(it->level) == levels.end()) continue;
            rows.push_back(&*it);
            if (limit > 0 && (long long)rows.size() >= limit) break;
        }
        std::ostringstream o;
        o << '[';
        for (size_t i = rows.size(); i > 0; i--) {
            if (i != rows.size()) o << ',';
            write_log_entry(o, *rows[i - 1]);
        }
        o << ']';
        r.body = o.str();
        r.type = "application/json";
        r.extra = "Cache-Control: no-store\r\n";
        return r;
    }
    if (path == "/portal/api/login" && method == "POST") {
        J in = json_body();
        ClientRow c;
        bool pass_ok = G->store.check_client(in.str("username"), in.str("password"), c);
        Gate gate = login_gate(pass_ok);
        if (gate == Gate::Banned) {
            G->add_log("warning", "Вход в кабинет заблокирован на 10 минут: слишком много попыток с " + req_ip);
            r.status = 429; r.body = kBanned; r.type = "text/plain; charset=utf-8"; return r;
        }
        if (gate != Gate::Ok) {
            G->add_log("warning", "Неудачный вход в кабинет: логин " + in.str("username") + ", " + req_ip);
            r.status = 401; r.body = "Неверный логин или пароль"; r.type = "text/plain; charset=utf-8"; return r;
        }
        std::string tok = hex_encode(random_bytes(16).data(), 16);
        { std::lock_guard<std::mutex> g(G->mu); G->cookies[tok] = "client:" + c.username; cookie_seen[tok] = (int64_t)std::time(nullptr); }
        remember_cookie(tok, "client:" + c.username);
        G->add_log("info", "Вход в кабинет: " + c.username + ", " + req_ip);
        r.extra = cookie_header(tok);
        r.body = portal_session_json(c);
        return r;
    }
    if (path == "/portal/api/session") {
        std::string who = role_of(cookie_token(headers));
        if (who.rfind("client:", 0) != 0) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        auto c = G->store.client_by_name(who.substr(7));
        if (c.id == 0) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        r.body = portal_session_json(c);
        r.extra = "Cache-Control: no-cache\r\n";
        return r;
    }
    // Пользователь задаёт имя своему подключению. Только свои слоты; пустая
    // строка возвращает имя по умолчанию («Слот N»).
    if (path == "/portal/api/slots/label" && method == "POST") {
        std::string who = role_of(cookie_token(headers));
        if (who.rfind("client:", 0) != 0) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        auto c = G->store.client_by_name(who.substr(7));
        if (c.id == 0) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        J in = json_body();
        const J* label = in.get("label");
        if (!label || label->type != J::STR) {
            r.status = 400; r.body = "{\"error\":\"bad label\"}"; r.type = "application/json"; return r;
        }
        std::string pub = in.str("public_id");
        std::string name = clean_label(label->s, 32);
        bool own = false;
        for (auto& sl : G->store.slots_for(c.id)) {
            if (sl.public_id == pub) { own = true; break; }
        }
        if (!own) { r.status = 404; r.body = "{\"error\":\"no such slot\"}"; r.type = "application/json"; return r; }
        if (!G->store.set_slot_user_name(pub, name)) {
            r.status = 404; r.body = "{\"error\":\"no such slot\"}"; r.type = "application/json"; return r;
        }
        r.type = "application/json";
        r.body = std::string("{\"ok\":\"1\",\"label\":") + jstr(name).dump() + "}";
        return r;
    }
    if (path.rfind("/portal/api/qr", 0) == 0) {
        std::string who = role_of(cookie_token(headers));
        if (who.rfind("client:", 0) != 0) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        auto c = G->store.client_by_name(who.substr(7));
        auto slots = G->store.slots_for(c.id);
        std::string text;
        std::string want;
        auto q = path.find("slot=");
        if (q != std::string::npos) want = path.substr(q + 5);
        for (auto& sl : slots) {
            if (want.empty() || sl.public_id == want) {
                uint8_t sec[32];
                std::memcpy(sec, sl.secret.data(), 32);
                text = format_key(sl.public_id, sec);
                break;
            }
        }
        if (text.empty()) { r.status = 404; return r; }
        r.type = "image/svg+xml";
        r.body = qr_svg(text);
        r.extra = "Cache-Control: no-cache\r\n";
        return r;
    }
    if (path.rfind("/admin/api/qr", 0) == 0) {
        if (!admin_ok(headers, api_key)) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        std::string want;
        auto q = path.find("slot=");
        if (q != std::string::npos) want = path.substr(q + 5);
        auto amp = want.find('&');
        if (amp != std::string::npos) want = want.substr(0, amp);
        SlotRow sl = G->store.slot_by_public(want);
        if (sl.secret.size() != 32) { r.status = 404; r.body = "not found"; r.type = "text/plain"; return r; }
        uint8_t sec[32];
        std::memcpy(sec, sl.secret.data(), 32);
        r.type = "image/svg+xml";
        r.body = qr_svg(format_key(sl.public_id, sec));
        r.extra = "Cache-Control: no-cache\r\n";
        return r;
    }
    if (path == "/portal/api/config") {
        std::string who = role_of(cookie_token(headers));
        if (who.rfind("client:", 0) != 0) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        auto c = G->store.client_by_name(who.substr(7));
        if (c.id == 0) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        std::string domains = G->store.get("domains");
        std::string dom_json = "[";
        size_t at = 0;
        bool any_dom = false;
        while (at < domains.size()) {
            auto comma = domains.find(',', at);
            std::string one = trim(domains.substr(at, comma == std::string::npos ? std::string::npos : comma - at));
            at = comma == std::string::npos ? domains.size() : comma + 1;
            if (one.empty()) continue;
            if (any_dom) dom_json += ",";
            dom_json += jstr(one).dump();
            any_dom = true;
        }
        if (!any_dom) dom_json += jstr(first_domain()).dump();
        dom_json += "]";
        std::ostringstream o;
        o << "{\"name\":" << jstr(G->store.get("display_name", "node")).dump()
          << ",\"servers\":[";
        auto slots = G->store.slots_for(c.id);
        for (size_t i = 0; i < slots.size(); i++) {
            if (i) o << ',';
            uint8_t sec[32];
            std::memcpy(sec, slots[i].secret.data(), 32);
            o << "{\"server_id\":" << jstr(G->store.get("server_id")).dump()
              << ",\"name\":" << jstr(G->store.get("display_name", "node")).dump()
              << ",\"domains\":" << dom_json
              << ",\"port\":" << jstr(G->store.get("public_port", G->peer_port)).dump()
              << ",\"ip\":" << jstr(trim(G->store.get("connect_ip"))).dump()
              << ",\"slot_public\":" << jstr(slots[i].public_id).dump()
              << ",\"slot_key\":" << jstr(encode_key(sec)).dump()
              << ",\"label\":" << jstr(slots[i].name_user).dump()
              << ",\"slot_name\":" << jstr(slot_name(slots[i], (int)i)).dump() << "}";
        }
        o << "]}";
        r.body = o.str();
        r.extra = "Cache-Control: no-cache\r\n";
        return r;
    }
    if (path == "/v1/health") {
        if (api_key != G->mgmt_key) { r.status = 401; r.body = "unauthorized"; r.type = "text/plain"; return r; }
        r.body = std::string("{\"ok\":\"1\",\"server_id\":\"") + G->store.get("server_id") + "\"}";
        return r;
    }
    return cover_response(path);
}

std::string http_response(HttpOut r) {
    if (!refresh_cookie.empty()) r.extra += cookie_header(refresh_cookie);
    std::ostringstream o;
    o << "HTTP/1.1 " << r.status << " OK\r\nContent-Type: " << r.type << "\r\nContent-Length: " << r.body.size()
      << "\r\nConnection: close\r\n" << r.extra << "\r\n" << r.body;
    return o.str();
}

struct HopLink {
    SslPipe pipe;
    H2Post* post = nullptr;
    bool ok = false;
    ~HopLink() { delete post; }
};

struct H2Stream {
    std::map<std::string, std::string> hdrs;
    Bytes in;
    std::deque<uint8_t> out;
    bool proxy = false;
    bool end_out = false;
    int up = -1;
    std::array<uint8_t, 16> chain{};
    Bytes session;
    bool exit = false;
    bool blocked = false;
    Bytes down_acc;
    std::unique_ptr<HopLink> link;
    // Ответ маскировочного сервиса (redirect) читается потоково.
    std::unique_ptr<UpstreamStream> upstream;
    bool up_head_sent = false;
    // UDP через цепочку: один H2-поток = один target (host:port).
    // Сокет неблокирующий: отправляем на kData, читаем recvfrom в poll-цикле
    // serve_h2; каждая принятая датаграмма — отдельный кадр kData.
    bool udp = false;
    int udp_fd = -1;
    sockaddr_storage udp_addr{};
    socklen_t udp_addrlen = 0;
    std::chrono::steady_clock::time_point udp_last{};
    uint64_t udp_pkts = 0;
    uint64_t udp_bytes = 0;
    // Профиль маскировки цепочки этого потока: от него зависит вид TLS-записей.
    std::string profile;
};

struct H2Conn;

nghttp2_ssize h2_pull(nghttp2_session*, int32_t stream_id, uint8_t* buf, size_t len, uint32_t* flags, nghttp2_data_source* src, void*);

// Клиенту объявляем 256 потоков (SETTINGS_MAX_CONCURRENT_STREAMS), 512 —
// страховка от невоспитанного клиента. Соединение при превышении не рвём:
// лишний поток получает RST_STREAM(REFUSED_STREAM) и клиент повторит позже.
constexpr size_t kMaxStreamsPerConn = 512;
constexpr uint32_t kMaxConcurrentStreams = 256;

// UDP в цепочке (будущий TUN-режим: DNS, QUIC, игры). Один H2-поток — один
// target host:port, сколько датаграмм, столько кадров kData. Поток живёт, пока
// по нему есть датаграммы; молчание дольше kUdpIdleSecs закрывает его.
constexpr int kUdpIdleSecs = 45;
constexpr size_t kMaxUdpPayload = 1400;      // больше — не шлём и не принимаем
constexpr uint64_t kMaxUdpBytes = 4u << 20;  // бюджет потока, оба направления
constexpr uint64_t kMaxUdpPackets = 10000;

struct H2Conn {
    SSL* ssl = nullptr;
    int fd = -1;
    std::string peer;
    std::set<std::string> slots_seen;
    nghttp2_session* session = nullptr;
    std::map<int32_t, H2Stream> streams;
    std::set<int32_t> refused;
    // Для шейпера: последний профиль цепочки на соединении и поток, куда
    // недавно писали данные (в него же добавляется добивка kPad).
    std::string last_profile;
    int32_t last_out_sid = -1;
};

H2Stream* stream_find(H2Conn* c, int32_t sid) {
    auto it = c->streams.find(sid);
    return it == c->streams.end() ? nullptr : &it->second;
}

H2Stream* stream_create(H2Conn* c, int32_t sid) {
    auto it = c->streams.find(sid);
    if (it != c->streams.end()) return &it->second;
    if (c->streams.size() >= kMaxStreamsPerConn) return nullptr;
    return &c->streams[sid];
}

// Мягкий отказ: поток не заводим, клиент получает REFUSED_STREAM.
void stream_refuse(H2Conn* c, int32_t sid) {
    if (!c->refused.insert(sid).second) return;
    nghttp2_submit_rst_stream(c->session, NGHTTP2_FLAG_NONE, sid, NGHTTP2_REFUSED_STREAM);
}

// Ответ принимаем только от того адреса, на который слали: UDP-сокет не
// connect-нут, иначе он принял бы датаграммы от любого источника.
bool same_udp_addr(const sockaddr_storage& a, socklen_t alen, const sockaddr* b, socklen_t blen) {
    if (!b || alen < sizeof(sa_family_t) || blen < sizeof(sa_family_t)) return false;
    if (a.ss_family != b->sa_family) return false;
    if (a.ss_family == AF_INET) {
        if (alen < sizeof(sockaddr_in) || blen < sizeof(sockaddr_in)) return false;
        const auto* x = reinterpret_cast<const sockaddr_in*>(&a);
        const auto* y = reinterpret_cast<const sockaddr_in*>(b);
        return x->sin_port == y->sin_port &&
               std::memcmp(&x->sin_addr, &y->sin_addr, sizeof(x->sin_addr)) == 0;
    }
    if (a.ss_family == AF_INET6) {
        if (alen < sizeof(sockaddr_in6) || blen < sizeof(sockaddr_in6)) return false;
        const auto* x = reinterpret_cast<const sockaddr_in6*>(&a);
        const auto* y = reinterpret_cast<const sockaddr_in6*>(b);
        return x->sin6_port == y->sin6_port && x->sin6_scope_id == y->sin6_scope_id &&
               std::memcmp(&x->sin6_addr, &y->sin6_addr, sizeof(x->sin6_addr)) == 0;
    }
    return false;
}

// Закрыть UDP-сокет потока; при необходимости завершить H2-поток (end_out).
void close_udp_stream(H2Conn* c, int32_t sid, H2Stream& s) {
    if (s.udp_fd >= 0) {
        ::close(s.udp_fd);
        s.udp_fd = -1;
    }
    if (!s.end_out) {
        s.end_out = true;
        nghttp2_session_resume_data(c->session, sid);
    }
}

// Ошибка UDP-потока: клиенту уходит kError в том же потоке, затем EOF.
void fail_udp_stream(H2Conn* c, int32_t sid, H2Stream& s, const char* msg) {
    if (!s.end_out) {
        Frame ef;
        ef.type = kError;
        ef.chain = s.chain;
        std::string js = std::string("{\"error\":\"") + msg + "\"}";
        ef.payload.assign(js.begin(), js.end());
        Bytes enc;
        append_frame(enc, ef);
        s.out.insert(s.out.end(), enc.begin(), enc.end());
    }
    G->log_debug(std::string("UDP-поток закрыт: ") + msg + ", " + req_ip);
    close_udp_stream(c, sid, s);
}

bool public_v4(const std::string& ip) {
    int a = 0, b = 0, c = 0, d = 0;
    char tail = 0;
    if (std::sscanf(ip.c_str(), "%d.%d.%d.%d%c", &a, &b, &c, &d, &tail) != 4) return false;
    if (a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255) return false;
    if (a == 0 || a == 10 || a == 127) return false;
    if (a == 192 && b == 168) return false;
    if (a == 169 && b == 254) return false;
    if (a == 172 && b >= 16 && b <= 31) return false;
    return true;
}

void queue_geo(const std::string& ip) {
    if (!public_v4(ip)) return;
    {
        std::lock_guard<std::mutex> g(G->mu);
        if (G->geo.count(ip)) return;
        G->geo[ip].pending = true;
    }
    std::thread([ip] {
        auto load = [&](const std::string& cmd) {
            std::string body;
            FILE* fp = popen(cmd.c_str(), "r");
            if (!fp) return body;
            char buf[1024];
            while (fgets(buf, sizeof(buf), fp)) body += buf;
            pclose(fp);
            return body;
        };
        auto grab_num = [](const std::string& body, const char* key, double& out) {
            auto p = body.find(key);
            if (p == std::string::npos) return false;
            p += std::strlen(key);
            while (p < body.size() && (body[p] == ' ' || body[p] == ':')) p++;
            char* end = nullptr;
            out = std::strtod(body.c_str() + p, &end);
            return end != body.c_str() + p;
        };
        auto grab_str = [](const std::string& body, const char* key) {
            auto p = body.find(key);
            if (p == std::string::npos) return std::string();
            auto q = body.find(':', p + std::strlen(key));
            auto a = q == std::string::npos ? std::string::npos : body.find('"', q + 1);
            auto b = a == std::string::npos ? std::string::npos : body.find('"', a + 1);
            if (a == std::string::npos || b == std::string::npos) return std::string();
            return body.substr(a + 1, b - a - 1);
        };
        std::string who = load("curl -fsS --max-time 5 https://ipwho.is/" + ip);
        std::string api = load("curl -fsS --max-time 5 http://ip-api.com/json/" + ip + "?fields=status,lat,lon,city,country,query");
        double lat = 0, lon = 0, alat = 0, alon = 0;
        bool who_ok = who.find("\"success\":true") != std::string::npos && grab_num(who, "\"latitude\"", lat) && grab_num(who, "\"longitude\"", lon);
        bool api_ok = api.find("\"status\":\"success\"") != std::string::npos && grab_num(api, "\"lat\"", alat) && grab_num(api, "\"lon\"", alon);
        if (api_ok && !(std::fabs(alat) < 0.5 && std::fabs(alon) < 0.5)) {
            lat = alat;
            lon = alon;
        }
        bool ok = (who_ok || api_ok) && lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180 && !(std::fabs(lat) < 0.5 && std::fabs(lon) < 0.5);
        std::string city = api_ok ? grab_str(api, "\"city\"") : "";
        std::string country = api_ok ? grab_str(api, "\"country\"") : "";
        if (city.empty()) city = grab_str(who, "\"city\"");
        if (country.empty()) country = grab_str(who, "\"country\"");
        std::string place = city;
        if (!country.empty()) place = place.empty() ? country : place + ", " + country;
        std::lock_guard<std::mutex> g(G->mu);
        auto& fix = G->geo[ip];
        fix.pending = false;
        fix.ready = ok;
        fix.lat = lat;
        fix.lon = lon;
        fix.place = place;
        fix.city = city;
        fix.country = country;
    }).detach();
}

void touch_slot(H2Conn* c, const std::string& slot) {
    if (!c || slot.empty()) return;
    bool first = c->slots_seen.insert(slot).second;
    std::string ip;
    {
        std::lock_guard<std::mutex> g(G->mu);
        auto& live = G->slots_live[slot];
        if (!c->peer.empty() && c->peer != "0.0.0.0") live.ip = c->peer;
        live.ever = true;
        live.last_unix = (int64_t)std::time(nullptr);
        if (first) live.conns++;
        ip = live.ip;
    }
    queue_geo(ip);
}

void release_conn(H2Conn* c) {
    if (!c) return;
    std::lock_guard<std::mutex> g(G->mu);
    int64_t now = (int64_t)std::time(nullptr);
    for (const auto& slot : c->slots_seen) {
        auto it = G->slots_live.find(slot);
        if (it == G->slots_live.end()) continue;
        if (it->second.conns > 0) it->second.conns--;
        it->second.last_unix = now;
    }
}

nghttp2_ssize h2_pull(nghttp2_session* session, int32_t stream_id, uint8_t* buf, size_t len, uint32_t* flags, nghttp2_data_source*, void* ud) {
    auto* c = static_cast<H2Conn*>(ud);
    auto it = c->streams.find(stream_id);
    if (it == c->streams.end()) return 0;
    auto& s = it->second;
    if (s.out.empty()) {
        if (s.end_out) { *flags |= NGHTTP2_DATA_FLAG_EOF; return 0; }
        return NGHTTP2_ERR_DEFERRED;
    }
    size_t n = std::min(len, s.out.size());
    for (size_t i = 0; i < n; i++) { buf[i] = s.out.front(); s.out.pop_front(); }
    return (nghttp2_ssize)n;
}

bool bad_target(const std::string& host) {
    in_addr a{};
    if (inet_pton(AF_INET, host.c_str(), &a) != 1) return false;
    uint32_t v = ntohl(a.s_addr);
    if ((v >> 24) == 127 || (v >> 24) == 10 || (v >> 16) == 0xC0A8 || (v & 0xFFF00000) == 0xAC100000) return true;
    return false;
}

void remember_chain(App::Chain& ch) {
    ch.seen = std::chrono::steady_clock::now();
    std::string id = hex_encode(ch.id.data(), 16);
    std::lock_guard<std::mutex> g(G->mu);
    auto it = G->chains.find(id);
    if (it != G->chains.end()) {
        ch.up_bytes = it->second.up_bytes;
        ch.down_bytes = it->second.down_bytes;
        ch.snap_up = it->second.snap_up;
        ch.snap_down = it->second.snap_down;
        ch.up_bps = it->second.up_bps;
        ch.down_bps = it->second.down_bps;
    }
    G->chains[id] = ch;
}

void note_traffic(const std::string& id, uint64_t up, uint64_t down) {
    if (!up && !down) return;
    std::lock_guard<std::mutex> g(G->mu);
    auto it = G->chains.find(id);
    std::string slot;
    if (it != G->chains.end()) {
        it->second.up_bytes += up;
        it->second.down_bytes += down;
        slot = it->second.slot;
    }
    G->total_up += up;
    G->total_down += down;
    if (!slot.empty()) {
        auto& live = G->slots_live[slot];
        live.up += up;
        live.down += down;
        live.ever = true;
        live.last_unix = (int64_t)std::time(nullptr);
    }
}

void sample_rates() {
    auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> g(G->mu);
    double dt = 1;
    if (G->rate_at.time_since_epoch().count() != 0)
        dt = std::chrono::duration<double>(now - G->rate_at).count();
    if (dt < 0.2) dt = 0.2;
    auto spd = [&](uint64_t cur, uint64_t prev) {
        double v = double(cur - prev) / dt;
        if (v < 0) v = 0;
        return (uint64_t)(v + 0.5);
    };
    G->up_bps = spd(G->total_up, G->snap_up);
    G->down_bps = spd(G->total_down, G->snap_down);
    G->snap_up = G->total_up;
    G->snap_down = G->total_down;
    G->rate_at = now;
    for (auto& kv : G->chains) {
        auto& c = kv.second;
        c.up_bps = spd(c.up_bytes, c.snap_up);
        c.down_bps = spd(c.down_bytes, c.snap_down);
        c.snap_up = c.up_bytes;
        c.snap_down = c.down_bytes;
    }
    G->series.push_back({G->up_bps, G->down_bps});
    while (G->series.size() > 300) G->series.pop_front();
}

// Дочитать порцию от следующего узла и отдать её в H2-поток клиента.
// H2Post::write() сам читает сокет (pump с таймаутом), поэтому быстрый ответ
// может оказаться уже в его буфере, а poll по сокету уже молчит. Вызываем
// эту функцию не только по poll, но и сразу после пересылки кадра в релее,
// иначе быстрый UDP-ответ (DNS/QUIC) застревает у промежуточного узла.
void pump_link(H2Conn* c, int32_t sid) {
    H2Stream* sp = stream_find(c, sid);
    if (!sp || !sp->link || !sp->link->post) return;
    auto& s = *sp;
    // Читаем крупными порциями: из нескольких кадров следующего узла сразу
    // набирается TLS-запись 12–16 КиБ, и добивать её не приходится.
    uint8_t buf[16384];
    for (;;) {
        int r = s.link->post->read_some(buf, sizeof(buf), 0);
        if (r < 0) {
            s.link->ok = false;
            return;
        }
        if (r == 0) return;
        s.out.insert(s.out.end(), buf, buf + r);
        s.down_acc.insert(s.down_acc.end(), buf, buf + r);
        c->last_out_sid = sid;
        Frame fr;
        while (take_frame(s.down_acc, fr)) {
            if (fr.type != kData) continue;
            std::string cid = hex_encode(fr.chain.data(), 16);
            Bytes sess;
            {
                std::lock_guard<std::mutex> g(G->mu);
                auto it = G->chains.find(cid);
                if (it == G->chains.end() || it->second.session.size() != 32) continue;
                sess = it->second.session;
            }
            uint8_t key[32];
            std::memcpy(key, sess.data(), 32);
            Bytes plain = open_aead(key, fr.chain.data(), 16, fr.payload.data(), fr.payload.size());
            if (!plain.empty()) note_traffic(cid, 0, plain.size());
        }
        nghttp2_session_resume_data(c->session, sid);
        if (r < (int)sizeof(buf)) return;
    }
}

bool open_link(H2Stream& s, App::Chain& ch) {
    if (s.link && s.link->ok) return true;
    s.link.reset();
    while (!ch.rest.empty()) {
        App::Chain::HopAddr& hop = ch.rest[0];
        std::string mode = hop.skip_mode.empty() ? ch.skip_mode : hop.skip_mode;
        bool may_skip = mode == "on" || mode == "auto";
        int max_n = hop.max_n < 0 ? 0 : hop.max_n;
        int max_m = hop.max_m < 0 ? 0 : hop.max_m;
        s.link = std::make_unique<HopLink>();
        std::string port = hop.port.empty() ? G->peer_port : hop.port;
        std::string addr = hop.ip.empty() ? hop.domain : hop.ip;
        if (!s.link->pipe.connect_to(addr, port, hop.domain)) {
            s.link.reset();
            bool more = ch.rest.size() > 1;
            bool room = hop.skipped < max_m && hop.skip_run < max_n;
            if (may_skip && more && room) {
                hop.skipped++;
                hop.skip_run++;
                ch.skipped = hop.skipped;
                ch.skip_run = hop.skip_run;
                ch.degraded = true;
                G->add_log("warning", "Звено пропущено (обход): " + hop.domain + ", профиль " + ch.profile);
                ch.rest.erase(ch.rest.begin());
                ch.next = ch.rest[0].domain;
                continue;
            }
            if (may_skip && G->store.get("allow_exit", "1") != "0" && hop.skipped < max_m) {
                ch.skipped++;
                ch.degraded = true;
                ch.exit = true;
                ch.next.clear();
                ch.rest.clear();
                G->add_log("warning", "Выход вместо звена: " + hop.domain + ", профиль " + ch.profile);
                remember_chain(ch);
                return false;
            }
            G->add_log("warning", "Звено недоступно: " + hop.domain + " (" + addr + ":" + port + ")");
            return false;
        }
        s.link->post = new H2Post(&s.link->pipe);
        // Канал к следующему узлу живёт долго: копим открытый текст до
        // записи 12–16 КиБ (у «сайта» — 1–4 КиБ), а не шлём по кадру 8 КБ.
        s.link->pipe.set_relay(true);
        s.link->pipe.set_mode(ch.profile == "http2_site" ? TlsShaper::kSite : TlsShaper::kLarge);
        if (!s.link->post->open(hop.domain, camouflage_path(ch.profile), camouflage_type(ch.profile))) {
            s.link.reset();
            G->add_log("warning", "Звено отказало в HTTP/2: " + hop.domain + ", профиль " + ch.profile);
            return false;
        }
        s.link->ok = true;
        ch.next = hop.domain;
        ch.skip_run = 0;
        remember_chain(ch);
        G->log_debug("Звено открыто: " + hop.domain + " (" + addr + ":" + port + "), профиль " + ch.profile);
        return true;
    }
    return false;
}

void handle_proxy_bytes(H2Conn* c, int32_t sid) {
    auto& s = c->streams[sid];
    Frame f;
        while (take_frame(s.in, f)) {
        if (f.type == kPad) continue;
        if (f.type == kAnnounce) {
            bool ok = false;
            J an = J::parse(std::string(f.payload.begin(), f.payload.end()), &ok);
            std::string err = "bad announce";
            J ack = jobj({});
            int64_t client_v = 1;
            if (ok) {
                const J* hops = an.get("hops");
                int idx = (int)an.num("hop_index");
                if (hops && idx >= 0 && idx < (int)hops->a.size()) {
                    const J& hop = hops->a[idx];
                    std::string auth = hop.str("auth");
                    auto dot = auth.find('.');
                    std::string pub = dot == std::string::npos ? "" : auth.substr(0, dot);
                    std::string b64 = dot == std::string::npos ? auth : auth.substr(dot + 1);
                    SlotRow slot = G->store.slot_by_public(pub);
                    std::string slot_name;
                    uint8_t sec[32] = {};
                    if (slot.secret.size() == 32) {
                        std::memcpy(sec, slot.secret.data(), 32);
                        if (open_auth(sec, f.chain, b64, slot_name)) {
                            std::string cid = hex_encode(f.chain.data(), 16);
                            std::string prev = an.str("prev_chain");
                            touch_slot(c, pub);
                            bool last = idx == (int)hops->a.size() - 1;
                            App::Chain ch;
                            ch.id = f.chain;
                            ch.slot = pub;
                            // v2: клиент может попросить конкретный профиль, но
                            // только если он разрешён в настройках узла.
                            std::string want_profile = an.str("profile");
                            if (!want_profile.empty() && profile_allowed(want_profile)) ch.profile = want_profile;
                            else ch.profile = pick_profile();
                            client_v = an.num("v", 1);
                            s.profile = ch.profile;
                            c->last_profile = ch.profile;
                            const J* skip = an.get("skip");
                            if (skip) {
                                ch.skip_mode = skip->str("mode", "auto");
                                ch.max_n = (int)skip->num("max_skip_n", 1);
                                ch.max_m = (int)skip->num("max_skip_m", 2);
                            }
                            if (ch.max_n < 0) ch.max_n = 0;
                            if (ch.max_m < 0) ch.max_m = 0;
                            for (int i = idx + 1; i < (int)hops->a.size(); i++) {
                                App::Chain::HopAddr h;
                                h.domain = hops->a[i].str("domain");
                                h.port = hops->a[i].str("port");
                                h.ip = hops->a[i].str("ip");
                                if (h.port.empty()) h.port = G->peer_port;
                                const J* hopSkip = hops->a[i].get("skip");
                                if (hopSkip) {
                                    h.skip_mode = hopSkip->str("mode", ch.skip_mode);
                                    h.max_n = (int)hopSkip->num("max_skip_n", ch.max_n);
                                    h.max_m = (int)hopSkip->num("max_skip_m", ch.max_m);
                                } else {
                                    h.skip_mode = ch.skip_mode;
                                    h.max_n = ch.max_n;
                                    h.max_m = ch.max_m;
                                }
                                if (h.max_n < 0) h.max_n = 0;
                                if (h.max_m < 0) h.max_m = 0;
                                ch.rest.push_back(h);
                            }
                            if (!ch.rest.empty()) ch.next = ch.rest[0].domain;
                            ch.exit = last;
                            Bytes sess;
                            if (last) {
                                if (G->store.get("allow_exit", "1") == "0") err = "exit disabled";
                                else {
                                    {
                                        std::lock_guard<std::mutex> g(G->mu);
                                        auto it = G->chains.find(cid);
                                        if (it != G->chains.end() && it->second.session.size() == 32) sess = it->second.session;
                                    }
                                    if (sess.size() != 32) sess = random_bytes(32);
                                    ch.session = sess;
                                    err.clear();
                                }
                            } else if (G->store.get("allow_relay", "1") == "0") {
                                err = "relay disabled";
                            } else {
                                J fwd = an;
                                for (auto& kv : fwd.o)
                                    if (kv.first == "hop_index") kv.second = jnum(idx + 1);
                                Frame nf;
                                nf.type = kAnnounce;
                                nf.chain = f.chain;
                                std::string js = fwd.dump();
                                nf.payload.assign(js.begin(), js.end());
                                Bytes req;
                                append_frame(req, nf);
                                pad_for_profile(req, f.chain, ch.profile);
                                Bytes resp;
                                std::string next_port = hops->a[idx + 1].str("port");
                                std::string next_ip = hops->a[idx + 1].str("ip");
                                std::string next_addr = next_ip.empty() ? ch.next : next_ip;
                                if (!dial_hop(next_addr, ch.next, next_port, camouflage_path(ch.profile), camouflage_type(ch.profile), req, resp)) {
                                    err = "hop unavailable:" + ch.next;
                                } else {
                                    Frame af;
                                    if (take_frame(resp, af)) {
                                        bool aok = false;
                                        J got = J::parse(std::string(af.payload.begin(), af.payload.end()), &aok);
                                        if (!got.str("error").empty()) err = got.str("error");
                                        else {
                                        Bytes raw = hex_decode(got.str("session_raw"));
                                        if (raw.size() == 32) ch.session = raw;
                                        ack = got;
                                        if (ch.degraded) {
                                            bool found = false;
                                            for (auto& kv : ack.o)
                                                if (kv.first == "degraded") { kv.second = jbool(true); found = true; }
                                            if (!found) ack.o.push_back({"degraded", jbool(true)});
                                        }
                                        if (idx == 0 && ch.session.size() == 32) {
                                            for (auto& kv : ack.o) {
                                                if (kv.first == "session") kv.second = jstr(wrap_session(sec, f.chain, ch.session));
                                                if (kv.first == "session_raw") kv.second = jstr("");
                                            }
                                        }
                                        err.clear();
                                        }
                                    }
                                }
                            }
                            if (err.empty()) {
                                if (last) {
                                    ack = jobj({{"chain_id", jstr(cid)},
                                                {"session", jstr(wrap_session(sec, f.chain, sess))},
                                                {"session_raw", jstr(hex_encode(sess.data(), 32))},
                                                {"degraded", jbool(ch.degraded)},
                                                {"profiles", jobj({{G->store.get("server_id"), jstr(ch.profile)}})}});
                                }
                                {
                                    std::lock_guard<std::mutex> g(G->mu);
                                    ch.generation = ++G->slots_live[pub].generation;
                                }
                                remember_chain(ch);
                            }
                            if (err.empty()) {
                                size_t total = hops ? hops->a.size() : 0;
                                size_t left = total > (size_t)idx ? total - (size_t)idx : 0;
                                G->log_info("Цепочка объявлена: профиль " + ch.profile + ", звеньев " +
                                            std::to_string(left) + ", версия клиента " + std::to_string(client_v) +
                                            (ch.degraded ? ", сокращена" : "") + ", " + req_ip);
                            }
                            if (err.empty()) {
                                // Новые поля ack: старые клиенты их просто не читают.
                                auto put = [&](const char* key, J v) {
                                    for (auto& kv : ack.o)
                                        if (kv.first == key) { kv.second = std::move(v); return; }
                                    ack.o.push_back({key, std::move(v)});
                                };
                                put("profile", jstr(ch.profile));
                                // Новое: узел умеет UDP через цепочку (kControl
                                // с proto=udp). Старые клиенты поле игнорируют.
                                put("udp", jnum(1));
                                if (client_v >= 2) {
                                    put("v", jnum(2));
                                    put("mux", jnum(1));
                                }
                            }
                        } else err = "auth failed";
                    } else err = "unknown slot";
                }
            }
            if (!err.empty()) {
                G->log_warn("Объявление отклонено: " + err + ", " + req_ip);
                ack = jobj({{"error", jstr(err)}});
            }
            Frame outf;
            outf.type = err.empty() ? kAnnounceAck : kError;
            outf.chain = f.chain;
            std::string js = ack.dump();
            outf.payload.assign(js.begin(), js.end());
            Bytes enc;
            append_frame(enc, outf);
            s.out.insert(s.out.end(), enc.begin(), enc.end());
            s.end_out = true;
            nghttp2_session_resume_data(c->session, sid);
        } else if (f.type == kControl || f.type == kData) {
            std::string id = hex_encode(f.chain.data(), 16);
            App::Chain ch;
            bool known = false;
            {
                std::lock_guard<std::mutex> g(G->mu);
                auto it = G->chains.find(id);
                if (it != G->chains.end()) {
                    ch = it->second;
                    it->second.seen = std::chrono::steady_clock::now();
                    known = true;
                }
            }
            if (!known) {
                // Цепочки нет (истекла или её не объявляли на этом узле).
                // Раньше поток молча висел; теперь отдаём kError, чтобы
                // клиент v2 переобъявил цепочку и пересоздал пул потоков.
                Frame ef;
                ef.type = kError;
                ef.chain = f.chain;
                std::string js = "{\"error\":\"unknown chain\"}";
                ef.payload.assign(js.begin(), js.end());
                Bytes enc;
                append_frame(enc, ef);
                s.out.insert(s.out.end(), enc.begin(), enc.end());
                s.end_out = true;
                s.in.clear();
                nghttp2_session_resume_data(c->session, sid);
                break;
            }
            if (ch.session.size() != 32) continue;
            s.profile = ch.profile;
            c->last_profile = ch.profile;
            touch_slot(c, ch.slot);
            // Один слот может держать несколько живых цепочек: владелец вправе
            // подключить телефон и компьютер одним ключом. Старые цепочки
            // убирает общая чистка по 150 секундам без объявлений и данных.
            if (!ch.exit) {
                if (!s.blocked && f.type == kControl) {
                    uint8_t key[32];
                    std::memcpy(key, ch.session.data(), 32);
                    Bytes plain = open_aead(key, f.chain.data(), 16, f.payload.data(), f.payload.size());
                    bool jok = false;
                    J meta = J::parse(std::string(plain.begin(), plain.end()), &jok);
                    std::string host = jok ? host_of_target(meta.str("target")) : std::string();
                    if (!host.empty() && filter_hit(host, false)) {
                        s.blocked = true;
                        G->add_log("warning", "Заблокирован проходящий адрес " + host);
                    }
                }
                if (s.blocked) continue;
                if (!s.link || !s.link->ok) open_link(s, ch);
                if (!ch.exit && s.link && s.link->ok && s.link->post) {
                    Bytes enc;
                    append_frame(enc, f);
                    if (!s.link->post->write(enc.data(), enc.size())) {
                        s.link->ok = false;
                        G->add_log("error", "Сбой записи в следующее звено " + ch.next + " (профиль " + ch.profile + ")");
                    } else {
                        if (f.type == kData) {
                            uint8_t key[32];
                            std::memcpy(key, ch.session.data(), 32);
                            Bytes plain = open_aead(key, f.chain.data(), 16, f.payload.data(), f.payload.size());
                            if (!plain.empty()) note_traffic(id, plain.size(), 0);
                        }
                        // Быстрый ответ мог уже прочитаться в H2Post::write
                        // и ждать в его буфере, пока poll по сокету молчит.
                        pump_link(c, sid);
                    }
                    continue;
                }
                if (!ch.exit) continue;
            }
            uint8_t key[32];
            std::memcpy(key, ch.session.data(), 32);
            if (s.blocked) continue;
            if (f.type == kControl && s.up < 0 && !s.udp && ch.exit) {
                Bytes plain = open_aead(key, f.chain.data(), 16, f.payload.data(), f.payload.size());
                bool jok = false;
                J meta = J::parse(std::string(plain.begin(), plain.end()), &jok);
                if (!jok) continue;
                std::string target = meta.str("target");
                auto colon = target.rfind(':');
                if (colon == std::string::npos) continue;
                std::string host = target.substr(0, colon);
                std::string port = target.substr(colon + 1);
                // Поле proto новое: старые клиенты его не шлют, это TCP.
                bool udp = meta.str("proto", "tcp") == "udp";
                s.chain = f.chain;
                s.session = ch.session;
                if (bad_target(host)) {
                    G->add_log("warning", "Заблокирован локальный адрес " + host);
                    if (udp) fail_udp_stream(c, sid, s, "blocked target");
                    continue;
                }
                if (filter_hit(host, true)) {
                    s.blocked = true;
                    G->add_log("warning", "Заблокирован исходящий адрес " + host);
                    if (udp) fail_udp_stream(c, sid, s, "blocked target");
                    continue;
                }
                addrinfo hints{};
                hints.ai_socktype = udp ? SOCK_DGRAM : SOCK_STREAM;
                addrinfo* res = nullptr;
                if (getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0) {
                    G->log_debug("Не удалось разрешить имя " + host + ":" + port);
                    if (udp) fail_udp_stream(c, sid, s, "udp resolve");
                    continue;
                }
                bool resolved_blocked = false;
                std::string blocked_ip;
                {
                    App::NetFilter filt;
                    { std::lock_guard<std::mutex> g(G->mu); filt = G->exit_filter; }
                    for (addrinfo* p = res; p; p = p->ai_next) {
                        char buf[64] = {};
                        if (p->ai_family == AF_INET) inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(p->ai_addr)->sin_addr, buf, sizeof(buf));
                        else if (p->ai_family == AF_INET6) inet_ntop(AF_INET6, &reinterpret_cast<sockaddr_in6*>(p->ai_addr)->sin6_addr, buf, sizeof(buf));
                        if (buf[0] && addr_listed(buf, filt)) { resolved_blocked = true; blocked_ip = buf; break; }
                    }
                }
                if (resolved_blocked) {
                    { std::lock_guard<std::mutex> g(G->mu); G->exit_blocked++; }
                    s.blocked = true;
                    freeaddrinfo(res);
                    G->add_log("warning", "Заблокирован исходящий адрес " + host + " (" + blocked_ip + ")");
                    if (udp) fail_udp_stream(c, sid, s, "blocked target");
                    continue;
                }
                if (udp) {
                    // Неблокирующий SOCK_DGRAM; target запоминаем целиком.
                    // Отправка — sendto на каждый kData, приём — recvfrom в
                    // poll-цикле serve_h2. Для localhost-переадресации домена
                    // здесь же отсекаем адреса из bad_target.
                    int fd = -1;
                    bool any_bad = false;
                    for (addrinfo* p = res; p; p = p->ai_next) {
                        if (p->ai_family != AF_INET && p->ai_family != AF_INET6) continue;
                        if ((size_t)p->ai_addrlen > sizeof(s.udp_addr)) continue;
                        char ipbuf[64] = {};
                        if (p->ai_family == AF_INET)
                            inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(p->ai_addr)->sin_addr, ipbuf, sizeof(ipbuf));
                        else
                            inet_ntop(AF_INET6, &reinterpret_cast<sockaddr_in6*>(p->ai_addr)->sin6_addr, ipbuf, sizeof(ipbuf));
                        if (ipbuf[0] && bad_target(ipbuf)) { any_bad = true; continue; }
                        fd = ::socket(p->ai_family, SOCK_DGRAM, 0);
                        if (fd < 0) continue;
                        int fl = fcntl(fd, F_GETFL, 0);
                        if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
                        std::memset(&s.udp_addr, 0, sizeof(s.udp_addr));
                        std::memcpy(&s.udp_addr, p->ai_addr, p->ai_addrlen);
                        s.udp_addrlen = p->ai_addrlen;
                        break;
                    }
                    freeaddrinfo(res);
                    if (fd < 0) {
                        fail_udp_stream(c, sid, s, any_bad ? "blocked target" : "udp socket");
                        continue;
                    }
                    s.udp = true;
                    s.udp_fd = fd;
                    s.udp_last = std::chrono::steady_clock::now();
                    s.exit = true;
                    G->log_debug("UDP-поток открыт: " + target);
                    continue;
                }
                int fd = ::socket(res->ai_family, SOCK_STREAM, 0);
                if (fd >= 0 && ::connect(fd, res->ai_addr, res->ai_addrlen) == 0) s.up = fd;
                else {
                    if (fd >= 0) ::close(fd);
                    G->log_debug("Не удалось открыть соединение к " + host + ":" + port);
                }
                freeaddrinfo(res);
                s.exit = true;
            } else if (f.type == kData && s.up >= 0) {
                Bytes plain = open_aead(key, f.chain.data(), 16, f.payload.data(), f.payload.size());
                int sent = 0;
                while (sent < (int)plain.size()) {
                    int n = ::send(s.up, plain.data() + sent, plain.size() - sent, MSG_NOSIGNAL);
                    if (n <= 0) break;
                    sent += n;
                }
                if (sent > 0) note_traffic(id, (uint64_t)sent, 0);
            } else if (f.type == kData && s.udp_fd >= 0) {
                // Один кадр — ровно одна датаграмма. Пустые, битые и слишком
                // большие выбрасываем; бюджет потока ограничен.
                Bytes plain = open_aead(key, f.chain.data(), 16, f.payload.data(), f.payload.size());
                if (plain.empty() || plain.size() > kMaxUdpPayload) continue;
                if (s.udp_bytes + plain.size() > kMaxUdpBytes || s.udp_pkts + 1 > kMaxUdpPackets) {
                    fail_udp_stream(c, sid, s, "udp limit");
                    continue;
                }
                ssize_t sent = ::sendto(s.udp_fd, plain.data(), plain.size(), MSG_NOSIGNAL,
                                        reinterpret_cast<const sockaddr*>(&s.udp_addr), s.udp_addrlen);
                if (sent > 0) {
                    s.udp_last = std::chrono::steady_clock::now();
                    s.udp_pkts++;
                    s.udp_bytes += (uint64_t)sent;
                    note_traffic(id, (uint64_t)sent, 0);
                }
            }
        }
    }
}

// Предел тела обычного (нецепочечного) HTTP-запроса, который копим в памяти.
// Ответ маскировочного сервиса при этом отдаётся потоково.
constexpr size_t kMaxHttpBody = 8u << 20;

int h2_on_header(nghttp2_session*, const nghttp2_frame* frame, const uint8_t* name, size_t nlen, const uint8_t* value, size_t vlen, uint8_t, void* ud) {
    if (frame->hd.type != NGHTTP2_HEADERS || frame->headers.cat != NGHTTP2_HCAT_REQUEST) return 0;
    auto* c = static_cast<H2Conn*>(ud);
    if (c->refused.count(frame->hd.stream_id)) return 0;
    H2Stream* s = stream_create(c, frame->hd.stream_id);
    if (!s) {
        stream_refuse(c, frame->hd.stream_id);
        return 0;
    }
    s->hdrs[std::string((char*)name, nlen)] = std::string((char*)value, vlen);
    return 0;
}

// Отправить заголовки ответа и повесить источник данных на h2_pull.
void submit_headers(H2Conn* c, int32_t sid, HttpOut r, bool with_length) {
    if (!refresh_cookie.empty()) r.extra += cookie_header(refresh_cookie);
    std::vector<std::string> names, values;
    auto add = [&](const std::string& n, const std::string& v) { names.push_back(n); values.push_back(v); };
    add(":status", std::to_string(r.status));
    add("content-type", r.type);
    if (with_length) add("content-length", std::to_string(r.body.size()));
    std::istringstream extra(r.extra);
    std::string line;
    while (std::getline(extra, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string name = line.substr(0, colon);
        for (char& ch : name) ch = (char)std::tolower((unsigned char)ch);
        add(name, trim(line.substr(colon + 1)));
    }
    std::vector<nghttp2_nv> hdrs(names.size());
    for (size_t i = 0; i < names.size(); i++) {
        hdrs[i] = {(uint8_t*)names[i].data(), (uint8_t*)values[i].data(), names[i].size(), values[i].size(), NGHTTP2_NV_FLAG_NONE};
    }
    nghttp2_data_provider2 prd;
    prd.source.ptr = c;
    prd.read_callback = h2_pull;
    nghttp2_submit_response2(c->session, sid, hdrs.data(), hdrs.size(), &prd);
}

void submit_buffered(H2Conn* c, int32_t sid, HttpOut r) {
    auto it = c->streams.find(sid);
    if (it == c->streams.end()) return;
    it->second.out.assign(r.body.begin(), r.body.end());
    it->second.end_out = true;
    submit_headers(c, sid, std::move(r), true);
}

// Начать потоковый ответ маскировочного сервиса на обычный запрос.
// Заголовки отправим, когда сервис их пришлёт.
void start_redirect_stream(H2Conn* c, int32_t sid) {
    H2Stream* sp = stream_find(c, sid);
    if (!sp) return;
    auto& s = *sp;
    std::string method = s.hdrs[":method"];
    std::string path = s.hdrs[":path"];
    std::string authority = s.hdrs[":authority"];
    std::string headers;
    for (auto& kv : s.hdrs)
        if (!kv.first.empty() && kv.first[0] != ':') headers += kv.first + ": " + kv.second + "\n";
    std::string body(s.in.begin(), s.in.end());
    s.in.clear();
    auto up = std::make_unique<UpstreamStream>();
    if (!up->begin(method, path, headers, body, authority)) {
        G->log_warn("Маскировочный сервис недоступен: " + path + ", " + req_ip);
        HttpOut out;
        out.status = 502;
        out.type = "text/plain; charset=utf-8";
        out.body = "upstream unavailable";
        submit_buffered(c, sid, out);
        return;
    }
    s.upstream = std::move(up);
}

// Прочитать доступное от маскировочного сервиса и отдать в H2-поток.
void pump_redirect(H2Conn* c, int32_t sid) {
    H2Stream* sp = stream_find(c, sid);
    if (!sp || !sp->upstream) return;
    auto& s = *sp;
    auto& up = *s.upstream;
    std::vector<std::string> chunks;
    up.pump(0, chunks);
    if (up.failed && !up.head_done) {
        G->log_warn("Маскировочный сервис недоступен (h2-поток): " + req_ip);
        s.upstream.reset();
        HttpOut out;
        out.status = 502;
        out.type = "text/plain; charset=utf-8";
        out.body = "upstream unavailable";
        submit_buffered(c, sid, out);
        return;
    }
    if (up.head_done && !s.up_head_sent) {
        s.up_head_sent = true;
        HttpOut meta;
        meta.status = up.status;
        meta.type = up.type;
        meta.extra = up.extra;
        submit_headers(c, sid, std::move(meta), false);
    }
    bool wake = !chunks.empty();
    if (wake) c->last_out_sid = sid;
    for (auto& ch : chunks) s.out.insert(s.out.end(), ch.begin(), ch.end());
    if (up.failed) {
        // обрыв после заголовков — просто закрываем поток
        s.upstream.reset();
        s.end_out = true;
        wake = true;
    } else if (up.finished) {
        s.upstream.reset();
        s.end_out = true;
        wake = true;
    }
    if (wake) nghttp2_session_resume_data(c->session, sid);
}

int h2_on_frame(nghttp2_session*, const nghttp2_frame* frame, void* ud) {
    auto* c = static_cast<H2Conn*>(ud);
    if (c->refused.count(frame->hd.stream_id)) return 0;
    if (frame->hd.type == NGHTTP2_HEADERS && (frame->hd.flags & NGHTTP2_FLAG_END_HEADERS)) {
        H2Stream* sp = stream_create(c, frame->hd.stream_id);
        if (!sp) {
            stream_refuse(c, frame->hd.stream_id);
            return 0;
        }
        auto& s = *sp;
        std::string method = s.hdrs[":method"];
        std::string path = s.hdrs[":path"];
        auto qq = path.find('?');
        std::string path_only = qq == std::string::npos ? path : path.substr(0, qq);
        if (method == "POST" && is_proxy_path(path_only)) {
            s.proxy = true;
            std::string status = "200", type = "application/octet-stream";
            nghttp2_nv hdrs[2];
            const std::string ns = ":status", nt = "content-type";
            hdrs[0] = {(uint8_t*)ns.data(), (uint8_t*)status.data(), ns.size(), status.size(), NGHTTP2_NV_FLAG_NONE};
            hdrs[1] = {(uint8_t*)nt.data(), (uint8_t*)type.data(), nt.size(), type.size(), NGHTTP2_NV_FLAG_NONE};
            nghttp2_data_provider2 prd;
            prd.source.ptr = c;
            prd.read_callback = h2_pull;
            nghttp2_submit_response2(c->session, frame->hd.stream_id, hdrs, 2, &prd);
        }
    }
    if ((frame->hd.type == NGHTTP2_DATA || frame->hd.type == NGHTTP2_HEADERS) && (frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
        auto it = c->streams.find(frame->hd.stream_id);
        if (it == c->streams.end()) return 0;  // поток уже закрыт/отказан
        auto& s = it->second;
        if (s.end_out) return 0;  // ответ уже отдан (например, 413)
        if (!s.proxy) {
            std::string headers;
            for (auto& kv : s.hdrs) headers += kv.first + ": " + kv.second + "\n";
            std::string path = s.hdrs[":path"];
            auto qq = path.find('?');
            std::string path_only = qq == std::string::npos ? path : path.substr(0, qq);
            if (redirect_on() && !served_locally(path_only)) {
                start_redirect_stream(c, frame->hd.stream_id);
            } else {
                auto t0 = std::chrono::steady_clock::now();
                HttpOut out = handle_http(s.hdrs[":method"], path, headers, std::string(s.in.begin(), s.in.end()));
                long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                   std::chrono::steady_clock::now() - t0).count();
                G->log_access(s.hdrs[":method"], path, out.status, ms, "h2");
                submit_buffered(c, frame->hd.stream_id, out);
            }
        }
    }
    return 0;
}

int h2_on_data(nghttp2_session*, uint8_t, int32_t stream_id, const uint8_t* data, size_t len, void* ud) {
    auto* c = static_cast<H2Conn*>(ud);
    if (c->refused.count(stream_id)) return 0;
    H2Stream* s = stream_create(c, stream_id);
    if (!s) {
        stream_refuse(c, stream_id);
        return 0;
    }
    if (!s->proxy && s->in.size() + len > kMaxHttpBody) {
        s->in.clear();
        HttpOut out;
        out.status = 413;
        out.type = "text/plain; charset=utf-8";
        out.body = "payload too large";
        submit_buffered(c, stream_id, out);
        return 0;
    }
    s->in.insert(s->in.end(), data, data + len);
    if (s->proxy) handle_proxy_bytes(c, stream_id);
    return 0;
}

// Закрытие H2-потока: освобождаем сокет в интернет, релейный канал и
// потоковый ответ. Иначе долгое мультиплексное соединение течёт fd.
int h2_on_stream_close(nghttp2_session*, int32_t stream_id, uint32_t, void* ud) {
    auto* c = static_cast<H2Conn*>(ud);
    auto it = c->streams.find(stream_id);
    if (it != c->streams.end()) {
        if (it->second.up >= 0) { ::close(it->second.up); it->second.up = -1; }
        if (it->second.udp_fd >= 0) { ::close(it->second.udp_fd); it->second.udp_fd = -1; }
        it->second.link.reset();
        it->second.upstream.reset();
        c->streams.erase(it);
    }
    c->refused.erase(stream_id);
    return 0;
}

// Сколько держать неполную TLS-запись, ожидая продолжения: это добавляет не
// больше 10 мс к первому байту, зато записи успевают набрать 12–16 КиБ.
constexpr long long kTailHoldMs = 10;
// Для «видео» даём потоку добрать запись естественным темпом: на медленном
// канале 12–16 КиБ набираются за десятки миллисекунд, и без этого окна
// каждый хвост пришлось бы добивать kPad — лишний трафик на проводе.
constexpr long long kPadHoldMs = 40;

// Вид TLS-записей задаёт профиль маскировки цепочки: у «видео» и обычных
// профилей — крупные записи 12–16 КиБ, у «сайта» — 1–4 КиБ.
TlsShaper::Mode shape_mode_for(const std::string& profile) {
    return profile == "http2_site" ? TlsShaper::kSite : TlsShaper::kLarge;
}
bool shape_pads(const std::string& profile) { return profile == "video"; }

// У «видео» недобранный хвост добиваем кадром kPad до крупной записи: живой
// видеострим не отдаёт по 2 КБ. kPad получатель выбрасывает, формат MPX1
// не меняется.
bool pad_stream_tail(H2Conn* c, TlsShaper& sh, const std::string& profile) {
    if (profile != "video" || sh.pending() == 0) return false;
    if (sh.pending() >= sh.target()) return false;
    int32_t sid = c->last_out_sid;
    if (sid < 0) return false;
    auto it = c->streams.find(sid);
    if (it == c->streams.end()) return false;
    H2Stream& s = it->second;
    if (!s.proxy || s.end_out) return false;
    size_t need = sh.target() - sh.pending();
    // 9 байт — заголовок DATA HTTP/2, 26 — заголовок кадра MPX1.
    if (need <= 9 + 26 + 64) return false;
    size_t fill = need - 9 - 26;
    if (fill > 16384) fill = 16384;
    Frame pad;
    pad.type = kPad;
    pad.payload.assign(fill, 0);
    Bytes enc;
    append_frame(enc, pad);
    s.out.insert(s.out.end(), enc.begin(), enc.end());
    c->last_out_sid = sid;
    nghttp2_session_resume_data(c->session, sid);
    return true;
}

void serve_h2(SSL* ssl, int fd) {
    H2Conn conn;
    conn.ssl = ssl;
    conn.fd = fd;
    conn.peer = req_ip;
    nghttp2_session_callbacks* cb = nullptr;
    nghttp2_session_callbacks_new(&cb);
    nghttp2_session_callbacks_set_on_header_callback(cb, h2_on_header);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cb, h2_on_frame);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cb, h2_on_data);
    nghttp2_session_callbacks_set_on_stream_close_callback(cb, h2_on_stream_close);
    nghttp2_session_server_new(&conn.session, cb, &conn);
    nghttp2_session_callbacks_del(cb);
    nghttp2_settings_entry iv[] = {{NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 16u << 20},
                                   {NGHTTP2_SETTINGS_MAX_FRAME_SIZE, 1u << 20},
                                   {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, kMaxConcurrentStreams}};
    nghttp2_submit_settings(conn.session, NGHTTP2_FLAG_NONE, iv, 3);
    TlsShaper shaper(ssl);
    // Отдать в nghttp2 всё, что он сериализовал, и записать полные записи.
    auto send_pending = [&]() -> bool {
        const uint8_t* data = nullptr;
        nghttp2_ssize n;
        while ((n = nghttp2_session_mem_send2(conn.session, &data)) > 0) shaper.feed(data, (size_t)n);
        return shaper.pump_full() >= 0;
    };
    // Дослать хвост: у «видео» сначала добить его kPad-кадром до полной записи.
    auto flush_shaped_tail = [&]() -> bool {
        if (!shaper.pending()) return true;
        for (int i = 0; i < 4 && pad_stream_tail(&conn, shaper, conn.last_profile); i++)
            if (!send_pending()) return false;
        return shaper.flush_tail() >= 0;
    };
    while (true) {
        shaper.set_mode(shape_mode_for(conn.last_profile));
        shaper.set_padding(shape_pads(conn.last_profile));
        if (!send_pending()) break;
        if (shaper.pending()) {
            // «Видео» на медленном канале: сначала даём добрать запись хотя бы
            // до половины, и только потом добиваем kPad, иначе каждый хвост
            // превращается в лишние килобайты на проводе.
            long long hold = kTailHoldMs;
            if (shaper.wants_padding() && shaper.pending() >= shaper.target() / 2) hold = kPadHoldMs;
            if (shaper.age_ms() >= hold && !flush_shaped_tail()) break;
        }
        std::vector<pollfd> fds;
        fds.reserve(1 + 3 * conn.streams.size());
        fds.push_back({fd, POLLIN, 0});
        std::vector<std::pair<size_t, int32_t>> ups;
        std::vector<std::pair<size_t, int32_t>> downs;
        std::vector<std::pair<size_t, int32_t>> redirects;
        std::vector<std::pair<size_t, int32_t>> udps;
        for (auto& kv : conn.streams) {
            auto& s = kv.second;
            if (s.up >= 0) {
                ups.push_back({fds.size(), kv.first});
                fds.push_back({s.up, POLLIN, 0});
            }
            if (s.udp && s.udp_fd >= 0) {
                udps.push_back({fds.size(), kv.first});
                fds.push_back({s.udp_fd, POLLIN, 0});
            }
            if (s.link && s.link->ok && s.link->pipe.fd >= 0) {
                downs.push_back({fds.size(), kv.first});
                fds.push_back({s.link->pipe.fd, POLLIN, 0});
            }
            if (s.upstream && s.upstream->fd >= 0) {
                redirects.push_back({fds.size(), kv.first});
                fds.push_back({s.upstream->fd, POLLIN, 0});
            }
        }
        // Ожидание: пока в шейпере остался хвост, просыпаемся к сроку
        // удержания (чтобы не задерживать первый байт); недописанную запись к
        // следующему узлу досылаем через пару миллисекунд.
        int poll_ms = 200;
        if (shaper.pending()) {
            long long hold = kTailHoldMs;
            if (shaper.wants_padding() && shaper.pending() >= shaper.target() / 2) hold = kPadHoldMs;
            long long left = hold - shaper.age_ms();
            if (left < 1) left = 1;
            if (left < poll_ms) poll_ms = (int)left;
        }
        for (auto& kv : conn.streams) {
            if (!kv.second.link || !kv.second.link->pipe.has_pending()) continue;
            if (kv.second.link->pipe.pending_age_ms() >= 6) kv.second.link->pipe.flush_pending(false);
            else if (poll_ms > 6) poll_ms = 6;
        }
        if (poll(fds.data(), fds.size(), poll_ms) < 0) break;
        if (fds[0].revents & POLLIN) {
            uint8_t buf[16384];
            int r = SSL_read(ssl, buf, sizeof(buf));
            if (r <= 0) break;
            if (nghttp2_session_mem_recv2(conn.session, buf, (size_t)r) < 0) break;
        }
        for (auto& up : ups) {
            if (!(fds[up.first].revents & (POLLIN | POLLERR | POLLHUP))) continue;
            // Поток мог закрыться внутри mem_recv2 — тогда сокет уже закрыт.
            H2Stream* sp = stream_find(&conn, up.second);
            if (!sp || sp->up < 0) continue;
            auto& s = *sp;
            // Крупная порция из интернета сразу даёт кадр под TLS-запись
            // 12–16 КиБ; размер записи задаёт шейпер, а не этот буфер.
            uint8_t buf[16384];
            int r = (int)::recv(s.up, buf, sizeof(buf), 0);
            if (r <= 0) {
                ::close(s.up);
                s.up = -1;
                s.end_out = true;
                nghttp2_session_resume_data(conn.session, up.second);
                continue;
            }
            if (s.session.size() != 32) continue;
            uint8_t key[32];
            std::memcpy(key, s.session.data(), 32);
            Bytes ct = seal(key, s.chain.data(), 16, buf, (size_t)r);
            Frame f;
            f.type = kData;
            f.chain = s.chain;
            f.payload = ct;
            Bytes enc;
            append_frame(enc, f);
            s.out.insert(s.out.end(), enc.begin(), enc.end());
            conn.last_out_sid = up.second;
            note_traffic(hex_encode(s.chain.data(), 16), 0, (uint64_t)r);
            nghttp2_session_resume_data(conn.session, up.second);
        }
        for (auto& ud : udps) {
            if (!(fds[ud.first].revents & (POLLIN | POLLERR | POLLHUP))) continue;
            H2Stream* sp = stream_find(&conn, ud.second);
            if (!sp || sp->udp_fd < 0) continue;
            auto& s = *sp;
            // MSG_TRUNC: узнаём настоящий размер датаграммы, даже если она не
            // влезла в буфер, и молча выбрасываем такую.
            uint8_t buf[2048];
            sockaddr_storage from{};
            socklen_t fromlen = sizeof(from);
            ssize_t r = ::recvfrom(s.udp_fd, buf, sizeof(buf), MSG_TRUNC,
                                   reinterpret_cast<sockaddr*>(&from), &fromlen);
            if (r < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
                // ICMP port unreachable и подобное: target не отвечает.
                fail_udp_stream(&conn, ud.second, s, "udp unreachable");
                continue;
            }
            if (r == 0 || (size_t)r > kMaxUdpPayload || (size_t)r > sizeof(buf)) continue;
            // Чужие датаграммы (не с адреса назначения) не пересылаем.
            if (!same_udp_addr(s.udp_addr, s.udp_addrlen, reinterpret_cast<sockaddr*>(&from), fromlen)) continue;
            if (s.udp_bytes + (uint64_t)r > kMaxUdpBytes || s.udp_pkts + 1 > kMaxUdpPackets) {
                fail_udp_stream(&conn, ud.second, s, "udp limit");
                continue;
            }
            if (s.session.size() != 32) continue;
            uint8_t key[32];
            std::memcpy(key, s.session.data(), 32);
            Bytes ct = seal(key, s.chain.data(), 16, buf, (size_t)r);
            Frame f;
            f.type = kData;
            f.chain = s.chain;
            f.payload = ct;
            Bytes enc;
            append_frame(enc, f);
            s.out.insert(s.out.end(), enc.begin(), enc.end());
            conn.last_out_sid = ud.second;
            s.udp_last = std::chrono::steady_clock::now();
            s.udp_pkts++;
            s.udp_bytes += (uint64_t)r;
            note_traffic(hex_encode(s.chain.data(), 16), 0, (uint64_t)r);
            nghttp2_session_resume_data(conn.session, ud.second);
        }
        for (auto& dn : downs) {
            if (!(fds[dn.first].revents & (POLLIN | POLLERR | POLLHUP))) continue;
            pump_link(&conn, dn.second);
        }
        for (auto& rd : redirects) {
            if (!(fds[rd.first].revents & (POLLIN | POLLERR | POLLHUP))) continue;
            pump_redirect(&conn, rd.second);
        }
        // Недописанные записи к следующему узлу не должны ждать следующего
        // события: досылаем, как только истекло время удержания.
        for (auto& kv : conn.streams)
            if (kv.second.link) kv.second.link->pipe.flush_pending(false);
        // UDP-поток без датаграмм дольше kUdpIdleSecs закрываем: и сокет, и
        // H2-поток. Проверяем каждый виток poll (таймаут 200 мс).
        auto udp_now = std::chrono::steady_clock::now();
        for (auto& kv : conn.streams) {
            auto& s = kv.second;
            if (s.udp && s.udp_fd >= 0 && udp_now - s.udp_last > std::chrono::seconds(kUdpIdleSecs))
                close_udp_stream(&conn, kv.first, s);
        }
        if (nghttp2_session_want_read(conn.session) == 0 && nghttp2_session_want_write(conn.session) == 0) break;
    }
done:
    release_conn(&conn);
    for (auto& kv : conn.streams) {
        if (kv.second.up >= 0) ::close(kv.second.up);
        if (kv.second.udp_fd >= 0) ::close(kv.second.udp_fd);
        kv.second.link.reset();
        kv.second.upstream.reset();
    }
    nghttp2_session_del(conn.session);
}

const char* status_text(int st) {
    switch (st) {
    case 200: return "OK";
    case 201: return "Created";
    case 204: return "No Content";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 304: return "Not Modified";
    case 307: return "Temporary Redirect";
    case 308: return "Permanent Redirect";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 429: return "Too Many Requests";
    case 500: return "Internal Server Error";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    default: return "Status";
    }
}

// Host из заголовков запроса клиента: в redirect пробрасываем оригинальный.
std::string header_host(const std::string& headers) {
    std::istringstream in(headers);
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        if (lower_copy(line.substr(0, colon)) == "host") return trim(line.substr(colon + 1));
    }
    return {};
}

// Отдать ответ маскировочного сервиса в HTTP/1.1-клиент потоком: заголовки
// пишем сразу, тело — по мере чтения. Chunked декодируем, длину не знаем —
// клиенту уходит Connection: close.
template <typename WriteFn>
void stream_upstream_h1(WriteFn write, const std::string& method, const std::string& path,
                        const std::string& headers_in, const std::string& body, const std::string& authority) {
    auto fail_resp = [&] {
        std::string resp = "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\n"
                           "Content-Length: 20\r\nConnection: close\r\n\r\nupstream unavailable";
        write(resp.data(), resp.size());
    };
    UpstreamStream up;
    if (!up.begin(method, path, headers_in, body, authority)) {
        G->log_warn("Маскировочный сервис недоступен (HTTP/1.1): " + path + ", " + req_ip);
        fail_resp();
        return;
    }
    std::vector<std::string> chunks;
    bool head_written = false;
    while (true) {
        up.pump(1000, chunks);
        if (up.head_done && !head_written) {
            head_written = true;
            std::string head = "HTTP/1.1 " + std::to_string(up.status) + " " + status_text(up.status) + "\r\n";
            head += "Content-Type: " + up.type + "\r\n";
            if (up.clen >= 0) head += "Content-Length: " + std::to_string(up.clen) + "\r\n";
            head += "Connection: close\r\n" + up.extra + "\r\n";
            write(head.data(), head.size());
        }
        for (auto& ch : chunks) write(ch.data(), ch.size());
        chunks.clear();
        if (up.finished) break;
        if (up.failed) {
            if (!head_written) fail_resp();
            break;
        }
    }
    up.close_fd();
}

void serve_h1(SSL* ssl, bool tls) {
    std::string req;
    char buf[4096];
    while (req.find("\r\n\r\n") == std::string::npos) {
        int n = tls ? SSL_read(ssl, buf, sizeof(buf)) : 0;
        if (!tls) break;
        if (n <= 0) return;
        req.append(buf, buf + n);
        if (req.size() > (1 << 20)) return;
    }
    auto hdr_end = req.find("\r\n\r\n");
    if (hdr_end == std::string::npos) return;
    std::string head = req.substr(0, hdr_end);
    std::string rest = req.substr(hdr_end + 4);
    std::istringstream ls(head);
    std::string method, path, ver;
    ls >> method >> path >> ver;
    int len = 0;
    std::string low = head;
    auto cl = low.find("Content-Length:");
    if (cl == std::string::npos) cl = low.find("content-length:");
    if (cl != std::string::npos) len = std::atoi(low.c_str() + cl + 15);
    if (len < 0 || (size_t)len > kMaxHttpBody) {
        G->log_debug("HTTP/1.1 " + method + " " + path + " отклонён: тело больше предела, " + req_ip);
        std::string resp = "HTTP/1.1 413 Payload Too Large\r\nContent-Type: text/plain; charset=utf-8\r\n"
                           "Content-Length: 17\r\nConnection: close\r\n\r\npayload too large";
        SSL_write(ssl, resp.data(), (int)resp.size());
        return;
    }
    while ((int)rest.size() < len) {
        int n = SSL_read(ssl, buf, sizeof(buf));
        if (n <= 0) break;
        rest.append(buf, buf + n);
    }
    std::string body = rest.substr(0, (size_t)len);
    std::string path_only = path.substr(0, path.find('?'));
    auto t0 = std::chrono::steady_clock::now();
    if (redirect_on() && !served_locally(path_only)) {
        auto write = [&](const char* p, size_t n) {
            size_t off = 0;
            while (off < n) {
                int w = SSL_write(ssl, p + off, (int)(n - off));
                if (w <= 0) return;
                off += (size_t)w;
            }
        };
        stream_upstream_h1(write, method, path, head, body, header_host(head));
        long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                           std::chrono::steady_clock::now() - t0).count();
        G->log_access(method, path, 0, ms, "http/1.1, маскировочный сервис");
        return;
    }
    HttpOut out = handle_http(method, path, head, body);
    long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                       std::chrono::steady_clock::now() - t0).count();
    G->log_access(method, path, out.status, ms, "http/1.1");
    std::string resp = http_response(out);
    SSL_write(ssl, resp.data(), (int)resp.size());
}

void plain_client(int fd) {
    refresh_cookie.clear();
    req_ip = peer_ip(fd);
    std::string req;
    char buf[4096];
    while (req.find("\r\n\r\n") == std::string::npos) {
        int n = (int)::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) { ::close(fd); return; }
        req.append(buf, buf + n);
        if (req.size() > (8 << 20)) { ::close(fd); return; }
    }
    auto hdr_end = req.find("\r\n\r\n");
    std::string head = req.substr(0, hdr_end);
    std::string rest = req.substr(hdr_end + 4);
    std::istringstream ls(head);
    std::string method, path, ver;
    ls >> method >> path >> ver;
    int len = 0;
    auto cl = head.find("Content-Length:");
    if (cl == std::string::npos) cl = head.find("content-length:");
    if (cl != std::string::npos) len = std::atoi(head.c_str() + cl + 15);
    if (len < 0 || (size_t)len > kMaxHttpBody) {
        std::string resp = "HTTP/1.1 413 Payload Too Large\r\nContent-Type: text/plain; charset=utf-8\r\n"
                           "Content-Length: 17\r\nConnection: close\r\n\r\npayload too large";
        ::send(fd, resp.data(), resp.size(), MSG_NOSIGNAL);
        ::close(fd);
        return;
    }
    while ((int)rest.size() < len) {
        int n = (int)::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        rest.append(buf, buf + n);
    }
    std::string body = rest.substr(0, (size_t)len);
    std::string path_only = path.substr(0, path.find('?'));
    auto t0 = std::chrono::steady_clock::now();
    HttpOut out;
    if (redirect_on() && !served_locally(path_only))
        out = upstream_request(method, path, head, body, header_host(head));
    else
        out = handle_http(method, path, head, body);
    long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                       std::chrono::steady_clock::now() - t0).count();
    G->log_access(method, path, out.status, ms, "plain");
    std::string resp = http_response(out);
    ::send(fd, resp.data(), resp.size(), MSG_NOSIGNAL);
    ::close(fd);
}

std::string ssl_error_text() {
    unsigned long e = ERR_get_error();
    if (!e) return "соединение закрыто";
    char buf[256] = {};
    ERR_error_string_n(e, buf, sizeof(buf));
    return trim(buf);
}

void tls_client(SSL_CTX* ctx, int fd) {
    refresh_cookie.clear();
    req_ip = peer_ip(fd);
    SSL* ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    if (SSL_accept(ssl) != 1) {
        // Сканеры и оборванные клиенты — обычное дело; это подробность, не сбой.
        G->log_debug("TLS: рукопожатие не удалось с " + req_ip + ": " + ssl_error_text());
        ERR_clear_error();
        SSL_free(ssl);
        ::close(fd);
        return;
    }
    ERR_clear_error();
    const unsigned char* alpn = nullptr;
    unsigned int alpnlen = 0;
    SSL_get0_alpn_selected(ssl, &alpn, &alpnlen);
    bool h2 = alpn && alpnlen == 2 && std::memcmp(alpn, "h2", 2) == 0;
    G->log_debug("TLS-соединение с " + req_ip + ": " + SSL_get_version(ssl) + ", " + (h2 ? "h2" : "http/1.1"));
    if (h2) serve_h2(ssl, fd);
    else serve_h1(ssl, true);
    SSL_shutdown(ssl);
    SSL_free(ssl);
    ::close(fd);
}

int listen_on(const std::string& addr) {
    std::string host = "0.0.0.0";
    std::string port = addr;
    auto c = addr.rfind(':');
    if (c != std::string::npos) {
        host = addr.substr(0, c);
        port = addr.substr(c + 1);
        if (host.empty()) host = "0.0.0.0";
    }
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    sockaddr_in in{};
    in.sin_family = AF_INET;
    in.sin_port = htons((uint16_t)std::atoi(port.c_str()));
    inet_pton(AF_INET, host.c_str(), &in.sin_addr);
    if (bind(fd, (sockaddr*)&in, sizeof(in)) != 0 || listen(fd, 64) != 0) {
        if (G) G->add_log("critical", "Не удалось открыть порт " + addr + ": " + std::strerror(errno));
        else std::perror("listen");
        return -1;
    }
    return fd;
}

}  // namespace
}  // namespace mpx

int main(int argc, char** argv) {
    std::string data = "server-data", listen = ":18443", manage = "127.0.0.1:19090", web = "web", peer = "18443";
    std::string domain_flag, ip_flag;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if (a == "-data" && i + 1 < argc) data = argv[++i];
        else if (a == "-listen" && i + 1 < argc) listen = argv[++i];
        else if (a == "-manage" && i + 1 < argc) manage = argv[++i];
        else if (a == "-web" && i + 1 < argc) web = argv[++i];
        else if (a == "-peer-port" && i + 1 < argc) peer = argv[++i];
        else if (a == "-domain" && i + 1 < argc) domain_flag = argv[++i];
        else if (a == "-ip" && i + 1 < argc) ip_flag = argv[++i];
    }
    SSL_library_init();
    OpenSSL_add_ssl_algorithms();
    // Оборванный клиент не должен гасить процесс SIGPIPE во время SSL_write:
    // пишем в закрытый сокет часто, а служба должна переживать это.
    std::signal(SIGPIPE, SIG_IGN);
    static mpx::App app;
    mpx::G = &app;
    app.data_dir = data;
    app.web_root = web;
    app.peer_port = peer;
    if (!app.store.open(data + "/node.db")) {
        app.log_critical("Не удалось открыть базу узла " + data + "/node.db");
        return 1;
    }
    mpx::load_sessions();
    {
        std::string profiles = app.store.get("profiles", "http2_site,background_sync");
        if (profiles.find("background_sync") == std::string::npos) {
            if (profiles.find("http2_site") == std::string::npos) profiles = "http2_site,background_sync";
            else profiles += ",background_sync";
            app.store.set("profiles", profiles);
        }
    }
    if (app.store.get("server_id").empty()) {
        mpx::Bytes id = mpx::random_bytes(8);
        app.store.set("server_id", mpx::hex_encode(id.data(), id.size()));
    }
    if (app.store.get("domains").empty() && !domain_flag.empty()) app.store.set("domains", domain_flag);
    if (app.store.get("ips").empty() && !ip_flag.empty()) app.store.set("ips", ip_flag);
    if (app.store.get("public_port").empty()) app.store.set("public_port", peer);
    if (app.store.get("allow_relay").empty()) app.store.set("allow_relay", "1");
    if (app.store.get("allow_exit").empty()) app.store.set("allow_exit", "1");
    mpx::reload_filters();
    if (app.store.get("display_name").empty()) app.store.set("display_name", domain_flag.empty() ? "node" : domain_flag);
    // Первая строка журнала: имя узла, его адреса и время UTC — по ней в
    // journalctl видно, какой именно сервер пишет, даже если hostname машины
    // ничего не говорит.
    app.log_info(std::string("Сервер запущен: myproxy-server ") + mpx::kServerVersion +
                 ", имя " + mpx::trim(app.store.get("display_name", "node")) +
                 ", домены [" + mpx::trim(app.store.get("domains")) + "]" +
                 ", IP [" + mpx::trim(app.store.get("ips")) + "]" +
                 ", TLS " + listen + ", управление " + manage + ", данные " + data);
    // Один раз в журнал: как узел отвечает на трафик без ключа. На каждый
    // запрос не пишем, чтобы не засорять журнал.
    mpx::log_cover_config();
    if (app.store.get("admin_hash").empty()) {
        static const char* alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        mpx::Bytes raw = mpx::random_bytes(18);
        std::string pass;
        for (uint8_t b : raw) pass.push_back(alphabet[b % 57]);
        app.store.set_admin_password(pass);
        // Пароль печатаем только здесь: он одноразовый и нужен, чтобы войти
        // в только что поставленный узел. В кольцо журнала секрет не пишем.
        std::cerr << "admin password shown once: " << pass << "\n";
        app.log_warn("Пароль администратора не был задан; сгенерирован новый (показан один раз в консоли службы)");
    }
    std::string key = mpx::trim(mpx::read_file(data + "/management.key"));
    if (key.empty()) {
        key = mpx::hex_encode(mpx::random_bytes(24).data(), 24);
        std::ofstream out(data + "/management.key", std::ios::binary | std::ios::trunc);
        out << key;
    }
    app.mgmt_key = key;
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    const unsigned char alpn[] = "\x02h2\x08http/1.1";
    SSL_CTX_set_alpn_select_cb(ctx, [](SSL*, const unsigned char** out, unsigned char* outlen, const unsigned char* in, unsigned int inlen, void*) -> int {
        if (SSL_select_next_proto((unsigned char**)out, outlen, (const unsigned char*)"\x02h2\x08http/1.1", 12, in, inlen) == OPENSSL_NPN_NEGOTIATED) return SSL_TLSEXT_ERR_OK;
        return SSL_TLSEXT_ERR_NOACK;
    }, nullptr);
    if (SSL_CTX_use_certificate_chain_file(ctx, (data + "/certs/server.crt").c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, (data + "/certs/server.key").c_str(), SSL_FILETYPE_PEM) != 1) {
        app.log_critical("Не удалось загрузить сертификат TLS из " + data + "/certs/");
        return 1;
    }
    int lfd = mpx::listen_on(listen);
    int mfd = mpx::listen_on(manage);
    if (lfd < 0 || mfd < 0) return 1;
    std::thread([mfd] {
        while (true) {
            int c = accept(mfd, nullptr, nullptr);
            if (c < 0) {
                if (errno != EINTR) mpx::G->add_log("error", std::string("Ошибка accept на порту управления: ") + std::strerror(errno));
                continue;
            }
            std::thread(mpx::plain_client, c).detach();
        }
    }).detach();
    std::thread([] {
        {
            std::lock_guard<std::mutex> g(mpx::G->mu);
            mpx::G->rate_at = std::chrono::steady_clock::now();
            mpx::G->snap_up = mpx::G->total_up;
            mpx::G->snap_down = mpx::G->total_down;
        }
        while (true) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
            mpx::sample_rates();
        }
    }).detach();
    std::thread([] {
        while (true) {
            std::this_thread::sleep_for(std::chrono::seconds(15));
            auto now = std::chrono::steady_clock::now();
            size_t removed = 0;
            {
                std::lock_guard<std::mutex> g(mpx::G->mu);
                for (auto it = mpx::G->chains.begin(); it != mpx::G->chains.end();) {
                    if (now - it->second.seen > std::chrono::seconds(150)) {
                        it = mpx::G->chains.erase(it);
                        removed++;
                    } else ++it;
                }
            }
            // Штатная уборка: пишем в подробный журнал только если что-то
            // действительно удалили, иначе каждые 15 секунд был бы шум.
            if (removed) mpx::G->log_debug("Чистка цепочек: удалено " + std::to_string(removed));
        }
    }).detach();
    while (true) {
        int c = accept(lfd, nullptr, nullptr);
        if (c < 0) {
            if (errno != EINTR) app.log_error(std::string("Ошибка accept на TLS-порту: ") + std::strerror(errno));
            continue;
        }
        std::thread(mpx::tls_client, ctx, c).detach();
    }
}
