#include "admin_api.hpp"

#include "chains.hpp"
#include "cover.hpp"
#include "filters.hpp"
#include "logging.hpp"
#include "portal.hpp"
#include "sessions.hpp"
#include "sysinfo.hpp"
#include "update.hpp"
#include "util.hpp"

#include <QByteArray>
#include <QFile>
#include <QMutexLocker>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QTextStream>
#include <QVector>

#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <sys/statvfs.h>
#include <unistd.h>
#include <vector>

namespace mpx {

namespace {

// Один клиент в админском виде: состояние, трафик, гео и его слоты с ключами.
std::string client_view_json(const ClientRow& c) {
    const auto slot_rows = G->store.slots_for(c.id);
    bool any_live = false, any_recent = false, any_ever = false;
    std::string ip;
    int64_t best_last = -1;
    uint64_t up = 0, down = 0, up_bps = 0, down_bps = 0;
    const int64_t now = now_unix();
    {
        QMutexLocker lock(&G->mu);
        for (const auto& sl : slot_rows) {
            auto it = G->slots_live.find(sl.public_id);
            if (it == G->slots_live.end()) continue;
            const auto& live = it->second;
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
        const auto steady = std::chrono::steady_clock::now();
        for (const auto& kv : G->chains) {
            for (const auto& sl : slot_rows) {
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
        QMutexLocker lock(&G->mu);
        const auto git = G->geo.find(ip);
        if (git != G->geo.end() && git->second.ready) {
            has_geo = true;
            lat = git->second.lat;
            lon = git->second.lon;
            place = git->second.place;
            city = git->second.city;
            country = git->second.country;
        }
    }
    JsonBuf o;
    o << "{\"id\":" << c.id << ",\"username\":" << jstr(c.username) << ",\"note\":" << jstr(c.note)
      << ",\"state\":" << jstr(state) << ",\"ip\":" << jstr(ip)
      << ",\"last_seen\":" << (best_last < 0 ? 0 : best_last) << ",\"up_bytes\":" << up
      << ",\"down_bytes\":" << down << ",\"up_bps\":" << up_bps << ",\"down_bps\":" << down_bps;
    if (has_geo)
        o << ",\"lat\":" << lat << ",\"lon\":" << lon << ",\"place\":" << jstr(place)
          << ",\"city\":" << jstr(city) << ",\"country\":" << jstr(country);
    o << ",\"slots\":[";
    for (size_t i = 0; i < slot_rows.size(); i++) {
        if (i) o << ',';
        uint8_t sec[32];
        std::memcpy(sec, slot_rows[i].secret.data(), 32);
        o << "{\"public_id\":" << jstr(slot_rows[i].public_id)
          << ",\"key\":" << jstr(format_key(slot_rows[i].public_id, sec))
          << ",\"label\":" << jstr(slot_rows[i].name_user)
          << ",\"admin_label\":" << jstr(slot_rows[i].name_admin_override)
          << ",\"admin_note\":" << jstr(slot_rows[i].admin_note)
          << ",\"name\":" << jstr(slot_name(slot_rows[i], (int)i)) << '}';
    }
    o << "]}";
    return o.take().toStdString();
}

// Занятость CPU по /proc/stat: разница с предыдущим вызовом. Первый вызов
// после старта всегда 0 — сравнивать не с чем.
double cpu_percent() {
    static long long prev_idle = 0, prev_total = 0;
    QFile st(QStringLiteral("/proc/stat"));
    if (!st.open(QIODevice::ReadOnly)) return 0;
    const QByteArray head = st.readLine();
    const QList<QByteArray> f = head.simplified().split(' ');
    if (f.size() < 9) return 0;
    long long v[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    for (int i = 0; i < 8; i++) v[i] = f[i + 1].toLongLong();
    const long long idle_all = v[3] + v[4];
    const long long total = v[0] + v[1] + v[2] + idle_all + v[5] + v[6] + v[7];
    double cpu = 0;
    if (prev_total > 0 && total > prev_total)
        cpu = 100.0 * (1.0 - double(idle_all - prev_idle) / double(total - prev_total));
    prev_idle = idle_all;
    prev_total = total;
    return cpu;
}

void read_mem_kb(long long& total, long long& avail) {
    total = 0;
    avail = 0;
    QFile mem(QStringLiteral("/proc/meminfo"));
    if (!mem.open(QIODevice::ReadOnly)) return;
    QTextStream ts(&mem);
    QString line;
    while (ts.readLineInto(&line)) {
        const QStringList parts = line.split(QLatin1Char(' '), Qt::SkipEmptyParts);
        if (parts.size() < 2) continue;
        if (parts[0] == QLatin1String("MemTotal:")) total = parts[1].toLongLong();
        else if (parts[0] == QLatin1String("MemAvailable:")) avail = parts[1].toLongLong();
    }
}

void read_disk_bytes(unsigned long long& total, unsigned long long& used) {
    struct statvfs fs{};
    statvfs("/", &fs);
    total = (unsigned long long)fs.f_blocks * fs.f_frsize;
    const unsigned long long avail = (unsigned long long)fs.f_bavail * fs.f_frsize;
    used = total - avail;
}

// Список IP узла для панели: интерфейсы, а если их не видно — из настроек.
std::vector<std::string> ips_for_panel(const std::string& configured_ips,
                                       const std::string& connect_ip) {
    std::vector<std::string> list = local_ips();
    if (list.empty()) list = split_csv(configured_ips);
    if (!connect_ip.empty()) {
        bool found = false;
        for (const auto& ip : list)
            if (ip == connect_ip) found = true;
        if (!found) list.push_back(connect_ip);
    }
    return list;
}

// Хост из запроса: Host в HTTP/1.1 или :authority в HTTP/2. Нужен, чтобы
// /admin/api/web-access собрал адреса панели и кабинета по тому хосту, к
// которому подключился админ (имя узла или IP, с портом или без).
std::string request_host(const std::string& headers) {
    const QStringList lines = QString::fromStdString(headers).split(QLatin1Char('\n'));
    QString authority;
    for (QString line : lines) {
        if (line.endsWith(QLatin1Char('\r'))) line.chop(1);
        if (line.isEmpty()) continue;
        const int colon = line.indexOf(QLatin1Char(':'));
        if (colon < 0) continue;
        QString name = line.left(colon);
        int value_at = colon + 1;
        if (name.isEmpty() && line.startsWith(QLatin1Char(':'))) {
            const int next = line.indexOf(QLatin1Char(':'), 1);
            if (next < 0) continue;
            name = line.left(next);
            value_at = next + 1;
        }
        name = name.toLower();
        const QString value = line.mid(value_at).trimmed();
        if (name == QLatin1String("host") && !value.isEmpty()) return value.toStdString();
        if (name == QLatin1String(":authority") && authority.isEmpty()) authority = value;
    }
    return authority.toStdString();
}

// Внешний адрес узла для ссылок в ответах API: всегда https (TLS-порт
// :18443). Если клиент не прислал хост, берём адрес подключения, затем
// первый IP из настроек, затем первый домен. Порт из Host сохраняем как есть,
// без порта добавляем публичный (кроме 443).
std::string web_base_url(const std::string& headers) {
    std::string host = request_host(headers);
    bool valid = !host.empty() && host.size() <= 255;
    for (const unsigned char c : host) {
        if (!(std::isalnum(c) || c == '.' || c == '-' || c == ':' || c == '[' || c == ']')) {
            valid = false;
            break;
        }
    }
    if (!valid) host.clear();
    if (host.empty()) {
        host = trim(G->store.get("connect_ip"));
        if (host.empty()) {
            const auto ips = split_csv(G->store.get("ips"));
            if (!ips.empty()) host = ips.front();
        }
        if (host.empty()) host = first_domain();
    }
    const std::string port = trim(G->store.get("public_port", G->peer_port));
    if (host.find(':') == std::string::npos && !port.empty() && port != "443") host += ":" + port;
    return "https://" + host;
}

// /admin/api/web-access: данные входа в веб-панель. Только с админ-ключом
// (X-API-Key), кука панели не принимается. Отдаём адреса панели и кабинета по
// хосту текущего запроса, логин и админ-API-ключ, чтобы их можно было
// скопировать в телефон. Пароль в базе хранится только хешем, поэтому вместо
// него — has_password; задать или сменить пароль можно этим же путём:
// POST {"password":"..."}. Ни ключ, ни пароль в журнал не пишем.
bool admin_web_access(HttpCtx& q) {
    if (G->mgmt_key.empty() || q.api_key.empty() || q.api_key != G->mgmt_key)
        return reply_unauthorized(q.out);
    if (q.method == "POST") {
        const J in = q.json();
        const J* pv = in.get("password");
        if (!pv || pv->type != J::STR) {
            q.out.status = 400;
            return reply_json(q.out, "{\"error\":\"need password\"}");
        }
        const std::string next = pv->s;
        if (next.size() < 8 || next.size() > 200) {
            q.out.status = 400;
            return reply_json(q.out, "{\"error\":\"password must be 8..200 chars\"}");
        }
        G->store.set_admin_password(next);
        G->add_log("info",
                   "Пароль администратора задан через API доступа к панели: " + q.client_ip());
        q.out.extra = "Cache-Control: no-store\r\n";
        return reply_json(q.out, "{\"ok\":\"1\",\"has_password\":true}");
    }
    const std::string base = web_base_url(q.headers);
    std::string login = trim(G->store.get("admin_login"));
    if (login.empty()) login = "admin";
    const bool has_password = !trim(G->store.get("admin_hash")).empty() &&
                              !trim(G->store.get("admin_salt")).empty();
    JsonBuf o;
    o << "{\"admin_url\":" << jstr(base + "/admin") << ",\"portal_url\":" << jstr(base + "/portal")
      << ",\"login\":" << jstr(login) << ",\"api_key\":" << jstr(G->mgmt_key)
      // То же значение под старым именем: так поле читает уже собранная
      // мобильная админка. Каноническое имя — api_key.
      << ",\"key\":" << jstr(G->mgmt_key) << ",\"has_password\":" << has_password
      << ",\"password\":" << jstr(trim(G->store.get("admin_password_plain"))) << '}';
    G->log_debug("Запрошены данные входа в веб-панель: " + q.client_ip());
    q.out.extra = "Cache-Control: no-store\r\n";
    return reply_json(q.out, o.take().toStdString());
}

bool admin_password(HttpCtx& q) {
    if (!q.admin()) return reply_unauthorized(q.out);
    const J in = q.json();
    const std::string next = in.str("new");
    if (next.size() < 8 || !G->store.check_admin(in.str("old"))) {
        G->add_log("warning", "Смена пароля администратора отклонена: " + q.client_ip());
        return reply_text(q.out, 400, "bad password", "text/plain");
    }
    G->store.set_admin_password(next);
    G->add_log("info", "Пароль администратора изменён: " + q.client_ip());
    return reply_json(q.out, "{\"ok\":\"1\"}");
}

bool admin_login(HttpCtx& q) {
    const J in = q.json();
    const Gate gate = login_gate(G->store.check_admin(in.str("password")));
    if (gate == Gate::Banned) {
        G->add_log("warning",
                   "Вход в админку заблокирован на 10 минут: слишком много попыток с " +
                       q.client_ip());
        return reply_text(q.out, 429, kBanned, "text/plain; charset=utf-8");
    }
    if (gate != Gate::Ok) {
        G->add_log("warning", "Неудачный вход в админку с " + q.client_ip());
        return reply_text(q.out, 401, "Неверный пароль", "text/plain; charset=utf-8");
    }
    const std::string tok = hex_encode(random_bytes(16).data(), 16);
    set_session(tok, "admin");
    remember_cookie(tok, "admin");
    G->add_log("info", "Вход в админку выполнен: " + q.client_ip());
    q.out.extra = cookie_header(tok);
    return reply_json(q.out, "{\"ok\":\"1\"}");
}

// Ключ управления узлом — по нему мобильная админка подключается к серверу.
// В памяти он уже есть (server.cpp кладёт его в App::mgmt_key); файл
// data/management.key читаем только как запасной путь, чтобы значение не
// разошлось с тем, что записано на диске.
std::string management_key() {
    if (!G->mgmt_key.empty()) return G->mgmt_key;
    return trim(read_file(G->data_dir + "/management.key"));
}

bool admin_settings(HttpCtx& q) {
    if (!q.admin()) return reply_unauthorized(q.out);
    const std::string old_cover = cover_kind(), old_name = cover_name();
    const std::string old_host = trim(G->store.get("redirect_host"));
    const std::string old_port = G->store.get("redirect_port", "80");
    const std::string old_scheme = trim(G->store.get("redirect_scheme"));
    const std::string old_filter = cover_filter_state();
    if (q.method == "POST") {
        const J in = q.json();
        // Сначала проверяем новые поля, чтобы не применить половину настроек.
        for (const auto& kv : in.o) {
            if (kv.first == "redirect_scheme") {
                const std::string v =
                    kv.second.type == J::STR ? lower_copy(trim(kv.second.s)) : std::string("-");
                if (v != "" && v != "http" && v != "https") {
                    q.out.status = 400;
                    q.out.type = "application/json";
                    q.out.body = "{\"error\":\"bad redirect_scheme\"}";
                    return true;
                }
                continue;
            }
            // Фильтр заглушки: списки разбираются тем же кодом, что и при
            // проверке соединения, — что приняли, то и работает.
            if (kv.first == "cover_mode" || kv.first == "cover_ip_allow" ||
                kv.first == "cover_domain_allow" || kv.first == "cover_country_allow") {
                const std::string text = kv.second.type == J::STR ? kv.second.s : std::string();
                const std::string err = cover_filter_validate(kv.first, text);
                if (!err.empty()) {
                    q.out.status = 400;
                    q.out.type = "application/json";
                    q.out.body = "{\"error\":" + jstr(err).dump() + "}";
                    return true;
                }
                continue;
            }
            if (kv.first == "cover_listen_all") {
                if (kv.second.type != J::BOOL && kv.second.type != J::NUM) {
                    q.out.status = 400;
                    q.out.type = "application/json";
                    q.out.body = "{\"error\":\"bad cover_listen_all\"}";
                    return true;
                }
                continue;
            }
            if (kv.first != "cover_kind" && kv.first != "cover_name") continue;
            if (kv.second.type != J::STR ||
                (kv.first == "cover_kind" && !cover_kind_ok(kv.second.s))) {
                q.out.status = 400;
                q.out.type = "application/json";
                q.out.body = std::string("{\"error\":\"bad ") + kv.first + "\"}";
                return true;
            }
        }
        for (const auto& kv : in.o) {
            // Служебные поля только для чтения: клиент может прислать их
            // обратно, но в настройки они не попадают.
            if (kv.first == "version" || kv.first == "os" || kv.first == "uptime_seconds" ||
                kv.first == "management_key" ||
                kv.first == "swap_total_kb" || kv.first == "swap_used_kb" ||
                kv.first == "ips_list" || kv.first == "domains_list" ||
                kv.first == "cpu_cores" || kv.first == "load_avg" ||
                kv.first == "disk_total" || kv.first == "disk_used" ||
                kv.first == "mem_total_kb" || kv.first == "mem_used_kb")
                continue;
            if (kv.first == "cover_name")
                G->store.set(kv.first, utf8_truncate(one_line(kv.second.s), 64));
            else if (kv.first == "cover_kind")
                G->store.set(kv.first, kv.second.s);
            else if (kv.first == "cover_mode")
                G->store.set(kv.first, lower_copy(trim(kv.second.s)));
            else if (kv.first == "cover_ip_allow" || kv.first == "cover_domain_allow" ||
                     kv.first == "cover_country_allow")
                G->store.set(kv.first, trim(kv.second.type == J::STR ? kv.second.s : ""));
            else if (kv.first == "redirect_scheme")
                G->store.set(kv.first, lower_copy(trim(kv.second.type == J::STR ? kv.second.s : "")));
            else if (kv.second.type == J::BOOL)
                G->store.set(kv.first, kv.second.b ? "1" : "0");
            else if (kv.second.type == J::NUM)
                G->store.set(kv.first, std::to_string(kv.second.n));
            else if (kv.second.type == J::STR)
                G->store.set(kv.first, kv.second.s);
        }
        if (old_cover != cover_kind() || old_name != cover_name() ||
            old_host != trim(G->store.get("redirect_host")) ||
            old_port != G->store.get("redirect_port", "80") ||
            old_scheme != trim(G->store.get("redirect_scheme")) ||
            old_filter != cover_filter_state())
            log_cover_config();
        G->log_debug("Настройки узла изменены: " + q.client_ip());
    }
    const bool relay = G->store.get("allow_relay", "1") != "0";
    const bool exit_on = G->store.get("allow_exit", "1") != "0";
    const std::string domains_csv = G->store.get("domains");
    const std::string ips_csv = G->store.get("ips");
    const std::string connect_ip = trim(G->store.get("connect_ip"));
    const std::vector<std::string> ips_list = ips_for_panel(ips_csv, connect_ip);
    long long swap_total = 0, swap_used = 0;
    read_swap_kb(swap_total, swap_used);
    JsonBuf o;
    o << "{\"server_id\":" << jstr(G->store.get("server_id"))
      << ",\"display_name\":" << jstr(G->store.get("display_name", "node"))
      << ",\"domains\":" << jstr(domains_csv)
      << ",\"domains_list\":" << json_str_list(split_csv(domains_csv))
      << ",\"ips\":" << jstr(ips_csv) << ",\"ips_list\":" << json_str_list(ips_list)
      << ",\"profiles\":" << jstr(G->store.get("profiles", "http2_site,background_sync"))
      << ",\"allow_relay\":" << relay << ",\"allow_exit\":" << exit_on
      << ",\"public_port\":" << jstr(G->store.get("public_port", G->peer_port))
      << ",\"connect_ip\":" << jstr(connect_ip)
      << ",\"redirect_host\":" << jstr(G->store.get("redirect_host"))
      << ",\"redirect_port\":" << jstr(G->store.get("redirect_port", "80"))
      << ",\"redirect_scheme\":" << jstr(trim(G->store.get("redirect_scheme")))
      << ",\"cover_kind\":" << jstr(cover_kind())
      << ",\"cover_name\":" << jstr(cover_name())
      // Фильтр заглушки: списки отдаём ровно как сохранили, чтобы панель
      // показывала то же, что видит сервер.
      << ",\"cover_listen_all\":" << (G->store.get("cover_listen_all", "1") != "0")
      << ",\"cover_mode\":" << jstr(lower_copy(trim(G->store.get("cover_mode", "allow"))) == "deny"
                                         ? "deny"
                                         : "allow")
      << ",\"cover_ip_allow\":" << jstr(G->store.get("cover_ip_allow"))
      << ",\"cover_domain_allow\":" << jstr(G->store.get("cover_domain_allow"))
      << ",\"cover_country_allow\":" << jstr(G->store.get("cover_country_allow"))
      << ",\"update_url\":" << jstr(G->store.get("update_url", "https://llight3d.ru:18443"))
      << ",\"version\":" << jstr(std::string(kServerVersion))
      // Ключ подключения мобильной админки. Отдаём только здесь: обработчик
      // уже проверил права админа (q.admin() — X-API-Key или кука панели).
      << ",\"management_key\":" << jstr(management_key())
      << ",\"os\":" << jstr(os_name()) << ",\"uptime_seconds\":" << uptime_seconds()
      << ",\"swap_total_kb\":" << swap_total << ",\"swap_used_kb\":" << swap_used << '}';
    // В ответе есть ключ управления — браузеру и прокси кэшировать нельзя.
    q.out.extra = "Cache-Control: no-store\r\n";
    return reply_json(q.out, o.take().toStdString());
}

bool admin_filter(HttpCtx& q) {
    if (!q.admin()) return reply_unauthorized(q.out);
    if (q.method == "POST") {
        const J in = q.json();
        const std::string pd = in.str("pass_domains"), pi = in.str("pass_ips");
        const std::string ed = in.str("exit_domains"), ei = in.str("exit_ips");
        if (pd.size() > 200000 || pi.size() > 200000 || ed.size() > 200000 ||
            ei.size() > 200000) {
            G->log_warn("Фильтр отклонён: слишком длинный список адресов");
            return reply_text(q.out, 400, "Слишком длинный список");
        }
        G->store.set("filter_pass_domains", pd);
        G->store.set("filter_pass_ips", pi);
        G->store.set("filter_exit_domains", ed);
        G->store.set("filter_exit_ips", ei);
        reload_filters();
        size_t pr = 0, er = 0;
        {
            QMutexLocker lock(&G->mu);
            pr = (size_t)(G->pass_filter.domains.size() + G->pass_filter.ips.size());
            er = (size_t)(G->exit_filter.domains.size() + G->exit_filter.ips.size());
        }
        G->add_log("info", "Фильтр адресов обновлён: правил прохождения " +
                               std::to_string(pr) + ", исходящих " + std::to_string(er));
    }
    const std::string pd = G->store.get("filter_pass_domains");
    const std::string pi = G->store.get("filter_pass_ips");
    const std::string ed = G->store.get("filter_exit_domains");
    const std::string ei = G->store.get("filter_exit_ips");
    uint64_t pb = 0, eb = 0;
    int pr = 0, er = 0;
    {
        QMutexLocker lock(&G->mu);
        pb = G->pass_blocked;
        eb = G->exit_blocked;
        pr = (int)(G->pass_filter.domains.size() + G->pass_filter.ips.size());
        er = (int)(G->exit_filter.domains.size() + G->exit_filter.ips.size());
    }
    JsonBuf o;
    o << "{\"pass_domains\":" << jstr(pd) << ",\"pass_ips\":" << jstr(pi)
      << ",\"exit_domains\":" << jstr(ed) << ",\"exit_ips\":" << jstr(ei)
      << ",\"pass_blocked\":" << pb << ",\"exit_blocked\":" << eb
      << ",\"pass_rules\":" << pr << ",\"exit_rules\":" << er << '}';
    return reply_json(q.out, o.take().toStdString());
}

bool admin_clients(HttpCtx& q) {
    if (!q.admin()) return reply_unauthorized(q.out);
    if (q.method == "POST") {
        const J in = q.json();
        int n = (int)in.num("slots", 1);
        if (n < 1) n = 1;
        const auto c = G->store.create_client(in.str("username"), in.str("password"),
                                              in.str("note"));
        const auto slot_rows = G->store.add_slots(c.id, n);
        JsonBuf o;
        o << "{\"client\":" << client_view_json(c) << ",\"keys\":[";
        for (size_t i = 0; i < slot_rows.size(); i++) {
            if (i) o << ',';
            uint8_t sec[32];
            std::memcpy(sec, slot_rows[i].secret.data(), 32);
            o << jstr(format_key(slot_rows[i].public_id, sec));
        }
        o << "]}";
        G->log_info("Создан клиент " + c.username + " со слотами: " +
                    std::to_string(slot_rows.size()));
        return reply_json(q.out, o.take().toStdString());
    }
    const auto clients = G->store.clients();
    JsonBuf o;
    o << '[';
    for (size_t i = 0; i < clients.size(); i++) {
        if (i) o << ',';
        o << client_view_json(clients[i]);
    }
    o << ']';
    return reply_json(q.out, o.take().toStdString());
}

// Переименование админом и/или локальная заметка. Заметка остаётся только
// в админских ответах, в кабинет и клиенты не уходит. Пустая строка
// снимает переименование/заметку. Слот — по public_id, либо все слоты
// клиента по id.
bool admin_client_label(HttpCtx& q) {
    if (!q.admin()) return reply_unauthorized(q.out);
    const J in = q.json();
    const J* av = in.get("admin_label");
    const J* nv = in.get("admin_note");
    if (!av && !nv) {
        q.out.status = 400;
        return reply_json(q.out, "{\"error\":\"no fields\"}");
    }
    bool has_admin = false, has_note = false;
    std::string admin_label, admin_note;
    if (av) {
        if (av->type != J::STR) {
            q.out.status = 400;
            return reply_json(q.out, "{\"error\":\"bad admin_label\"}");
        }
        admin_label = clean_label(av->s, 32);
        has_admin = true;
    }
    if (nv) {
        if (nv->type != J::STR) {
            q.out.status = 400;
            return reply_json(q.out, "{\"error\":\"bad admin_note\"}");
        }
        admin_note = clean_label(nv->s, 200);
        has_note = true;
    }
    bool ok = false;
    const std::string pub = in.str("public_id");
    if (!pub.empty()) {
        ok = G->store.set_slot_admin(pub, has_admin ? &admin_label : nullptr,
                                     has_note ? &admin_note : nullptr);
    } else {
        const int64_t id = in.num("id");
        if (id <= 0) {
            q.out.status = 400;
            q.out.type = "application/json";
            q.out.body = "{\"error\":\"need public_id or id\"}";
            return true;
        }
        ok = G->store.set_client_slots_admin(id, has_admin ? &admin_label : nullptr,
                                             has_note ? &admin_note : nullptr);
    }
    if (!ok) {
        q.out.status = 404;
        q.out.type = "application/json";
        q.out.body = "{\"error\":\"not found\"}";
        return true;
    }
    G->log_debug("Админ изменил имя или заметку подключения: " + q.client_ip());
    return reply_ok(q.out);
}

bool admin_client_delete(HttpCtx& q) {
    if (!q.admin()) return reply_unauthorized(q.out);
    const J in = q.json();
    const int64_t id = in.num("id");
    const auto slot_rows = G->store.slots_for(id);
    if (!G->store.delete_client(id)) return reply_text(q.out, 404, "нет такого клиента", "text/plain");
    G->log_info("Удалён клиент id=" + std::to_string(id) + ", слотов " +
                std::to_string(slot_rows.size()));
    QMutexLocker lock(&G->mu);
    for (auto it = G->chains.begin(); it != G->chains.end();) {
        bool drop = false;
        for (const auto& sl : slot_rows)
            if (it->second.slot == sl.public_id) drop = true;
        if (drop) it = G->chains.erase(it);
        else ++it;
    }
    return reply_ok(q.out);
}

bool admin_slot_delete(HttpCtx& q) {
    if (!q.admin()) return reply_unauthorized(q.out);
    const J in = q.json();
    const std::string pub = in.str("public_id");
    if (!G->store.delete_slot(pub)) return reply_text(q.out, 404, "нет такого слота", "text/plain");
    G->log_info("Удалён слот: " + q.client_ip());
    QMutexLocker lock(&G->mu);
    for (auto it = G->chains.begin(); it != G->chains.end();) {
        if (it->second.slot == pub) it = G->chains.erase(it);
        else ++it;
    }
    return reply_ok(q.out);
}

bool admin_slots_add(HttpCtx& q) {
    if (!q.admin()) return reply_unauthorized(q.out);
    const J in = q.json();
    const int n = (int)in.num("slots", 1);
    const auto slot_rows = G->store.add_slots(in.num("client_id"), n < 1 ? 1 : n);
    JsonBuf o;
    o << "{\"keys\":[";
    for (size_t i = 0; i < slot_rows.size(); i++) {
        if (i) o << ',';
        uint8_t sec[32];
        std::memcpy(sec, slot_rows[i].secret.data(), 32);
        o << jstr(format_key(slot_rows[i].public_id, sec));
    }
    o << "]}";
    G->log_info("Добавлены слоты клиенту id=" +
                std::to_string((long long)in.num("client_id")) + ": " +
                std::to_string(slot_rows.size()) + " шт.");
    return reply_json(q.out, o.take().toStdString());
}

bool admin_dashboard(HttpCtx& q) {
    if (!q.admin()) return reply_unauthorized(q.out);
    const double cpu = cpu_percent();
    long long mem_total = 0, mem_avail = 0;
    read_mem_kb(mem_total, mem_avail);
    unsigned long long disk_total = 0, disk_used = 0;
    read_disk_bytes(disk_total, disk_used);
    long long swap_total = 0, swap_used = 0;
    read_swap_kb(swap_total, swap_used);
    const std::string configured_ips = G->store.get("ips");
    const std::string configured_domains = G->store.get("domains");
    const std::string connect_ip = trim(G->store.get("connect_ip"));
    const std::vector<std::string> ips_list = ips_for_panel(configured_ips, connect_ip);
    const QHash<QString, SlotIndexEntry> idx = slot_index();
    const int64_t server_now = now_unix();
    JsonBuf o;
    o << "{\"server_id\":" << jstr(G->store.get("server_id"))
      << ",\"display_name\":" << jstr(G->store.get("display_name", "node"))
      << ",\"version\":" << jstr(std::string(kServerVersion)) << ",\"os\":" << jstr(os_name())
      << ",\"cpu_cores\":" << (long long)sysconf(_SC_NPROCESSORS_ONLN)
      << ",\"load_avg\":" << jstr(load_avg_text()) << ",\"uptime_seconds\":" << uptime_seconds()
      << ",\"domains\":" << jstr(configured_domains)
      << ",\"domains_list\":" << json_str_list(split_csv(configured_domains))
      << ",\"ips\":" << jstr(configured_ips) << ",\"ips_list\":" << json_str_list(ips_list)
      << ",\"connect_ip\":" << jstr(connect_ip)
      << ",\"public_port\":" << jstr(G->store.get("public_port", G->peer_port))
      << ",\"time_unix\":" << server_now << ",\"time_utc\":" << jstr(iso_utc(server_now))
      << ",\"tz\":\"UTC\",\"cpu\":" << cpu << ",\"mem_total_kb\":" << mem_total
      << ",\"mem_used_kb\":" << (mem_total - mem_avail) << ",\"swap_total_kb\":" << swap_total
      << ",\"swap_used_kb\":" << swap_used << ",\"disk_total\":" << disk_total
      << ",\"disk_used\":" << disk_used << ",\"chains\":[";
    {
        QMutexLocker lock(&G->mu);
        bool first = true;
        for (const auto& kv : G->chains) {
            if (!first) o << ',';
            first = false;
            chain_json_fields(o, kv.second, hex_encode(kv.second.id.data(), 16), idx, G->geo,
                              G->slots_live);
        }
        o << "],\"chain_count\":" << G->chains.size() << ",\"up_bytes\":" << G->total_up
          << ",\"down_bytes\":" << G->total_down << ",\"up_bps\":" << G->up_bps
          << ",\"down_bps\":" << G->down_bps << ",\"series\":[";
        for (size_t i = 0; i < G->series.size(); i++) {
            if (i) o << ',';
            o << '[' << G->series[i].up << ',' << G->series[i].down << ']';
        }
        // Последние записи журнала в той же форме, что /admin/api/log:
        // панели не нужно делать отдельный запрос на обзор.
        o << "],\"log\":[";
        const qsizetype from = G->log.size() > 40 ? G->log.size() - 40 : 0;
        for (qsizetype i = from; i < G->log.size(); i++) {
            if (i > from) o << ',';
            write_log_entry(o, G->log[i]);
        }
        o << ']';
    }
    o << '}';
    q.out.extra = "Cache-Control: no-store\r\n";
    return reply_json(q.out, o.take().toStdString());
}

bool admin_chains(HttpCtx& q) {
    if (!q.admin()) return reply_unauthorized(q.out);
    const QHash<QString, SlotIndexEntry> idx = slot_index();
    JsonBuf o;
    o << '[';
    {
        QMutexLocker lock(&G->mu);
        bool first = true;
        for (const auto& kv : G->chains) {
            if (!first) o << ',';
            first = false;
            chain_json_fields(o, kv.second, hex_encode(kv.second.id.data(), 16), idx, G->geo,
                              G->slots_live);
        }
    }
    o << ']';
    return reply_json(q.out, o.take().toStdString());
}

// /admin/api/log с необязательными фильтрами:
//   ?level=warn,error   — только эти уровни (можно повторять param);
//   ?limit=200          — последние N записей уже после отбора.
// Работают и короткие имена: debug/dbg, info, warning/warn, error/err,
// critical/crit, all.
bool admin_log(HttpCtx& q) {
    if (!q.admin()) return reply_unauthorized(q.out);
    std::string query;
    const auto qmark = q.path.find('?');
    if (qmark != std::string::npos) query = q.path.substr(qmark + 1);
    QSet<QString> levels;
    long long limit = 0;
    std::string bad;
    const QList<QString> pairs =
        QString::fromStdString(query).split(QLatin1Char('&'), Qt::KeepEmptyParts);
    for (const QString& pair : pairs) {
        if (pair.isEmpty()) continue;
        const int eq = pair.indexOf(QLatin1Char('='));
        const std::string key =
            url_decode((eq < 0 ? pair : pair.left(eq)).toStdString());
        const std::string val =
            eq < 0 ? std::string() : url_decode(pair.mid(eq + 1).toStdString());
        if (key == "level" || key == "levels") {
            QString cur;
            auto flush = [&] {
                if (cur.isEmpty()) return;
                const std::string lv = log_level_canon(cur.toStdString());
                if (lv.empty()) bad = "bad level: " + cur.toStdString();
                else if (lv != "all") levels.insert(QString::fromStdString(lv));
                cur.clear();
            };
            for (const char ch : val) {
                const QChar c = QLatin1Char(ch);
                if (c == QLatin1Char(',') || c == QLatin1Char('|') || c == QLatin1Char(' ') ||
                    c == QLatin1Char('+'))
                    flush();
                else
                    cur += c;
            }
            flush();
        } else if (key == "limit" || key == "count" || key == "n" || key == "tail") {
            char* end = nullptr;
            const long long n = std::strtoll(val.c_str(), &end, 10);
            if (val.empty() || (end && *end) || n < 0) bad = "bad limit";
            else limit = n;
        }
    }
    if (!bad.empty()) {
        JsonBuf o;
        o << "{\"error\":" << jstr(bad) << '}';
        q.out.status = 400;
        return reply_json(q.out, o.take().toStdString());
    }
    if (limit > 2000) limit = 2000;
    // Копируем нужные записи под блокировкой: после неё журнал может
    // пополниться, и указатели на элементы кольца станут недействительными.
    QVector<LogEntry> rows;
    {
        QMutexLocker lock(&G->mu);
        for (auto it = G->log.crbegin(); it != G->log.crend(); ++it) {
            if (!levels.isEmpty() && !levels.contains(QString::fromStdString(it->level)))
                continue;
            rows.push_back(*it);
            if (limit > 0 && (long long)rows.size() >= limit) break;
        }
    }
    JsonBuf o;
    o << '[';
    for (size_t i = rows.size(); i > 0; i--) {
        if (i != rows.size()) o << ',';
        write_log_entry(o, rows[i - 1]);
    }
    o << ']';
    q.out.extra = "Cache-Control: no-store\r\n";
    return reply_json(q.out, o.take().toStdString());
}

bool admin_qr(HttpCtx& q) {
    if (!q.admin()) return reply_unauthorized(q.out);
    std::string want;
    const auto pos = q.path.find("slot=");
    if (pos != std::string::npos) want = q.path.substr(pos + 5);
    const auto amp = want.find('&');
    if (amp != std::string::npos) want = want.substr(0, amp);
    const SlotRow sl = G->store.slot_by_public(want);
    if (sl.secret.size() != 32) return reply_text(q.out, 404, "not found", "text/plain");
    uint8_t sec[32];
    std::memcpy(sec, sl.secret.data(), 32);
    q.out.type = "image/svg+xml";
    q.out.body = qr_svg(format_key(sl.public_id, sec));
    q.out.extra = "Cache-Control: no-cache\r\n";
    return true;
}

bool management_health(HttpCtx& q) {
    if (q.api_key != G->mgmt_key) return reply_unauthorized(q.out);
    q.out.body = std::string("{\"ok\":\"1\",\"server_id\":\"") +
                 G->store.get("server_id") + "\"}";
    return true;
}

}  // namespace

// Обрабатывает /admin/api/* (кроме version/update — они в update.cpp).
// Возвращает false, если путь не админский.
bool admin_api_handle(HttpCtx& q) {
    if (q.path == "/v1/health") return management_health(q);
    if (q.path.rfind("/admin/api/", 0) != 0 && q.path != "/admin/api") return false;

    if (q.path == "/admin/api/password" && q.method == "POST") return admin_password(q);
    if (q.path == "/admin/api/login" && q.method == "POST") return admin_login(q);
    if (q.path == "/admin/api/web-access") return admin_web_access(q);
    if (q.path == "/admin/api/settings") return admin_settings(q);
    if (q.path == "/admin/api/filter") return admin_filter(q);
    if (q.path == "/admin/api/clients") return admin_clients(q);
    if (q.path == "/admin/api/clients/label" && q.method == "POST")
        return admin_client_label(q);
    if (q.path == "/admin/api/clients/delete" && q.method == "POST")
        return admin_client_delete(q);
    if (q.path == "/admin/api/slots/delete" && q.method == "POST") return admin_slot_delete(q);
    if (q.path == "/admin/api/slots" && q.method == "POST") return admin_slots_add(q);
    if (q.path == "/admin/api/dashboard") return admin_dashboard(q);
    if (q.path == "/admin/api/chains") return admin_chains(q);
    if (q.path == "/admin/api/log" || q.path.rfind("/admin/api/log?", 0) == 0)
        return admin_log(q);
    if (q.path.rfind("/admin/api/qr", 0) == 0) return admin_qr(q);
    return false;
}

}  // namespace mpx
