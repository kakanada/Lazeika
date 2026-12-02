#include "client_common.hpp"
#include "client_settings.hpp"
#include "client_log.hpp"
#include "client_chains.hpp"

State* S = nullptr;

QString dataDir() {
    QString roaming = qEnvironmentVariable("APPDATA");
    if (roaming.isEmpty()) roaming = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    return roaming + "/myproxy";
}

// Файлы настроек могут быть сохранены редактором с BOM — разборщик JSON
// такой префикс не понимает.
QByteArray withoutBom(QByteArray raw) {
    if (raw.startsWith("\xEF\xBB\xBF")) raw.remove(0, 3);
    return raw;
}
AppSettings GSettings;
std::mutex settingsMu;

QString settingsPath() { return dataDir() + "/settings.json"; }

void loadAppSettings() {
    QFile f(settingsPath());
    if (!f.open(QIODevice::ReadOnly)) return;
    bool ok = false;
    mpx::J j = mpx::J::parse(withoutBom(f.readAll()).toStdString(), &ok);
    if (!ok) return;
    std::lock_guard<std::mutex> g(settingsMu);
    GSettings.autostart = j.flag("autostart", false);
    GSettings.connectOnStart = j.flag("connect_on_start", false);
    if (j.get("allow_bypass")) {
        GSettings.allowBypass = j.flag("allow_bypass", true);
        GSettings.allowBypassSet = true;
    }
    if (j.get("reannounce_sec")) {
        int sec = (int)j.num("reannounce_sec", 60);
        if (sec < 15) sec = 15;
        if (sec > 600) sec = 600;
        GSettings.reannounce = sec;
        GSettings.reannounceSet = true;
    }
    QString host = QString::fromStdString(j.str("ping_host"));
    if (!host.trimmed().isEmpty()) GSettings.pingHost = host.trimmed();
    QString profile = QString::fromStdString(j.str("time_profile"));
    if (!profile.trimmed().isEmpty()) GSettings.timeProfile = profile.trimmed();
    GSettings.maskLocale = j.flag("mask_locale", true);
    GSettings.maskBrowsers = j.flag("mask_browsers", true);
    GSettings.maskEnv = j.flag("mask_env", true);
    GSettings.logPath = QString::fromStdString(j.str("log_path"));
    int mb = (int)j.num("log_max_mb", 1);
    if (mb < 1) mb = 1;
    if (mb > 512) mb = 512;
    GSettings.logMaxBytes = (qint64)mb * 1024 * 1024;
}

void saveAppSettings() {
    AppSettings s;
    { std::lock_guard<std::mutex> g(settingsMu); s = GSettings; }
    mpx::J j = mpx::jobj({{"autostart", mpx::jbool(s.autostart)},
                          {"connect_on_start", mpx::jbool(s.connectOnStart)},
                          {"allow_bypass", mpx::jbool(s.allowBypass)},
                          {"reannounce_sec", mpx::jnum(s.reannounce)},
                          {"ping_host", mpx::jstr(s.pingHost.toStdString())},
                          {"time_profile", mpx::jstr(s.timeProfile.toStdString())},
                          {"mask_locale", mpx::jbool(s.maskLocale)},
                          {"mask_browsers", mpx::jbool(s.maskBrowsers)},
                          {"mask_env", mpx::jbool(s.maskEnv)},
                          {"log_path", mpx::jstr(s.logPath.toStdString())},
                          {"log_max_mb", mpx::jnum((int)(s.logMaxBytes / (1024 * 1024)))}});
    QDir().mkpath(dataDir());
    QFile f(settingsPath());
    if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) f.write(j.dump().c_str());
}
QStringList jstrings(const mpx::J* v) {
    QStringList out;
    if (!v) return out;
    for (auto& item : v->a)
        if (!item.s.empty()) out << QString::fromStdString(item.s);
    return out;
}

QStringList jlines(const mpx::J* v) {
    QStringList out;
    if (!v) return out;
    for (auto& item : v->a)
        if (item.type == mpx::J::STR) out << QString::fromStdString(item.s);
    return out;
}

mpx::J jlist(const QStringList& xs) {
    std::vector<mpx::J> a;
    for (const QString& s : xs) a.push_back(mpx::jstr(s.toStdString()));
    return mpx::jarr(std::move(a));
}

// Перезапуск после аварии: настройка живёт в config.json рядом с маршрутами.
// Атомарная, потому что её читают и окно, и сторож прокси из другого процесса.
static std::atomic<bool> g_restartOnCrash{true};
bool restartOnCrash() { return g_restartOnCrash.load(); }
void setRestartOnCrash(bool on) { g_restartOnCrash.store(on); }

// Сторожу State недоступен, поэтому он читает один этот ключ из файла.
// Файла нет или он битый — поведение по умолчанию (перезапускать).
bool restartOnCrashFromConfig() {
    QFile f(dataDir() + "/config.json");
    if (!f.open(QIODevice::ReadOnly)) return true;
    bool ok = false;
    mpx::J j = mpx::J::parse(withoutBom(f.readAll()).toStdString(), &ok);
    if (!ok) return true;
    return j.flag("restart_on_crash", true);
}
void save_state() {
    std::vector<ServerInfo> servers;
    std::vector<ChainCfg> chains;
    QString peer;
    int reannounce = 60;
    int rotate_sec = 0;
    int mux_conn = 3;
    bool bypass = true, insecure = true;
    {
        std::lock_guard<std::mutex> g(S->mu);
        servers = S->servers;
        chains = S->chains;
        peer = S->peer;
        reannounce = S->reannounce;
        rotate_sec = S->rotate_sec;
        mux_conn = S->mux_conn;
        bypass = S->bypass_global;
        insecure = S->insecure;
    }
    std::vector<mpx::J> sarr, carr;
    for (const auto& s : servers) {
        std::vector<std::pair<std::string, mpx::J>> fields = {{"server_id", mpx::jstr(s.id.toStdString())},
                                      {"name", mpx::jstr(s.name.toStdString())},
                                      {"domains", jlist(s.domains)},
                                      {"slot_public", mpx::jstr(s.slot.toStdString())},
                                      {"slot_key", mpx::jstr(s.key.toStdString())},
                                      {"port", mpx::jstr(s.port.toStdString())}};
        // Необязательное поле; без него config.json остаётся прежним.
        if (!s.connect_ip.trimmed().isEmpty())
            fields.push_back({"connect_ip", mpx::jstr(s.connect_ip.trimmed().toStdString())});
        sarr.push_back(mpx::jobj(std::move(fields)));
    }
    for (const auto& c : chains) {
        std::vector<mpx::J> hops;
        for (const auto& h : c.hops) {
            std::vector<mpx::J> choices;
            auto src = h.choices;
            if (src.empty() && !h.server_id.isEmpty()) src.push_back({h.server_id, h.domain});
            for (const auto& ch : src)
                choices.push_back(mpx::jobj({{"server_id", mpx::jstr(ch.server_id.toStdString())},
                                              {"domain", mpx::jstr(ch.domain.toStdString())},
                                              {"slot", mpx::jstr(ch.slot.toStdString())}}));
            hops.push_back(mpx::jobj({{"server_id", mpx::jstr(h.server_id.toStdString())},
                                       {"domain", mpx::jstr(h.domain.toStdString())},
                                       {"pick", mpx::jnum(h.pick)},
                                       {"skip_mode", mpx::jstr(h.skip_mode.toStdString())},
                                       {"max_skip_n", mpx::jnum(h.max_n)},
                                       {"max_skip_m", mpx::jnum(h.max_m)},
                                       {"servers", mpx::jarr(std::move(choices))}}));
        }
        std::vector<std::pair<std::string, mpx::J>> cf = {
            {"name", mpx::jstr(c.name.toStdString())},
            {"id", mpx::jstr(c.id_hex.toStdString())},
            {"skip_mode", mpx::jstr(c.skip_mode.toStdString())},
            {"max_skip_n", mpx::jnum(c.max_n)},
            {"max_skip_m", mpx::jnum(c.max_m)},
            {"fallback", mpx::jbool(c.fallback)},
            // Включена ли цепочка: выключенная не используется для трафика,
            // но остаётся в конфиге со всеми настройками.
            {"enabled", mpx::jbool(c.enabled)},
            // DNS-запросы через эту цепочку (галочка в «Забирает»). Старые
            // конфиги поля не имеют — тогда false, то есть как раньше.
            {"entry", mpx::jobj({{"apps", jlist(c.entry.apps)},
                                  {"domains", jlist(c.entry.domains)},
                                  {"ips", jlist(c.entry.ips)},
                                  {"dns", mpx::jbool(c.dns_via_chain)}})},
            {"hops", mpx::jarr(std::move(hops))}};
        // Необязательное поле: без него config.json остаётся прежним.
        if (c.profile != "auto" && coverProfileKnown(c.profile))
            cf.push_back({"profile", mpx::jstr(c.profile.toStdString())});
        carr.push_back(mpx::jobj(std::move(cf)));
    }
    mpx::J root = mpx::jobj({{"servers", mpx::jarr(std::move(sarr))},
                             {"chains", mpx::jarr(std::move(carr))},
                             {"peer_port", mpx::jstr(peer.toStdString())},
                             {"reannounce_sec", mpx::jnum(reannounce)},
                             {"rotate_sec", mpx::jnum(rotate_sec)},
                             {"mux_conn", mpx::jnum(mux_conn)},
                             {"bypass_global", mpx::jbool(bypass)},
                             {"insecure_tls", mpx::jbool(insecure)},
                             // Поднимать ли клиент заново после аварийной смерти
                             // (переключатель в настройках окна).
                             {"restart_on_crash", mpx::jbool(restartOnCrash())}});
    QDir().mkpath(dataDir());
    QFile f(dataDir() + "/config.json");
    if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) f.write(root.dump().c_str());
}

void load_state() {
    QFile f(dataDir() + "/config.json");
    if (!f.open(QIODevice::ReadOnly)) return;
    bool ok = false;
    mpx::J j = mpx::J::parse(withoutBom(f.readAll()).toStdString(), &ok);
    if (!ok) return;
    std::lock_guard<std::mutex> g(S->mu);
    S->servers.clear();
    S->chains.clear();
    const mpx::J* servers = j.get("servers");
    if (servers) {
        for (auto& s : servers->a) {
            ServerInfo info;
            info.id = QString::fromStdString(s.str("server_id"));
            info.name = QString::fromStdString(s.str("name"));
            info.domains = jstrings(s.get("domains"));
            if (info.domains.isEmpty() && !s.str("domain").empty()) info.domains << QString::fromStdString(s.str("domain"));
            info.slot = QString::fromStdString(s.str("slot_public"));
            info.key = QString::fromStdString(s.str("slot_key"));
            info.port = QString::fromStdString(s.str("port"));
            info.connect_ip = QString::fromStdString(s.str("connect_ip"));
            if (info.connect_ip.trimmed().isEmpty()) info.connect_ip = QString::fromStdString(s.str("ip"));
            info.connect_ip = info.connect_ip.trimmed();
            if (!info.id.isEmpty()) S->servers.push_back(info);
        }
    }
    const mpx::J* chains = j.get("chains");
    if (chains) {
        for (auto& c : chains->a) {
            ChainCfg cfg;
            cfg.uid = S->next_uid++;
            cfg.name = QString::fromStdString(c.str("name"));
            if (cfg.name.startsWith("Цепочка ")) {
                bool num = false;
                cfg.name.mid(8).toInt(&num);
                if (num) cfg.name = "Маршрут " + cfg.name.mid(8);
            }
            if (cfg.name.isEmpty()) cfg.name = "Маршрут " + QString::number(cfg.uid);
            cfg.id_hex = QString::fromStdString(c.str("id"));
            mpx::Bytes raw = mpx::hex_decode(cfg.id_hex.toStdString());
            if (raw.size() == 16) {
                std::memcpy(cfg.live.data(), raw.data(), 16);
                cfg.live_ok = true;
            }
            cfg.fallback = c.flag("fallback", false);
            cfg.enabled = c.flag("enabled", true);
            cfg.skip_mode = QString::fromStdString(c.str("skip_mode", "auto"));
            cfg.max_n = (int)c.num("max_skip_n", 1);
            cfg.max_m = (int)c.num("max_skip_m", 2);
            cfg.profile = coverProfileNormalized(QString::fromStdString(c.str("profile", "auto")));
            if (const mpx::J* e = c.get("entry")) {
                cfg.entry.apps = jlines(e->get("apps"));
                cfg.entry.domains = jlines(e->get("domains"));
                cfg.entry.ips = jlines(e->get("ips"));
                cfg.dns_via_chain = e->flag("dns", false);
            }
            if (const mpx::J* hops = c.get("hops")) {
                for (auto& h : hops->a) {
                    ChainCfg::Hop hop;
                    hop.server_id = QString::fromStdString(h.str("server_id"));
                    hop.domain = QString::fromStdString(h.str("domain"));
                    hop.pick = (int)h.num("pick", 0);
                    hop.skip_mode = QString::fromStdString(h.str("skip_mode"));
                    if (hop.skip_mode.isEmpty()) hop.skip_mode = cfg.skip_mode;
                    hop.max_n = h.get("max_skip_n") ? (int)h.num("max_skip_n", cfg.max_n) : cfg.max_n;
                    hop.max_m = h.get("max_skip_m") ? (int)h.num("max_skip_m", cfg.max_m) : cfg.max_m;
                    if (const mpx::J* ss = h.get("servers")) {
                        for (auto& ch : ss->a) {
                            ChainCfg::Hop::Choice choice;
                            choice.server_id = QString::fromStdString(ch.str("server_id"));
                            choice.domain = QString::fromStdString(ch.str("domain"));
                            choice.slot = QString::fromStdString(ch.str("slot"));
                            if (!choice.server_id.isEmpty()) hop.choices.push_back(choice);
                        }
                    }
                    hop.sync();
                    if (!hop.server_id.isEmpty()) cfg.hops.push_back(hop);
                }
            }
            S->chains.push_back(cfg);
        }
    }
    if (!j.str("peer_port").empty()) S->peer = QString::fromStdString(j.str("peer_port"));
    if (j.get("reannounce_sec")) S->reannounce = (int)j.num("reannounce_sec", 60);
    if (j.get("rotate_sec")) S->rotate_sec = (int)j.num("rotate_sec", 0);
    // Сколько независимых TLS-соединений держать на цепочку (задача 3).
    if (j.get("mux_conn")) S->mux_conn = (int)j.num("mux_conn", 3);
    if (S->mux_conn < 2) S->mux_conn = 2;
    if (S->mux_conn > 6) S->mux_conn = 6;
    if (j.get("bypass_global")) S->bypass_global = j.flag("bypass_global", true);
    // Перезапускать ли клиент после аварии. Старый config.json поля не имеет —
    // тогда включено, как и раньше (просто раньше перезапуска не было вовсе).
    setRestartOnCrash(j.flag("restart_on_crash", true));
    // Поля tun_mode и tun_unknown из прежних сборок здесь намеренно не
    // читаются: что забирать в туннель, решают только правила маршрутов
    // («Забирает»). Старый config.json с этими ключами читается без ошибок —
    // неизвестные поля пропускаются.
    if (S->reannounce < 15) S->reannounce = 15;
}
ServerInfo server_from_text(const QString& text) {
    ServerInfo info;
    for (const QString& line : text.split('\n')) {
        auto p = line.trimmed().split('=');
        if (p.size() < 2) continue;
        QString v = p.mid(1).join("=").trimmed();
        if (p[0] == "server_id") info.id = v;
        if (p[0] == "name") info.name = v;
        if (p[0] == "domain") info.domains = v.split(',', Qt::SkipEmptyParts);
        if (p[0] == "slot_public") info.slot = v;
        if (p[0] == "slot_key") info.key = v;
        if (p[0] == "port") info.port = v;
        if (p[0] == "ip" || p[0] == "connect_ip") info.connect_ip = v;
    }
    for (QString& d : info.domains) d = d.trimmed();
    info.connect_ip = info.connect_ip.trimmed();
    return info;
}

void upsert_server(ServerInfo info) {
    if (info.id.isEmpty() || info.key.isEmpty()) return;
    std::lock_guard<std::mutex> g(S->mu);
    for (auto& s : S->servers) {
        if (s.id == info.id && s.slot == info.slot) {
            // Повторный импорт старого ключа не должен терять адрес подключения.
            if (info.connect_ip.isEmpty()) info.connect_ip = s.connect_ip;
            s = info;
            return;
        }
    }
    S->servers.push_back(info);
}