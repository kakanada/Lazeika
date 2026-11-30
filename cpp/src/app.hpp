#pragma once
// Общее состояние процесса: настройки, цепочки, счётчики, журнал, сессии.
//
// Контейнеры горячего пути (chains, slots_live, series) оставлены std: поиск
// по ним идёт на каждый кадр MPX1, а QString-ключ давал бы лишнюю аллокацию.
// Редкие структуры (cookies, журнал, access_last, фильтры) — на Qt.
#include "crypto.hpp"
#include "logging.hpp"
#include "store.hpp"
#include "util.hpp"

#include <QHash>
#include <QMutex>
#include <QString>
#include <QVector>

#include <array>
#include <chrono>
#include <cstdint>
#include <deque>
#include <map>
#include <string>
#include <vector>

namespace mpx {

struct App {
    Store store;
    std::string data_dir;
    std::string web_root;
    std::string peer_port = "18443";
    bool insecure = true;
    std::string mgmt_key;
    QMutex mu;
    QHash<QString, QString> cookies;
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
    // Горячий путь (поиск на каждый кадр) — std::map, см. комментарий сверху.
    std::map<std::string, Chain> chains;
    uint64_t total_up = 0;
    uint64_t total_down = 0;
    uint64_t snap_up = 0;
    uint64_t snap_down = 0;
    uint64_t up_bps = 0;
    uint64_t down_bps = 0;
    std::chrono::steady_clock::time_point rate_at{};
    struct RatePoint {
        uint64_t up = 0, down = 0;
    };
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
    // Списки фильтра адресов: правил немного, Qt-строки удобнее в разборе.
    struct NetFilter {
        QVector<QString> domains;
        QVector<QString> ips;
    };
    NetFilter pass_filter, exit_filter;
    uint64_t pass_blocked = 0;
    uint64_t exit_blocked = 0;

    // Журнал — подробный, с уровнями. Тело записи никогда не содержит ключей,
    // паролей, cookie и содержимого слотов: только адреса, профили, причины.
    // Пишем в кольцо (2000 записей) и в stderr/journald в виде
    // `[INFO] 2026-11-30T02:00:00Z сообщение`.
    QVector<LogEntry> log;
    void add_log(const std::string& level, const std::string& msg);
    void log_debug(const std::string& m) { add_log("debug", m); }
    void log_info(const std::string& m) { add_log("info", m); }
    void log_warn(const std::string& m) { add_log("warning", m); }
    void log_error(const std::string& m) { add_log("error", m); }
    void log_critical(const std::string& m) { add_log("critical", m); }

    // Доступ к страницам и API — debug. Опрос панели (dashboard/log/clients)
    // идёт каждые ~3 секунды, поэтому одинаковый запрос с того же IP пишем в
    // журнал не чаще раза в минуту, иначе подробности вытеснят предупреждения.
    QHash<QString, int64_t> access_last;
    void log_access(const std::string& method, const std::string& path, int status,
                    long long ms, const std::string& via);
};

extern App* G;

}  // namespace mpx
