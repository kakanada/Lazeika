#pragma once
// Общие типы состояния Windows-клиента: сервер, правило обхода, цепочка,
// общее состояние процесса. Здесь нет функций — только данные, чтобы модули
// могли ссылаться на них, не завися друг от друга.

#include "client_common.hpp"

struct ServerInfo {
    QString id, slot, key, port, name;
    QStringList domains;
    // Необязательный адрес для TCP, если у узла нет DNS. TLS-имя (SNI),
    // :authority и проверка сертификата при этом остаются по домену.
    QString connect_ip;
    QString title() const {
        if (!name.trimmed().isEmpty()) return name.trimmed();
        return domains.isEmpty() ? id : domains.first();
    }
};

struct Rule {
    QStringList apps, domains, ips;
};

enum class Face { Off, Init, Stale, Live };

struct ChainCfg {
    int uid = 0;
    QString name;
    QString id_hex, prev_hex, sig;
    bool live_ok = false;
    std::array<uint8_t, 16> live{};
    QString skip_mode = "auto";
    // Профиль маскировки объявления: auto — узел выбирает сам.
    QString profile = "auto";
    // Профиль, который узел подтвердил в ack (в «авто» — его выбор). От него
    // зависят TLS-отпечаток и размеры записей на проводе.
    QString eff_profile;
    // Версия протокола этого соединения: 0 — ещё не знаем, 1 — прежний
    // одиночный POST, 2 — общее соединение (H2Mux). В config.json не пишется.
    int proto = 0;
    int max_n = 1;
    int max_m = 2;
    bool enabled = true;
    bool fallback = false;
    Rule entry;
    struct Hop {
        struct Choice { QString server_id, domain, slot; };
        QString server_id, domain, slot;
        QString skip_mode = "auto";
        int max_n = 1;
        int max_m = 2;
        QString live_ip, live_for;
        std::vector<Choice> choices;
        int pick = 0;
        // Последний выбор, на котором ротация не удалась: его пропускаем,
        // пока не истечёт срок (потом снова пробуем — узел мог ожить).
        int bad_pick = -1;
        std::chrono::steady_clock::time_point bad_until{};
        void sync() {
            if (choices.empty() && !server_id.isEmpty()) choices.push_back({server_id, domain, slot});
            if (choices.empty()) return;
            if (pick < 0) pick = 0;
            pick %= (int)choices.size();
            server_id = choices[pick].server_id;
            domain = choices[pick].domain;
            slot = choices[pick].slot;
        }
        void advance() {
            sync();
            if (choices.size() < 2) return;
            pick = (pick + 1) % (int)choices.size();
            server_id = choices[pick].server_id;
            domain = choices[pick].domain;
            // Слот обязателен для поиска сервера в списке: без него следующий
            // выбор не находится и ротация падает с «Сервер звена не добавлен».
            slot = choices[pick].slot;
        }
    };
    std::vector<Hop> hops;
    std::chrono::steady_clock::time_point last_advance{};
    // Тайминг переобъявления: когда объявляли последний раз, когда можно
    // пробовать снова (backoff после неудач) и сколько неудач подряд.
    // В config.json не пишется, живёт до перезапуска.
    std::chrono::steady_clock::time_point last_announce{};
    std::chrono::steady_clock::time_point next_try{};
    int fail_streak = 0;
    bool ready = false;
    bool degraded = false;
    // Сервер подтвердил UDP-релей в ack ("udp":1). Пока false, туннель возит
    // DNS только TCP-путём, а UDP-потоки приложений не открывает.
    bool udp_ok = false;
    int force_gen = 0;
    int applied_gen = 0;
    Face face = Face::Off;
    QString phase = "не подключён";
    std::chrono::steady_clock::time_point face_since{};
    QString status = "Ещё не запущен";
    mpx::Bytes session;
};

struct State {
    std::mutex mu;
    std::vector<ServerInfo> servers;
    std::vector<ChainCfg> chains;
    int next_uid = 1;
    QString peer = "18443";
    int reannounce = 60;
    int rotate_sec = 0;
    int mux_conn = 3;
    bool layout_changed = false;
    std::chrono::steady_clock::time_point last_rotate{};
    bool bypass_global = true;
    bool insecure = true;
    // TUN: что забирать в туннель. "rules" — только то, что проходит правила
    // маршрутов («Забирает»: программы, сайты, адреса), остальное идёт
    // напрямую с обычного IP; "all" — весь трафик компьютера, как раньше.
    QString tun_mode = "rules";
    // TUN, правила: что делать с адресом, для которого имя неизвестно (не
    // было DNS-ответа). "chain" — вести через маршрут, "direct" — напрямую.
    QString tun_unknown = "chain";
    bool api_touch = false;
    bool announce_now = false;
    bool enabled = false;
    QString status = "Выключено";
    QStringList log;
    // Сколько строк журнала записано всего. Окно по этому счётчику понимает,
    // какие строки уже показаны, — без сверки текста и без дублей, когда
    // кольцо в памяти (400 строк) вытесняет старые записи.
    quint64 log_written = 0;
};

// Единственное состояние процесса. Создаётся в main/точке входа, модули
// только читают указатель (он не меняется после старта).
extern State* S;
