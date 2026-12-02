#include "client_common.hpp"
#include "client_flows.hpp"
#include "client_log.hpp"
#include "client_settings.hpp"
#include "client_chains.hpp"
#include "client_api.hpp"
#include "client_sysproxy.hpp"
#include "client_mask.hpp"
#include "client_tun.hpp"

#ifdef _WIN32
QString clientProcessName(QTcpSocket* sock) {
    quint16 peer = sock->peerPort();
    DWORD size = 0;
    GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (size == 0) return {};
    std::vector<char> buf(size);
    if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR) return {};
    auto* table = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
    auto nport = [](DWORD p) { return (quint16)(((p & 0xff) << 8) | ((p >> 8) & 0xff)); };
    DWORD pid = 0;
    for (DWORD i = 0; i < table->dwNumEntries; i++) {
        const auto& row = table->table[i];
        if (nport(row.dwRemotePort) == 1080 && nport(row.dwLocalPort) == peer) {
            pid = row.dwOwningPid;
            break;
        }
    }
    if (!pid) return {};
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return {};
    wchar_t path[MAX_PATH];
    DWORD n = MAX_PATH;
    QString name;
    if (QueryFullProcessImageNameW(h, 0, path, &n)) name = QFileInfo(QString::fromWCharArray(path)).fileName();
    CloseHandle(h);
    return name;
}
#else
QString clientProcessName(QTcpSocket*) { return {}; }
#endif

#ifdef _WIN32
// Имя исполняемого файла по PID. Общая часть обоих способов определения
// процесса: и здесь, и в clientProcessName имя получается одинаково.
static QString processNameByPid(DWORD pid) {
    if (pid == 0) return {};
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return {};
    wchar_t path[MAX_PATH];
    DWORD n = MAX_PATH;
    QString name;
    if (QueryFullProcessImageNameW(h, 0, path, &n))
        name = QFileInfo(QString::fromWCharArray(path)).fileName();
    CloseHandle(h);
    return name;
}

// Подмножество таблицы соединений: только пары «локальный адрес и порт → PID».
// Полная таблица OWNER_PID_ALL на этой машине — тысячи строк, а нам нужна одна,
// поэтому разбор один и тот же для TCP и UDP.
struct EndpointRow {
    quint32 addr_be = 0;
    quint16 port = 0;
    DWORD pid = 0;
    DWORD state = 0;  // для TCP: MIB_TCP_STATE_*, у UDP состояния нет
};

static quint32 ntohPort(DWORD p) { return (quint32)(((p & 0xff) << 8) | ((p >> 8) & 0xff)); }

static std::vector<EndpointRow> endpointTable(bool udp) {
    std::vector<EndpointRow> rows;
    DWORD size = 0;
    if (udp) {
        GetExtendedUdpTable(nullptr, &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
        if (size == 0) return rows;
        std::vector<char> buf(size);
        if (GetExtendedUdpTable(buf.data(), &size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) != NO_ERROR)
            return rows;
        auto* table = reinterpret_cast<MIB_UDPTABLE_OWNER_PID*>(buf.data());
        for (DWORD i = 0; i < table->dwNumEntries; i++) {
            const auto& row = table->table[i];
            rows.push_back({(quint32)row.dwLocalAddr, (quint16)ntohPort(row.dwLocalPort),
                            row.dwOwningPid, 0});
        }
    } else {
        GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (size == 0) return rows;
        std::vector<char> buf(size);
        if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR)
            return rows;
        auto* table = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
        for (DWORD i = 0; i < table->dwNumEntries; i++) {
            const auto& row = table->table[i];
            rows.push_back({(quint32)row.dwLocalAddr, (quint16)ntohPort(row.dwLocalPort),
                            row.dwOwningPid, row.dwState});
        }
    }
    return rows;
}

// Небольшой кэш «пара → имя процесса»: TUN открывает поток на каждое
// соединение приложения, а таблица читается целиком. Порт переиспользуется
// системой, поэтому запись живёт считанные секунды.
struct EndpointNameCache {
    std::mutex mu;
    struct Entry {
        QString name;
        std::chrono::steady_clock::time_point at;
    };
    std::map<quint64, Entry> items;
};
static EndpointNameCache g_endpointNames;

QString processNameByEndpoint(quint32 addr_be, quint16 port, bool udp) {
    if (port == 0) return {};
    const quint64 key = ((quint64)(udp ? 1 : 0) << 48) | ((quint64)addr_be << 16) | port;
    const auto now = std::chrono::steady_clock::now();
    {
        std::lock_guard<std::mutex> g(g_endpointNames.mu);
        auto it = g_endpointNames.items.find(key);
        if (it != g_endpointNames.items.end()) {
            if (now - it->second.at < std::chrono::seconds(5)) return it->second.name;
            g_endpointNames.items.erase(it);
        }
    }
    const std::vector<EndpointRow> rows = endpointTable(udp);
    // Точное совпадение адреса и порта: у соединённого сокета такая пара
    // уникальна, поэтому это надёжный ответ.
    DWORD pid = 0;
    for (const auto& r : rows) {
        if (r.port == port && r.addr_be == addr_be && r.pid != 0) { pid = r.pid; break; }
    }
    if (pid == 0) {
        // Запасной путь: адрес в таблице мог оказаться 0.0.0.0 (сокет привязан
        // до выхода через TUN). Такой ответ принимаем, только если он
        // однозначен: одно соединение и один процесс на этом порту.
        DWORD only = 0;
        bool ambiguous = false;
        for (const auto& r : rows) {
            if (r.port != port || r.pid == 0) continue;
            // Слушающий сокет занимает порт, но не открывал соединение —
            // его не рассматриваем.
            const bool listen = !udp && r.state == MIB_TCP_STATE_LISTEN;
            if (listen) continue;
            if (only == 0) only = r.pid;
            else if (only != r.pid) { ambiguous = true; break; }
        }
        if (!ambiguous) pid = only;
    }
    QString name = processNameByPid(pid);
    // Пустой ответ не запоминаем: пара могла ещё не появиться в таблице, и
    // следующий запрос должен попробовать снова.
    if (!name.isEmpty()) {
        std::lock_guard<std::mutex> g(g_endpointNames.mu);
        if (g_endpointNames.items.size() > 512) g_endpointNames.items.clear();
        g_endpointNames.items[key] = {name, now};
    }
    return name;
}
#else
QString processNameByEndpoint(quint32, quint16, bool) { return {}; }
#endif

bool ruleMatches(const Rule& rule, const QString& proc, const QString& host) {
    for (const QString& raw : rule.apps) {
        QString app = ruleToken(raw);
        if (!app.isEmpty() && proc.compare(app, Qt::CaseInsensitive) == 0) return true;
    }
    QString h = host.toLower();
    for (const QString& raw : rule.domains) {
        QString domain = ruleToken(raw).toLower();
        if (domain.isEmpty()) continue;
        if (h == domain || h.endsWith("." + domain)) return true;
    }
    for (const QString& raw : rule.ips) {
        QString ip = ruleToken(raw);
        if (!ip.isEmpty() && h == ip) return true;
    }
    return false;
}

std::atomic<uint64_t> trafficUp{0};
std::atomic<uint64_t> trafficDown{0};

// Поток локального прокси через общее соединение цепочки (v2).
// 1 — поток отработал или штатно закрыт; 0 — до отправки кадров не дошли,
// можно откатиться на одиночный POST; -1 — поток оборвался, цепочку надо
// объявить заново.
int runMuxFlow(QTcpSocket* local, const std::shared_ptr<mpx::H2Mux>& pool,
               const std::array<uint8_t, 16>& chain, const mpx::Bytes& sess,
               const QString& target, const QByteArray& pending, int uid) {
    int32_t sid = pool->openStream("/api/v1/sync", "application/json");
    if (sid < 0) return 0;
    uint8_t key[32];
    std::memcpy(key, sess.data(), 32);
    auto send_frame = [&](uint8_t type, const QByteArray& plain) -> bool {
        mpx::Bytes ct = mpx::seal(key, chain.data(), 16, (const uint8_t*)plain.data(), plain.size());
        mpx::Frame f;
        f.type = type;
        f.chain = chain;
        f.payload = ct;
        mpx::Bytes enc;
        mpx::append_frame(enc, f);
        return pool->writeStream(sid, enc.data(), enc.size());
    };
    QByteArray meta = QString("{\"proto\":\"tcp\",\"target\":\"%1\"}").arg(target).toUtf8();
    if (!send_frame(mpx::kControl, meta)) {
        pool->closeStream(sid);
        return 0;
    }
    if (!pending.isEmpty()) {
        trafficUp.fetch_add((uint64_t)pending.size());
        if (!send_frame(mpx::kData, pending)) {
            pool->closeStream(sid);
            return 0;
        }
    }
    mpx::Bytes inbox;
    int result = 1;
    bool reannounce = false;
    while (true) {
        if (local->waitForReadyRead(15)) {
            QByteArray in = local->readAll();
            if (!in.isEmpty()) {
                trafficUp.fetch_add((uint64_t)in.size());
                if (!send_frame(mpx::kData, in)) {
                    result = -1;
                    break;
                }
            }
        }
        uint8_t buf[8192];
        int n = pool->readStream(sid, buf, sizeof(buf), 15);
        if (n > 0) {
            inbox.insert(inbox.end(), buf, buf + n);
            mpx::Frame f;
            while (mpx::take_frame(inbox, f)) {
                if (f.type == mpx::kPad) continue;
                if (f.type == mpx::kError) {
                    // Сервер не знает цепочку (истекла) — переобъявим её, а не
                    // будем висеть в ожидании на мёртвом потоке.
                    reannounce = true;
                    result = -1;
                    break;
                }
                mpx::Bytes plain = mpx::open_aead(key, chain.data(), 16, f.payload.data(), f.payload.size());
                if (!plain.empty()) {
                    trafficDown.fetch_add(plain.size());
                    local->write((const char*)plain.data(), (int)plain.size());
                }
            }
            if (reannounce) break;
        } else if (n == 0) {
            break;  // сервер штатно закрыл поток
        } else if (n == -1) {
            result = -1;
            break;
        }
        if (local->state() == QAbstractSocket::UnconnectedState) break;
    }
    pool->closeStream(sid);
    if (result == -1) {
        // Переобъявление — с ограничением частоты: потоков много, и каждый
        // не должен дёргать объявление сам по себе.
        chainNeedsReannounce(uid, chain);
    }
    return result;
}

class HttpDial : public QThread {
public:
    QTcpSocket* local = nullptr;
    void run() override {
        if (!local->waitForReadyRead(8000)) { local->disconnectFromHost(); return; }
        QByteArray req = local->readAll();
        while (!req.contains("\r\n\r\n") && local->waitForReadyRead(2000)) req += local->readAll();
        int hdrEnd = req.indexOf("\r\n\r\n");
        if (hdrEnd < 0) { local->disconnectFromHost(); return; }
        QByteArray head = req.left(hdrEnd);
        QByteArray first = head.left(head.indexOf("\r\n"));
        QList<QByteArray> parts = first.split(' ');
        QString method = QString::fromLatin1(parts.value(0));
        QString target;
        QByteArray pending;
        if (method == "CONNECT" && parts.size() >= 2) {
            target = QString::fromLatin1(parts[1]);
            local->write("HTTP/1.1 200 Connection Established\r\n\r\n");
            local->waitForBytesWritten(1000);
        } else {
            QString url = QString::fromLatin1(parts.value(1));
            QUrl u(url);
            if (u.host().isEmpty()) {
                for (const QByteArray& line : head.split('\n'))
                    if (line.toLower().startsWith("host:")) u.setHost(QString::fromLatin1(line.mid(5).trimmed()));
            }
            int port = u.port(method == "CONNECT" ? 443 : 80);
            target = u.host() + ":" + QString::number(port);
            pending = req;
        }
        if (target.isEmpty()) { local->disconnectFromHost(); return; }
        QString hostOnly = target;
        int colon = target.lastIndexOf(':');
        if (colon > 0) hostOnly = target.left(colon);
        QString proc = clientProcessName(local);
        Q_UNUSED(proc);
        int wantUid = -1;
        int fallbackUid = -1;
        QString routeName, routeId, routeVia;
        bool sessionOn = false;
        {
            std::lock_guard<std::mutex> g(S->mu);
            sessionOn = S->enabled;
            if (sessionOn) for (const auto& c : S->chains) {
                if (!c.enabled) continue;
                if (c.fallback) { if (fallbackUid < 0) fallbackUid = c.uid; continue; }
                if (ruleMatches(c.entry, proc, hostOnly)) { wantUid = c.uid; routeName = c.name; routeId = c.id_hex; routeVia = c.hops.empty() ? QString() : c.hops[0].domain; break; }
            }
            if (wantUid < 0) wantUid = fallbackUid;
            if (wantUid >= 0 && routeName.isEmpty()) {
                for (const auto& c : S->chains)
                    if (c.uid == wantUid) { routeName = c.name; routeId = c.id_hex; routeVia = c.hops.empty() ? QString() : c.hops[0].domain; }
            }
        }
        bool matched = sessionOn && wantUid >= 0;
        logm(matched ? QString("%1 идёт через «%2».").arg(target, routeName) : QString("%1 идёт напрямую.").arg(target));
        if (!matched) {
            QTcpSocket up;
            up.setProxy(QNetworkProxy::NoProxy);
            up.connectToHost(hostOnly, target.mid(colon + 1).toUShort());
            if (!up.waitForConnected(8000)) { local->disconnectFromHost(); return; }
            if (!pending.isEmpty()) up.write(pending);
            while (!isInterruptionRequested()) {
                if (local->waitForReadyRead(15)) {
                    QByteArray in = local->readAll();
                    if (!in.isEmpty()) { trafficUp.fetch_add((uint64_t)in.size()); up.write(in); }
                }
                if (up.waitForReadyRead(15)) {
                    QByteArray in = up.readAll();
                    if (!in.isEmpty()) { trafficDown.fetch_add((uint64_t)in.size()); local->write(in); }
                }
                if (local->state() == QAbstractSocket::UnconnectedState || up.state() == QAbstractSocket::UnconnectedState) break;
            }
            local->disconnectFromHost();
            return;
        }
        ServerInfo srv;
        std::array<uint8_t, 16> chain{};
        mpx::Bytes sess;
        QString peer;
        QString chainProfile;
        bool insecure = true;
        bool found = false;
        bool muxProto = false;
        for (int i = 0; i < 40 && !found; i++) {
            {
                std::lock_guard<std::mutex> g(S->mu);
                peer = S->peer;
                insecure = S->insecure;
                for (const auto& c : S->chains) {
                    if (c.uid != wantUid) continue;
                    if (!c.ready || c.session.size() != 32 || c.hops.empty()) continue;
                    for (const auto& s : S->servers) {
                        if (s.id != c.hops[0].server_id) continue;
                        if (!c.hops[0].slot.isEmpty() && s.slot != c.hops[0].slot) continue;
                        srv = s;
                        break;
                    }
                    chain = c.live;
                    sess = c.session;
                    chainProfile = c.profile;
                    muxProto = (c.proto == 2);
                    if (!c.hops[0].domain.isEmpty()) srv.domains = QStringList{c.hops[0].domain};
                    found = !srv.id.isEmpty();
                    break;
                }
            }
            if (!found) QThread::msleep(100);
        }
        if (!found) {
            // Понятный отказ вместо молчаливого обрыва: досылаем ответ и только
            // потом закрываем локальный сокет.
            local->write("HTTP/1.1 502 Chain down\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            local->waitForBytesWritten(1000);
            local->disconnectFromHost();
            logm(target + " пока не открывается: маршрут ещё не готов.");
            return;
        }
        QString domain = srv.domains.isEmpty() ? QString() : srv.domains.first();
        const WireProfile wire = wireProfileFor(chainProfile);
        if (muxProto) {
            auto group = muxGet(wantUid, muxKeyFor(chain, srv, domain));
            auto pool = group ? group->pick() : std::shared_ptr<mpx::H2Mux>();
            if (!pool) {
                // Общее соединение ещё не готово или умерло. Локальный прокси
                // не держим в ожидании: идём прежним одиночным POST и просим
                // объявить цепочку заново (не чаще раза в секунду).
                chainNeedsReannounce(wantUid, chain);
            } else {
                int rc = runMuxFlow(local, pool, chain, sess, target, pending, wantUid);
                if (rc == 1) {
                    local->disconnectFromHost();
                    logm("Соединение с " + target + " закрыто.");
                    return;
                }
                if (rc < 0) {
                    local->disconnectFromHost();
                    return;
                }
            }
        }
        ClientPipe pipe;
        if (!dialServer(pipe, srv, domain, insecure, wire)) {
            local->write("HTTP/1.1 502 Upstream\r\nContent-Length: 0\r\n\r\n");
            local->disconnectFromHost();
            logm("Нет связи с сервером " + domain + ".");
            return;
        }
        QString via = pipe.peer_ip();
        if (!via.isEmpty()) {
            std::lock_guard<std::mutex> g(S->mu);
            for (auto& c : S->chains) {
                if (c.uid != wantUid || c.hops.empty()) continue;
                c.hops[0].live_ip = via;
                c.hops[0].live_for = domain;
            }
        }
        mpx::H2Post post(&pipe);
        if (!post.open(domain.toStdString(), "/api/v1/sync", "application/json")) {
            local->disconnectFromHost();
            logm("Сервер не принял соединение.");
            return;
        }
        uint8_t key[32];
        std::memcpy(key, sess.data(), 32);
        auto send_frame = [&](uint8_t type, const QByteArray& plain) {
            mpx::Bytes ct = mpx::seal(key, chain.data(), 16, (const uint8_t*)plain.data(), plain.size());
            mpx::Frame f;
            f.type = type;
            f.chain = chain;
            f.payload = ct;
            mpx::Bytes enc;
            mpx::append_frame(enc, f);
            post.write(enc.data(), enc.size());
        };
        QByteArray meta = QString("{\"proto\":\"tcp\",\"target\":\"%1\"}").arg(target).toUtf8();
        send_frame(mpx::kControl, meta);
        if (!pending.isEmpty()) { trafficUp.fetch_add((uint64_t)pending.size()); send_frame(mpx::kData, pending); }
        mpx::Bytes inbox;
        while (!isInterruptionRequested()) {
            if (local->waitForReadyRead(15)) {
                QByteArray in = local->readAll();
                if (!in.isEmpty()) { trafficUp.fetch_add((uint64_t)in.size()); send_frame(mpx::kData, in); }
            }
            uint8_t buf[8192];
            int n = post.read_some(buf, sizeof(buf), 15);
            if (n > 0) {
                inbox.insert(inbox.end(), buf, buf + n);
                mpx::Frame f;
                while (mpx::take_frame(inbox, f)) {
                    if (f.type == mpx::kPad) continue;
                    mpx::Bytes plain = mpx::open_aead(key, chain.data(), 16, f.payload.data(), f.payload.size());
                    if (!plain.empty()) { trafficDown.fetch_add(plain.size()); local->write((const char*)plain.data(), (int)plain.size()); }
                }
            }
            if (local->state() == QAbstractSocket::UnconnectedState) break;
        }
        local->disconnectFromHost();
        logm("Соединение с " + target + " закрыто.");
    }
};

class ProxyThread : public QThread {
public:
    void run() override {
        QTcpServer srv;
        if (!srv.listen(QHostAddress::LocalHost, 1080)) {
            logm("Не удалось включить подключение: " + srv.errorString());
            return;
        }
        g_localProxyListening = true;
        logm("Подключение готово. Трафик из ваших маршрутов пойдёт через них.");
        while (!isInterruptionRequested()) {
            if (!srv.waitForNewConnection(200)) continue;
            while (srv.hasPendingConnections()) {
                QTcpSocket* c = srv.nextPendingConnection();
                auto* d = new HttpDial;
                d->local = c;
                c->setParent(nullptr);
                c->moveToThread(d);
                d->start();
            }
        }
        g_localProxyListening = false;
    }
};

ProxyThread* proxyTh = nullptr;
void startProxy() {
    if (proxyTh) return;
    proxyTh = new ProxyThread;
    proxyTh->start();
}