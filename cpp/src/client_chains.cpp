#include "client_common.hpp"
#include "client_chains.hpp"
#include "client_log.hpp"
#include "client_settings.hpp"
#include "client_sysproxy.hpp"

// Клиентское TLS-соединение с раздельными адресом TCP и TLS-именем:
// TCP идёт на host, а SNI/ALPN/проверка сертификата — на tlsName.
//
// Профиль провода больше не различает TLS-рукопожатия: единый браузероподобный
// ClientHello (TLS 1.3 + 1.2, SNI, ALPN h2, тикеты для возобновления) уходит во
// всех соединениях клиента. Профиль маскировки задаёт только вид POST-запроса
// (путь и тип) и размеры исходящих TLS-записей: байты копятся крупными
// записями 12–16 КиБ со случайным хвостом, без квантования — так на проводе не
// видно мозаики из служебных кадров MPX1.

WireProfile wireProfileFor(const QString& profile) {
    // Один и тот же профиль на все маршруты, иначе на проводе видно несколько
    // разных TLS-отпечатков от одного клиента — это и выдавало приложение.
    // Параметр оставлен для совместимости: профили задают «лицо» запроса, а не
    // вид рукопожатия.
    Q_UNUSED(profile);
    return WireProfile();
}

// На Windows Qt по умолчанию берёт Schannel: он не даёт ни порядка шифров, ни
// групп. OpenSSL-плагин (windeployqt кладёт его в каталог tls/ рядом с exe)
// даёт TLS 1.3, ALPN h2 и браузерный порядок шифров/групп. GREASE нет ни в
// OpenSSL, ни в Schannel — это ограничение, а не забытый код.
void ensureTlsBackend() {
    static std::once_flag once;
    std::call_once(once, [] {
        if (QSslSocket::availableBackends().contains(QStringLiteral("openssl")))
            QSslSocket::setActiveBackend(QStringLiteral("openssl"));
    });
}

// Браузерный ClientHello в тех пределах, что даёт OpenSSL через Qt: TLS 1.3
// и 1.2 (никаких 1.0/1.1), ALPN h2, шифры в браузерном порядке
// AES128-GCM → AES256-GCM → CHACHA20, группы X25519/P-256/P-384, тикеты
// сессий для возобновления (TLS 1.3 shortened handshake).
void applyBrowserTls(QSslConfiguration& conf) {
    conf.setProtocol(QSsl::TlsV1_2OrLater);
    // Без этого Qt отдаёт sessionTicket() пустым и не принимает setSessionTicket:
    // возобновление молча не работает. Тикеты держим только в памяти процесса.
    conf.setSslOption(QSsl::SslOptionDisableSessionPersistence, false);
    conf.setSslOption(QSsl::SslOptionDisableSessionTickets, false);
    conf.setSslOption(QSsl::SslOptionDisableServerNameIndication, false);
    // TLS 1.3-наборы (если Qt/OpenSSL их перечисляет) — в том же браузерном
    // порядке: AES128 → AES256 → CHACHA20. У TLS 1.2-шифров свой список.
    static const char* const kTls13[] = {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384",
                                         "TLS_CHACHA20_POLY1305_SHA256"};
    static const char* const kCiphers[] = {
        "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
        "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
        "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305"};
    QList<QSslCipher> want;
    const QList<QSslCipher> supported = QSslConfiguration::supportedCiphers();
    auto addByName = [&](const char* name) {
        for (const QSslCipher& c : supported) {
            if (c.name().compare(QLatin1String(name), Qt::CaseInsensitive) == 0) {
                want.push_back(c);
                return;
            }
        }
    };
    for (const char* name : kTls13) addByName(name);
    for (const char* name : kCiphers) addByName(name);
    if (!want.isEmpty()) conf.setCiphers(want);
    // Группы: Qt описывает только классические кривые, X25519 в его списке
    // может отсутствовать. Если так, не трогаем список вовсе: у OpenSSL по
    // умолчанию браузерный порядок (X25519 + P-256 + P-384 и постквантовый
    // гибрид), а урезание до одной P-384 сделало бы отпечаток редким.
    QList<QSslEllipticCurve> curves;
    bool hasX25519 = false;
    for (const QSslEllipticCurve& c : QSslConfiguration::supportedEllipticCurves()) {
        const QString n = c.shortName();
        if (n == "X25519") hasX25519 = true;
        if (n == "X25519" || n == "secp256r1" || n == "secp384r1") curves.push_back(c);
    }
    if (hasX25519 && !curves.isEmpty()) conf.setEllipticCurves(curves);
}

// --- Кэш сессионных тикетов TLS -------------------------------------------
// Один общий на процесс: тикет, полученный от узла на одном соединении,
// предлагается следующему соединению к тому же узлу. Так вместо полного
// рукопожатия с сертификатом приходит сокращённое (TLS 1.3 PSK). Живёт только
// в памяти, на диск не пишется.
namespace {
// Минимальная проверка ASN.1-сессии TLS (DER). Qt/OpenSSL на первый
// NewSessionTicket отдаёт блоб без PSK и session_id — предложить его нельзя,
// рукопожатие всё равно будет полным. Берём только блоб, у которого непустой
// master_key (третий OCTET STRING: version, ssl_version, cipher, session_id,
// master_key...). Так в кэш не попадает заведомо бесполезный тикет.
bool tlsTicketUsable(const QByteArray& blob) {
    const unsigned char* p = reinterpret_cast<const unsigned char*>(blob.constData());
    const size_t n = (size_t)blob.size();
    size_t off = 0;
    auto readLen = [&](size_t& pos) -> long long {
        if (pos >= n) return -1;
        const unsigned char b = p[pos++];
        if (!(b & 0x80)) return (long long)b;
        const int cnt = b & 0x7F;
        if (cnt < 1 || cnt > 4 || pos + (size_t)cnt > n) return -1;
        long long v = 0;
        for (int i = 0; i < cnt; i++) v = (v << 8) | (long long)p[pos++];
        return v;
    };
    if (n < 4 || p[off++] != 0x30) return false;
    const long long seqLen = readLen(off);
    if (seqLen < 0) return false;
    const size_t end = std::min(n, off + (size_t)seqLen);
    int octets = 0;
    while (off < end) {
        const unsigned char tag = p[off++];
        const long long len = readLen(off);
        if (len < 0 || (size_t)len > end - off) return false;
        if (tag == 0x04) {
            ++octets;
            if (octets == 3) return len > 0;  // master_key (PSK сессии)
        }
        off += (size_t)len;
    }
    return false;
}

struct TicketEntry {
    QByteArray ticket;
    std::chrono::steady_clock::time_point until{};
    std::chrono::steady_clock::time_point used{};
};
struct TicketCache {
    std::mutex mu;
    std::map<QString, TicketEntry> items;
};
TicketCache& ticketCache() {
    static TicketCache c;
    return c;
}
}  // namespace

QByteArray tlsTicketLoad(const QString& key) {
    TicketCache& c = ticketCache();
    std::lock_guard<std::mutex> g(c.mu);
    auto it = c.items.find(key);
    if (it == c.items.end()) return {};
    if (it->second.until.time_since_epoch().count() != 0 &&
        std::chrono::steady_clock::now() >= it->second.until) {
        c.items.erase(it);
        return {};
    }
    return it->second.ticket;
}

void tlsTicketSave(const QString& key, const QByteArray& ticket, int lifetimeSec) {
    if (key.isEmpty() || !tlsTicketUsable(ticket)) return;
    // Сервер присылает подсказку срока; если её нет, считаем тикет годным
    // недолго — узел всё равно пришлёт новый при следующем рукопожатии.
    int life = lifetimeSec > 0 ? lifetimeSec : 600;
    if (life > 24 * 3600) life = 24 * 3600;
    TicketCache& c = ticketCache();
    std::lock_guard<std::mutex> g(c.mu);
    auto now = std::chrono::steady_clock::now();
    if (c.items.size() >= 16 && c.items.find(key) == c.items.end()) {
        // Вытесняем самый давний по использованию ключ.
        auto oldest = c.items.begin();
        for (auto it = c.items.begin(); it != c.items.end(); ++it)
            if (it->second.used < oldest->second.used) oldest = it;
        c.items.erase(oldest);
    }
    TicketEntry e;
    e.ticket = ticket;
    e.until = now + std::chrono::seconds(life);
    e.used = now;
    c.items[key] = e;
}

void markPhase(ChainCfg& c, Face face, const QString& phase) {
    if (c.face == face && c.phase == phase && c.face_since.time_since_epoch().count() != 0) return;
    c.face = face;
    c.phase = phase;
    c.face_since = std::chrono::steady_clock::now();
}
// Профили маскировки объявления. Список и диапазоны добивки те же, что у
// узла (server.cpp kProfileTable), чтобы клиент и релей не расходились.
const char* const kCoverProfiles[] = {"http2_site", "background_sync", "video",
                                      "api_chat", "game_launcher", "audio_stream"};

bool coverProfileKnown(const QString& p) {
    for (const char* name : kCoverProfiles)
        if (p == name) return true;
    return false;
}

QString coverProfileNormalized(const QString& p) {
    QString t = p.trimmed();
    return coverProfileKnown(t) ? t : QString("auto");
}

// Добивка тела POST до случайного размера из диапазона профиля. Раньше цель
// была фиксированной (980/1350/520/240) и сама выдавала клиента; теперь размер
// плавает внутри диапазона, а верхний предел 1400 не дробит POST по MTU.
// Получатель кадр kPad выбрасывает, поэтому старые клиенты и узлы совместимы.
void pad_random(mpx::Bytes& out, const std::array<uint8_t, 16>& chain, const std::string& profile) {
    int lo = 900, hi = 1400;
    if (profile == "background_sync") { lo = 300; hi = 900; }
    else if (profile == "video") { lo = 1150; hi = 1400; }
    else if (profile == "api_chat") { lo = 200; hi = 700; }
    else if (profile == "game_launcher") { lo = 300; hi = 650; }
    else if (profile == "audio_stream") { lo = 250; hi = 750; }
    if (out.size() + 26 >= (size_t)hi) return;
    mpx::Bytes r = mpx::random_bytes(4);
    uint32_t v = (uint32_t)r[0] | ((uint32_t)r[1] << 8) | ((uint32_t)r[2] << 16) | ((uint32_t)r[3] << 24);
    size_t target = (size_t)lo + (size_t)(v % (uint32_t)(hi - lo + 1));
    if (out.size() + 26 >= target) return;
    mpx::Frame pad;
    pad.type = mpx::kPad;
    pad.chain = chain;
    pad.payload.assign(target - out.size() - 26, 0);
    mpx::append_frame(out, pad);
}
// Один раз в журнал: что реально получилось на TLS-рукопожатии. По этой
// строке видно, применён ли браузерный порядок шифров/групп (OpenSSL
// применяет, Schannel игнорирует), какой протокол/ALPN согласованы и было ли
// предложено возобновление сессии. Если сервер его принял, в ServerHello нет
// сертификата — на клиенте это видно по пустой цепочке сертификатов.
void logTlsProbe(const QSslConfiguration& conf, const QSslSocket& sock, const WireProfile& wp,
                 const QString& sni, bool ticketOffered) {
    Q_UNUSED(wp);
    static std::atomic<int> calls{0};
    static std::atomic<int> resumedLogged{0};
    const QSslConfiguration now = sock.sslConfiguration();
    const bool resumed = ticketOffered && sock.peerCertificateChain().isEmpty();
    if (calls.fetch_add(1) < 12) {
        const QString proto = sock.sessionProtocol() == QSsl::TlsV1_3
                                  ? QString("TLS 1.3")
                                  : sock.sessionProtocol() == QSsl::TlsV1_2 ? QString("TLS 1.2")
                                                                             : QString("иное");
        logm(QString("TLS: %1 (%2), профиль %3, бэкенд %4, %5, шифр %6, ALPN %7, "
                     "шифров задано %8, групп задано %9, возобновление %10.")
                 .arg(sni, sock.peerAddress().toString(), "единый браузерный",
                      QSslSocket::activeBackend(), proto, sock.sessionCipher().name(),
                      QString::fromLatin1(now.nextNegotiatedProtocol()))
                 .arg(conf.ciphers().size())
                 .arg(conf.ellipticCurves().size())
                 .arg(!ticketOffered ? QString("нет") : resumed ? QString("принято") : QString("предложено")));
    }
    if (resumed && resumedLogged.fetch_add(1) < 6)
        logm(QString("TLS: соединение с %1 возобновлено по тикету — без повторной передачи "
                     "сертификата и полного рукопожатия.")
                 .arg(sni));
}
QString make_auth(const uint8_t sec[32], const QString& slot, const std::array<uint8_t, 16>& chain, int hop) {
    mpx::Bytes nonce = mpx::random_bytes(12);
    mpx::J blob = mpx::jobj({{"chain_id", mpx::jstr(mpx::b64_encode(chain.data(), 16, true))},
                             {"hop_index", mpx::jnum(hop)},
                             {"ts", mpx::jnum((int64_t)std::time(nullptr))},
                             {"nonce", mpx::jstr(mpx::b64_encode(nonce.data(), nonce.size(), true))},
                             {"slot", mpx::jstr(slot.toStdString())}});
    std::string plain = blob.dump();
    mpx::Bytes key = mpx::hkdf_sha3(sec, 32, "auth");
    uint8_t k[32];
    std::memcpy(k, key.data(), 32);
    mpx::Bytes ct = mpx::seal(k, chain.data(), 16, (const uint8_t*)plain.data(), plain.size());
    return slot + "." + QString::fromStdString(mpx::b64_encode(ct.data(), ct.size(), false));
}

void set_id(ChainCfg& c, bool rotate) {
    if (!rotate && c.live_ok) return;
    if (rotate && c.live_ok && !c.id_hex.isEmpty()) c.prev_hex = c.id_hex;
    mpx::Bytes rnd = mpx::random_bytes(16);
    std::memcpy(c.live.data(), rnd.data(), 16);
    c.id_hex = QString::fromStdString(mpx::hex_encode(c.live.data(), 16));
    c.live_ok = true;
}

QString portOf(const ServerInfo& s) {
    QString port = s.port.trimmed();
    return port.isEmpty() ? QString("18443") : port;
}

// Куда идёт TCP: connect_ip, если он задан, иначе домен.
QString dialHost(const ServerInfo& s, const QString& domain) {
    QString ip = s.connect_ip.trimmed();
    return ip.isEmpty() ? domain : ip;
}

// TLS-имя (SNI и проверка сертификата): всегда домен, даже если TCP идёт на
// connect_ip. Соединение «по голому IP без SNI» — то, что отличает клиента-
// туннель от браузера; здесь такого быть не должно ни при каких настройках.
QString dialTlsName(const ServerInfo& s, const QString& domain) {
    Q_UNUSED(s);
    return domain.trimmed().isEmpty() ? QString() : domain.trimmed();
}

bool dialServer(ClientPipe& pipe, const ServerInfo& s, const QString& domain, bool insecure,
                const WireProfile& wp) {
    if (domain.isEmpty()) return false;
    quint16 port = portOf(s).toUShort();
    if (port == 0) port = 18443;
    pipe.set_profile(wp);
    return pipe.connect_host(dialHost(s, domain), port, insecure, dialTlsName(s, domain), wp);
}

QString host_ip(const QString& host) {
    QString h = host.trimmed();
    if (h.isEmpty()) return {};
    QHostAddress literal(h);
    if (literal.protocol() == QAbstractSocket::IPv4Protocol || literal.protocol() == QAbstractSocket::IPv6Protocol) return literal.toString();
    QHostInfo info = QHostInfo::fromName(h);
    for (const QHostAddress& a : info.addresses())
        if (a.protocol() == QAbstractSocket::IPv4Protocol) return a.toString();
    for (const QHostAddress& a : info.addresses())
        if (a.protocol() == QAbstractSocket::IPv6Protocol) return a.toString();
    return {};
}
// --- Общие соединения версии 2 (несколько на цепочку) ----------------------
// Ключ пула — идентификатор цепочки плюс первый узел: ротация, новый chain_id
// или смена первого узла дают новый ключ, и announce_chain поднимает новые
// TLS/HTTP2-соединения.
//
// На цепочку держим N независимых соединений (по умолчанию 3, минимум 2):
// объявление уходит в каждое, новые потоки раскидываются round-robin. Так на
// проводе видно несколько параллельных TLS-соединений к одному узлу, как у
// обычного браузера, а сбой одного соединения не рвёт остальные.

MuxRegistry g_mux;

QString muxKeyFor(const std::array<uint8_t, 16>& chain, const ServerInfo& srv, const QString& domain) {
    return QString::fromStdString(mpx::hex_encode(chain.data(), 16)) + "|" + srv.id + "|" + domain + "|" +
           portOf(srv) + "|" + srv.connect_ip.trimmed();
}

// Живая группа цепочки с тем же ключом. Мёртвую не возвращаем: её заменит
// следующее объявление.
std::shared_ptr<MuxGroup> muxGet(int uid, const QString& key) {
    std::lock_guard<std::mutex> g(g_mux.mu);
    auto it = g_mux.byUid.find(uid);
    if (it == g_mux.byUid.end() || it->second.key != key) return {};
    auto group = it->second.group;
    if (!group || group->aliveCount() == 0) return {};
    return group;
}

// Поставить новую группу вместо прежней. Живую прежнюю не закрываем сразу —
// уводим в отставку, чтобы уже открытые потоки не оборвались на ровном месте.
void muxInstall(int uid, const QString& key, const std::shared_ptr<MuxGroup>& group) {
    if (!group) return;
    std::vector<std::shared_ptr<MuxGroup>> closeNow;
    {
        std::lock_guard<std::mutex> g(g_mux.mu);
        auto it = g_mux.byUid.find(uid);
        if (it != g_mux.byUid.end()) {
            if (it->second.group == group) {
                it->second.key = key;
                return;
            }
            auto old = it->second.group;
            if (old) {
                if (old->aliveCount() > 0) {
                    MuxRegistry::Retired r;
                    r.uid = uid;
                    r.group = old;
                    r.born = std::chrono::steady_clock::now();
                    r.until = r.born + std::chrono::seconds(150);
                    g_mux.retired.push_back(r);
                } else {
                    closeNow.push_back(old);
                }
            }
        }
        g_mux.byUid[uid] = {group, key};
    }
    for (auto& g2 : closeNow) g2->closeAll();
}

// Закрыть отставные группы, у которых кончились потоки или срок.
void muxPruneRetired() {
    std::vector<std::shared_ptr<MuxGroup>> closeNow;
    {
        std::lock_guard<std::mutex> g(g_mux.mu);
        auto now = std::chrono::steady_clock::now();
        std::vector<MuxRegistry::Retired> keep;
        for (const auto& r : g_mux.retired) {
            bool emptyLongEnough = now - r.born >= std::chrono::seconds(10) && r.group->streamCount() == 0;
            if (now >= r.until || emptyLongEnough) closeNow.push_back(r.group);
            else keep.push_back(r);
        }
        g_mux.retired.swap(keep);
    }
    for (auto& grp : closeNow) grp->closeAll();
}

// Закрыть конкретную группу, только если она лежит в реестре под этим uid.
// Соседнюю (прежнюю) цепочку того же uid не трогаем.
void muxDropIf(int uid, const std::shared_ptr<MuxGroup>& group) {
    if (!group) return;
    bool ours = false;
    {
        std::lock_guard<std::mutex> g(g_mux.mu);
        auto it = g_mux.byUid.find(uid);
        if (it != g_mux.byUid.end() && it->second.group == group) {
            g_mux.byUid.erase(it);
            ours = true;
        }
    }
    if (ours) group->closeAll();
}

// Закрыть группы цепочек, которых больше нет в рабочем наборе.
void muxPrune(const std::vector<int>& keep) {
    std::vector<std::shared_ptr<MuxGroup>> old;
    {
        std::lock_guard<std::mutex> g(g_mux.mu);
        for (auto it = g_mux.byUid.begin(); it != g_mux.byUid.end();) {
            if (std::find(keep.begin(), keep.end(), it->first) != keep.end()) {
                ++it;
                continue;
            }
            old.push_back(it->second.group);
            it = g_mux.byUid.erase(it);
        }
        for (auto it = g_mux.retired.begin(); it != g_mux.retired.end();) {
            if (std::find(keep.begin(), keep.end(), it->uid) != keep.end()) {
                ++it;
                continue;
            }
            old.push_back(it->group);
            it = g_mux.retired.erase(it);
        }
    }
    for (auto& grp : old) grp->closeAll();
}

void muxCloseAll() { muxPrune({}); }

// Разбудить объявление: интервалы всех цепочек считаем истёкшими. Нужно после
// смены сети, включения и правки настроек — это редкие события, не шторм.
void announceSoon() {
    {
        std::lock_guard<std::mutex> g(S->mu);
        for (auto& c : S->chains) {
            c.last_announce = {};
            c.next_try = {};
        }
        S->announce_now = true;
    }
}

// Попросить переобъявить конкретную цепочку, но не чаще раза в секунду.
// Вызывается потоками прокси, когда общий пул пропал: без этого каждый поток
// дёргал объявление и получался шторм.
void chainNeedsReannounce(int uid, const std::array<uint8_t, 16>& chain) {
    bool wake = false;
    {
        std::lock_guard<std::mutex> g(S->mu);
        auto now = std::chrono::steady_clock::now();
        for (auto& c : S->chains) {
            if (c.uid != uid) continue;
            // Поток мог начаться до ротации: если цепочка уже другая, его
            // проблема не повод переобъявлять новую.
            if (std::memcmp(c.live.data(), chain.data(), 16) != 0) break;
            if (c.next_try.time_since_epoch().count() == 0 || c.next_try <= now) {
                c.next_try = now + std::chrono::milliseconds(1000);
                wake = true;
            }
            if (c.last_announce.time_since_epoch().count() != 0) {
                c.last_announce = {};
                wake = true;
            }
            break;
        }
        if (wake) S->announce_now = true;
    }
}
void publish_hop_ips(std::vector<ChainCfg>& chains, const std::vector<ServerInfo>& servers) {
    auto connectIpFor = [&](const ChainCfg::Hop& h) {
        for (const auto& s : servers)
            if (s.id == h.server_id && (h.slot.isEmpty() || s.slot == h.slot)) return s.connect_ip.trimmed();
        return QString();
    };
    for (auto& c : chains)
        for (auto& h : c.hops) {
            h.sync();
            if (h.domain.isEmpty() || (h.live_for == h.domain && !h.live_ip.isEmpty())) continue;
            QString ip = connectIpFor(h);
            if (ip.isEmpty()) ip = host_ip(h.domain);
            if (ip.isEmpty()) continue;
            h.live_ip = ip;
            h.live_for = h.domain;
        }
    std::lock_guard<std::mutex> g(S->mu);
    for (const auto& src : chains)
        for (auto& dst : S->chains) {
            if (dst.uid != src.uid) continue;
            for (size_t i = 0; i < src.hops.size() && i < dst.hops.size(); i++) {
                if (dst.hops[i].domain != src.hops[i].domain) continue;
                dst.hops[i].live_ip = src.hops[i].live_ip;
                dst.hops[i].live_for = src.hops[i].live_for;
            }
        }
}

bool announce_chain(ChainCfg& c, const std::vector<ServerInfo>& servers, const QString& peer, bool insecure,
                    bool bypass_global, int reannounce_sec, int want_conns) {
    if (c.hops.empty()) { c.status = "Нет звеньев"; logm("«" + c.name + "»: в маршруте нет звеньев, подключение пропущено."); return false; }
    std::vector<int> old_picks;
    for (auto& h : c.hops) {
        h.sync();
        old_picks.push_back(h.pick);
    }
    bool multi = false;
    for (const auto& h : c.hops)
        if (h.choices.size() > 1) multi = true;
    auto now = std::chrono::steady_clock::now();
    bool due = false;
    if (c.ready && multi && c.last_advance.time_since_epoch().count() != 0)
        due = now - c.last_advance >= std::chrono::seconds(reannounce_sec < 5 ? 5 : reannounce_sec);
    if (due) {
        auto nowPick = std::chrono::steady_clock::now();
        for (auto& h : c.hops) {
            int before = h.pick;
            QString beforeDom = h.domain;
            h.advance();
            // Выбор, на котором недавно обожглись, пропускаем: иначе при
            // одном недоступном узле ротация вечно бьётся в него же.
            if (h.choices.size() > 1 && h.pick == h.bad_pick && nowPick < h.bad_until) h.advance();
            if (h.pick != before)
                logm(QString("«%1»: сервер %2 сменился на %3. Следующая смена через %4 с.").arg(c.name, beforeDom, h.domain).arg(reannounce_sec));
        }
        c.last_advance = now;
    }
    std::string sig;
    for (const auto& h : c.hops) sig += h.server_id.toStdString() + "@" + h.domain.toStdString() + "|";
    bool rotate = !c.live_ok || c.sig != QString::fromStdString(sig) || c.force_gen != c.applied_gen;
    std::array<uint8_t, 16> old_live = c.live;
    QString old_hex = c.id_hex;
    QString old_sig = c.sig;
    mpx::Bytes old_session = c.session;
    bool old_ready = c.ready;
    bool old_ok = c.live_ok;
    int old_proto = c.proto;
    bool old_udp = c.udp_ok;
    // Неудача объявления: вернуть прежний рабочий путь и назначить паузу.
    // Пока новая цепочка не проверена, трафик идёт по прежней, а старый пул
    // не трогаем — иначе каждый неудачный переход рвёт соединения.
    auto fail = [&](const QString& why) {
        if (rotate) {
            c.live = old_live;
            c.id_hex = old_hex;
            c.sig = old_sig;
            c.live_ok = old_ok;
            c.session = old_session;
            c.ready = old_ready;
            c.proto = old_proto;
            c.udp_ok = old_udp;
        }
        for (size_t i = 0; i < old_picks.size() && i < c.hops.size(); i++) {
            int failedPick = c.hops[i].pick;
            c.hops[i].pick = old_picks[i];
            c.hops[i].sync();
            // Запоминаем неудачный выбор ротации и минуту-пять его не трогаем.
            if (failedPick != c.hops[i].pick && c.hops[i].choices.size() > 1) {
                c.hops[i].bad_pick = failedPick;
                c.hops[i].bad_until = std::chrono::steady_clock::now() + std::chrono::seconds(300);
            }
            if (!old_ready && c.hops[i].choices.size() > 1) {
                c.hops[i].advance();
                if (c.hops[i].pick == failedPick && c.hops[i].choices.size() > 1) c.hops[i].advance();
                logm(QString("«%1»: не удалось подключиться, выбран сервер %2.").arg(c.name, c.hops[i].domain));
            }
        }
        auto now2 = std::chrono::steady_clock::now();
        c.last_announce = now2;
        // Backoff 5 → 15 → 60 с после каждой неудачи. У готовой цепочки это
        // лишь ограничивает ранние повторы: следующее плановое объявление всё
        // равно не раньше reannounce, а узел зря не дёргаем.
        static const int kBackoffSec[] = {5, 15, 60};
        if (c.fail_streak < 3) c.fail_streak++;
        c.next_try = now2 + std::chrono::seconds(kBackoffSec[c.fail_streak - 1]);
        markPhase(c, old_ready ? Face::Stale : Face::Off, old_ready ? "меняет маршрут" : "не удалось подключиться");
        c.status = old_ready ? "прежний маршрут работает: " + why : why;
        logm(QString("«%1»: не удалось подключиться — %2").arg(c.name, why));
        return false;
    };
    if (rotate) {
        c.sig = QString::fromStdString(sig);
        set_id(c, true);
        c.session.clear();
        c.ready = false;
    }
    std::vector<mpx::J> hops;
    ServerInfo first;
    QString first_domain;
    int index = 0;
    for (const auto& hop : c.hops) {
        const ServerInfo* srv = nullptr;
        for (const auto& s : servers) {
            if (s.id != hop.server_id) continue;
            if (!hop.slot.isEmpty() && s.slot != hop.slot) continue;
            srv = &s;
            break;
        }
        if (!srv) return fail("сервер не выбран");
        uint8_t sec[32];
        if (!mpx::decode_key(srv->key.toStdString(), sec)) return fail("ключ доступа не подошёл");
        QString domain = hop.domain;
        if (domain.isEmpty() && !srv->domains.isEmpty()) domain = srv->domains.first();
        if (domain.isEmpty()) return fail("не выбран адрес сервера");
        if (index == 0) {
            first = *srv;
            first_domain = domain;
        }
        QString port = portOf(*srv);
        QString hopMode = bypass_global ? hop.skip_mode : QString("off");
        if (hopMode != "on" && hopMode != "off" && hopMode != "auto") hopMode = "auto";
        std::vector<std::pair<std::string, mpx::J>> hopFields;
        hopFields.push_back({"server_id", mpx::jstr(srv->id.toStdString())});
        hopFields.push_back({"domain", mpx::jstr(domain.toStdString())});
        hopFields.push_back({"port", mpx::jstr(port.toStdString())});
        // Если у узла нет DNS, следующее звено должно знать его адрес по IP.
        if (!srv->connect_ip.trimmed().isEmpty())
            hopFields.push_back({"ip", mpx::jstr(srv->connect_ip.trimmed().toStdString())});
        hopFields.push_back({"auth", mpx::jstr(make_auth(sec, srv->slot, c.live, index).toStdString())});
        hopFields.push_back({"skip", mpx::jobj({{"mode", mpx::jstr(hopMode.toStdString())},
                                                {"max_skip_n", mpx::jnum(hop.max_n)},
                                                {"max_skip_m", mpx::jnum(hop.max_m)}})});
        hops.push_back(mpx::jobj(std::move(hopFields)));
        index++;
    }
    QString mode = "off";
    if (!c.hops.empty()) mode = bypass_global ? c.hops[0].skip_mode : QString("off");
    if (mode != "on" && mode != "off" && mode != "auto") mode = "auto";
    int skipN = c.hops.empty() ? c.max_n : c.hops[0].max_n;
    int skipM = c.hops.empty() ? c.max_m : c.hops[0].max_m;
    mpx::J an = mpx::jobj({{"hops", mpx::jarr(std::move(hops))},
                           {"hop_index", mpx::jnum(0)},
                           {"prev_chain", mpx::jstr(c.prev_hex.toStdString())},
                           {"skip", mpx::jobj({{"mode", mpx::jstr(mode.toStdString())},
                                               {"max_skip_n", mpx::jnum(skipN)},
                                               {"max_skip_m", mpx::jnum(skipM)}})},
                           {"v", mpx::jnum(2)},
                           {"client_tag", mpx::jstr("")}});
    // Поле profile отправляем только при явном выборе; в «авто» узел решает сам.
    if (c.profile != "auto" && coverProfileKnown(c.profile))
        an.o.push_back({"profile", mpx::jstr(c.profile.toStdString())});
    mpx::Frame f;
    f.type = mpx::kAnnounce;
    f.chain = c.live;
    std::string js = an.dump();
    f.payload.assign(js.begin(), js.end());

    // Маска объявления: профиль из настроек цепочки, в «авто» — случайный.
    // Путь и тип повторяют таблицу профилей узла, чтобы не отличаться от релея.
    static const char* faces[] = {"http2_site", "background_sync", "video",
                                  "api_chat", "game_launcher", "audio_stream"};
    std::string face;
    if (c.profile != "auto" && coverProfileKnown(c.profile)) face = c.profile.toStdString();
    else face = faces[mpx::random_bytes(1)[0] % 6];
    std::string face_path = "/static/js/chunk-2400.js";
    std::string face_type = "application/javascript";
    if (face == "video") { face_path = "/video/segment-2400.m4s"; face_type = "video/mp4"; }
    else if (face == "background_sync") { face_path = "/api/v1/sync"; face_type = "application/json"; }
    else if (face == "api_chat") { face_path = "/api/v1/messages?cursor=3"; face_type = "application/json"; }
    else if (face == "game_launcher") { face_path = "/api/v1/launcher/config"; face_type = "application/json"; }
    else if (face == "audio_stream") { face_path = "/api/v1/audio/stream-2400.m4s"; face_type = "audio/mp4"; }
    mpx::Bytes req;
    mpx::append_frame(req, f);
    pad_random(req, c.live, face);
    // --- транспорт --------------------------------------------------------
    // v2: объявление и данные — потоки нескольких общих соединений цепочки
    // (N = want_conns, по умолчанию 3, минимум 2). v1 (сервер 0.4.x, ack без
    // v/mux): прежний одиночный POST на соединение.
    QString mux_key = muxKeyFor(c.live, first, first_domain);
    // Профиль влияет и на TLS-рукопожатие, и на размеры записей на проводе.
    const WireProfile wire = wireProfileFor(c.profile);
    {
        static bool loggedShape = false;
        if (!loggedShape) {
            loggedShape = true;
            logm(QString("Профиль провода: «%1», браузерный=%2, записи %3–%4 Б.")
                     .arg(c.profile)
                     .arg(wire.browser ? "да" : "нет")
                     .arg(wire.rec_lo)
                     .arg(wire.rec_hi));
        }
    }
    std::shared_ptr<MuxGroup> group;
    // Штатное переобъявление идёт по уже открытым соединениям: новые
    // поднимаем только вместо сломанных, иначе каждое объявление рвало живые
    // потоки и провоцировало шторм TLS-рукопожатий.
    if (c.proto == 2) group = muxGet(c.uid, mux_key);
    if (!group) group = std::make_shared<MuxGroup>();
    group->key = mux_key;
    bool usedPool = false;
    std::string why;
    QString firstPeerIp;

    auto makeMux = [&]() -> std::shared_ptr<mpx::H2Mux> {
        auto mux = std::make_shared<mpx::H2Mux>();
        ServerInfo fs = first;
        QString fd = first_domain;
        bool ins = insecure;
        WireProfile wp = wire;
        mpx::H2Mux::DialFn dial = [fs, fd, ins, wp]() -> mpx::BytePipe* {
            auto* p = new ClientPipe;
            if (!dialServer(*p, fs, fd, ins, wp)) {
                delete p;
                return nullptr;
            }
            return p;
        };
        if (!mux->open(dial, first_domain.toStdString(), "/api/v1/sync", "application/json")) {
            mux->close();
            return {};
        }
        return mux;
    };

    auto dropLocalGroup = [&]() {
        if (!group) return;
        // Зарегистрированную группу не рвём из-за неудачного объявления: ею
        // ещё пользуются потоки. Закроем её ниже, только если сервер окажется v1.
        bool registered = false;
        {
            std::lock_guard<std::mutex> g(g_mux.mu);
            auto it = g_mux.byUid.find(c.uid);
            if (it != g_mux.byUid.end() && it->second.group == group) registered = true;
        }
        if (registered) return;
        group->closeAll();
        group.reset();
    };

    auto dropGroupForced = [&]() {
        if (!group) return;
        muxDropIf(c.uid, group);
        group->closeAll();
        group.reset();
    };

    // Одно объявление по одному соединению.
    auto announceOne = [&](const std::shared_ptr<mpx::H2Mux>& mux, mpx::Frame* out) -> bool {
        if (!mux || !mux->alive()) return false;
        int32_t sid = mux->openStream(face_path, face_type);
        if (sid < 0) return false;
        if (!mux->writeStream(sid, req.data(), req.size())) {
            mux->closeStream(sid);
            return false;
        }
        mpx::Bytes resp;
        uint8_t buf[4096];
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        bool got = false;
        while (std::chrono::steady_clock::now() < deadline) {
            mpx::Frame tmp;
            if (mpx::take_frame(resp, tmp)) {
                if (out) *out = std::move(tmp);
                got = true;
                break;
            }
            int n = mux->readStream(sid, buf, sizeof(buf), 200);
            if (n > 0) resp.insert(resp.end(), buf, buf + n);
            else if (n == 0) {
                if (mpx::take_frame(resp, tmp)) {
                    if (out) *out = std::move(tmp);
                    got = true;
                }
                break;
            } else if (n == -1) {
                break;
            }
        }
        mux->closeStream(sid);
        return got;
    };

    // Объявить во всех живых соединениях группы и добрать её до want_conns.
    // Чинится только сломанное: живые соединения не пересоздаются.
    auto announceOverGroup = [&](mpx::Frame& ack) -> bool {
        for (auto& dead : group->pruneDead()) {
            logm(QString("«%1»: соединение с %2 потеряно, поднимаю замену.").arg(c.name, first_domain));
            dead->close();
        }
        int okCount = 0;
        auto attempt = [&](const std::shared_ptr<mpx::H2Mux>& mux) -> bool {
            mpx::Frame got;
            if (!announceOne(mux, &got)) return false;
            if (ack.payload.empty()) ack = std::move(got);
            okCount++;
            return true;
        };
        for (auto& mux : group->snapshot()) {
            if (!mux->alive()) { mux->close(); continue; }
            // Медленный ack на живом соединении — не повод его рвать: по нему
            // может идти загрузка пользователя. Повторим объявление в
            // следующий срок, а не устроим шторм TLS-рукопожатий.
            attempt(mux);
        }
        for (auto& dead : group->pruneDead()) dead->close();
        int guard = 0;
        while (group->aliveCount() < (size_t)want_conns && guard++ < want_conns + 2) {
            auto mux = makeMux();
            if (!mux) continue;
            if (!attempt(mux)) {
                mux->close();
                continue;
            }
            group->add(mux);
        }
        const int need = std::min(want_conns, 2);
        // Достаточно одного подтверждения (в нём session и признак v2), но
        // живых соединений в группе должно быть не меньше двух.
        const bool enough = okCount >= 1 && (int)group->aliveCount() >= need;
        if (!enough) why = "не удалось объявить маршрут и держать два соединения";
        return enough;
    };

    // Прежний путь v1: отдельное соединение и один POST, как в клиенте 0.4.x.
    auto announceOverPost = [&](mpx::Frame& ack) -> bool {
        ClientPipe pipe;
        if (!dialServer(pipe, first, first_domain, insecure, wire)) { why = "нет связи с первым сервером"; return false; }
        mpx::H2Post post(&pipe);
        if (!post.open(first_domain.toStdString(), face_path, face_type)) { why = "сервер не принял маршрут"; return false; }
        if (!post.write(req.data(), req.size())) { why = "Связь оборвалась"; return false; }
        mpx::Bytes resp;
        uint8_t buf[4096];
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
        while (resp.size() < 26 && std::chrono::steady_clock::now() < deadline) {
            int n = post.read_some(buf, sizeof(buf), 200);
            if (n > 0) resp.insert(resp.end(), buf, buf + n);
            if (n < 0) break;
        }
        firstPeerIp = pipe.peer_ip();
        if (!mpx::take_frame(resp, ack)) { why = "Сервер не ответил"; return false; }
        return true;
    };

    mpx::Frame ackf;
    bool announced = false;
    if (c.proto == 2) {
        announced = announceOverGroup(ackf);
        usedPool = announced;
        if (!announced) dropLocalGroup();
    }
    if (!announced) {
        if (!announceOverPost(ackf))
            return fail(QString::fromStdString(why.empty() ? "сервер не принял маршрут" : why));
    }
    bool ok = false;
    mpx::J ack = mpx::J::parse(std::string(ackf.payload.begin(), ackf.payload.end()), &ok);
    if (!ok) return fail("не удалось прочитать ответ сервера");
    if (!ack.str("error").empty()) return fail(QString::fromStdString(ack.str("error")));

    // Действующий профиль выбирает узел; запоминаем его для журнала/настроек.
    {
        const QString eff = QString::fromStdString(ack.str("profile"));
        if (coverProfileKnown(eff)) c.eff_profile = eff;
    }

    // Мультиплекс включаем, только если сервер прямо подтвердил версию 2.
    int ackV = ack.get("v") ? (int)ack.num("v", 1) : 1;
    int ackMux = ack.get("mux") ? (int)ack.num("mux", 0) : (ackV >= 2 ? 1 : 0);
    bool muxAck = ackV >= 2 && ackMux >= 1;
    if (muxAck && !usedPool) {
        // Сервер умеет v2, а объявились ещё одиночным POST. Поднимаем общие
        // соединения и повторяем объявление уже в них: дальше цепочка живёт
        // несколькими TLS-соединениями, а не новым на каждый поток.
        mpx::Frame poolAck;
        if (announceOverGroup(poolAck)) {
            bool ok2 = false;
            mpx::J a2 = mpx::J::parse(std::string(poolAck.payload.begin(), poolAck.payload.end()), &ok2);
            if (ok2 && a2.str("error").empty()) c.proto = 2;
            else { dropLocalGroup(); c.proto = 1; }
        } else { dropLocalGroup(); c.proto = 1; }
    } else if (muxAck && usedPool) {
        c.proto = 2;
    } else {
        // Сервер не подтвердил v2 — общие соединения не нужны.
        dropGroupForced();
        c.proto = 1;
    }

    uint8_t sec[32];
    if (!mpx::decode_key(first.key.toStdString(), sec)) return fail("ключ доступа не подошёл");
    mpx::Bytes raw = mpx::b64_decode(ack.str("session"));
    mpx::Bytes sk = mpx::hkdf_sha3(sec, 32, "sess:" + mpx::hex_encode(c.live.data(), 16));
    uint8_t k[32];
    std::memcpy(k, sk.data(), 32);
    mpx::Bytes sess = mpx::open_aead(k, c.live.data(), 16, raw.data(), raw.size());
    if (sess.size() != 32) return fail("не удалось установить защищённое соединение");
    c.session = sess;
    c.degraded = ack.flag("degraded");
    // Сервер 0.5.1+ умеет UDP-релей (kControl proto=udp). Старые узлы поле не
    // присылают: туннель тогда не открывает UDP-потоки, DNS идёт TCP-путём.
    c.udp_ok = ack.flag("udp");
    logm(QString("«%1»: подключён через %2%3.").arg(c.name, first_domain,
                                                   c.proto == 2 ? " (общее соединение)" : QString()));
    if (rotate) {
        // Проба новой цепочки — только отдельным потоком уже открытого общего
        // соединения (TLS-сессия не новая, отдельных TCP-подключений нет).
        // Если пула ещё нет (прежний протокол v1), пробу не делаем вовсе:
        // годность маршрута уже доказал ответ на объявление, а здоровье дальше
        // видно по ошибкам потоков — лишний «холодный» TLS-хендшейк только
        // выдавал клиента в захвате.
        bool probeOk = false;
        bool started = false;
        auto probeMux = c.proto == 2 && group ? group->pick() : nullptr;
        if (probeMux && probeMux->alive()) {
            QByteArray meta = QString("{\"proto\":\"tcp\",\"target\":\"example.com:443\"}").toUtf8();
            int32_t sid = probeMux->openStream("/api/v1/sync", "application/json");
            if (sid >= 0) {
                started = true;
                mpx::Bytes ct = mpx::seal(k, c.live.data(), 16, (const uint8_t*)meta.data(), meta.size());
                mpx::Frame cf;
                cf.type = mpx::kControl;
                cf.chain = c.live;
                cf.payload = ct;
                mpx::Bytes enc;
                mpx::append_frame(enc, cf);
                probeOk = probeMux->writeStream(sid, enc.data(), enc.size());
                if (probeOk) {
                    uint8_t pbuf[512];
                    int pn = probeMux->readStream(sid, pbuf, sizeof(pbuf), 1500);
                    if (pn == -1) probeOk = false;
                }
                probeMux->closeStream(sid);
            }
        }
        if (started) logm(QString("Проверка «%1» %2.").arg(c.name, probeOk ? "прошла" : "не прошла"));
        if (started && !probeOk) return fail("новый маршрут не прошёл проверку, трафик остаётся на прежнем");
    }
    if (!c.hops.empty()) {
        QString ip = firstPeerIp;
        if (ip.isEmpty()) ip = first.connect_ip.trimmed();
        if (ip.isEmpty()) ip = host_ip(first_domain);
        if (ip.isEmpty()) ip = dialHost(first, first_domain);
        c.hops[0].live_ip = ip;
        c.hops[0].live_for = c.hops[0].domain;
        for (size_t hi = 1; hi < c.hops.size(); ++hi) {
            QString hopIp;
            for (const auto& s : servers)
                if (s.id == c.hops[hi].server_id && (c.hops[hi].slot.isEmpty() || s.slot == c.hops[hi].slot)) {
                    hopIp = s.connect_ip.trimmed();
                    break;
                }
            if (hopIp.isEmpty()) hopIp = host_ip(c.hops[hi].domain);
            c.hops[hi].live_ip = hopIp;
            c.hops[hi].live_for = c.hops[hi].domain;
        }
    }
    // Группу ставим только после успешной проверки: прежняя уходит в
    // отставку, её начатые потоки доживают, новые идут уже в новую.
    if (c.proto == 2 && group && group->aliveCount() > 0) muxInstall(c.uid, mux_key, group);
    else if (group) dropGroupForced();
    // Ротация удалась — снимаем пометку о прошлом неудачном выборе.
    if (rotate)
        for (auto& h : c.hops) {
            h.bad_pick = -1;
            h.bad_until = {};
        }
    c.ready = true;
    c.fail_streak = 0;
    c.next_try = {};
    c.last_announce = std::chrono::steady_clock::now();
    if (c.last_advance.time_since_epoch().count() == 0) c.last_advance = std::chrono::steady_clock::now();
    c.applied_gen = c.force_gen;
    markPhase(c, Face::Live, "работает");
    c.prev_hex.clear();
    c.status = c.degraded ? "Работает нестабильно" : "Готов";
    logm(QString("«%1» %2.").arg(c.name, c.status == "Готов" ? "работает" : c.status));
    return true;
}

// Джиттер срока переобъявления: детерминированный для пары «uid + момент
// прошлого объявления», поэтому announce_all и announceWaitMs считают его
// одинаково. Убирает ровный «машинный» ритм служебных объявлений на проводе.
namespace {
int announceJitterMs(int uid, std::chrono::steady_clock::time_point last, int everySec) {
    if (everySec <= 0) everySec = 60;
    const int span = std::max(1000, everySec * 1000 / 6);  // ±every/6
    const long long ns =
        (long long)std::chrono::duration_cast<std::chrono::nanoseconds>(last.time_since_epoch()).count();
    quint64 h = (quint64)ns ^ ((quint64)(quint32)uid * 0x9e3779b97f4a7c15ull);
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdull;
    h ^= h >> 33;
    return (int)(h % (quint64)(2 * span + 1)) - span;
}
}  // namespace

void announce_all() {
    std::vector<ChainCfg> chains;
    std::vector<ServerInfo> servers;
    QString peer;
    bool insecure = true, bypass = true, on = false;
    int every = 60;
    int want_conns = 3;
    {
        std::lock_guard<std::mutex> g(S->mu);
        on = S->enabled;
        chains = S->chains;
        servers = S->servers;
        peer = S->peer;
        insecure = S->insecure;
        bypass = S->bypass_global;
        every = S->reannounce;
        want_conns = S->mux_conn;
    }
    publish_hop_ips(chains, servers);
    if (!on) {
        // Выключено — общие соединения больше не нужны, не держим сокеты.
        muxCloseAll();
        return;
    }
    if (chains.empty()) {
        muxCloseAll();
        std::lock_guard<std::mutex> g(S->mu);
        S->status = "Соберите маршрут";
        return;
    }
    // Все цепочки выключены пользователем: подключать нечего, и это не ошибка.
    bool anyEnabled = false;
    for (const auto& c : chains)
        if (c.enabled) { anyEnabled = true; break; }
    if (!anyEnabled) {
        muxCloseAll();
        std::lock_guard<std::mutex> g(S->mu);
        S->status = "Все маршруты выключены";
        return;
    }
    auto now = std::chrono::steady_clock::now();
    for (auto& c : chains) {
        if (!c.enabled || c.hops.empty()) continue;
        bool needRotate = !c.ready || c.force_gen != c.applied_gen;
        // Пора объявлять? Готовую цепочку — раз в reannounce плюс небольшой
        // джиттер (чтобы на проводе не было ровного «машинного» ритма),
        // неготовую — когда истёк backoff после прошлой неудачи. Это и убирает
        // шторм: каждая цепочка объявляется не чаще своего срока.
        std::chrono::steady_clock::time_point due;
        if (needRotate) {
            due = c.next_try.time_since_epoch().count() != 0 ? c.next_try : now;
        } else if (c.last_announce.time_since_epoch().count() != 0) {
            due = c.last_announce + std::chrono::seconds(every) +
                  std::chrono::milliseconds(announceJitterMs(c.uid, c.last_announce, every));
            if (c.next_try > due) due = c.next_try;
        } else {
            due = now;
        }
        if (now < due) continue;
        if (needRotate) {
            std::lock_guard<std::mutex> g(S->mu);
            for (auto& dst : S->chains)
                if (dst.uid == c.uid) {
                    if (!c.ready) {
                        markPhase(dst, Face::Init, "готовится к запуску");
                        dst.status = "Запуск";
                    } else {
                        markPhase(dst, Face::Stale, "меняет маршрут");
                        dst.status = "Пересоздание";
                    }
                }
        }
        announce_chain(c, servers, peer, insecure, bypass, every, want_conns);
    }
    std::vector<std::shared_ptr<MuxGroup>> staleMux;
    {
        std::lock_guard<std::mutex> g(S->mu);
        bool any = false, bad = false, deg = false;
        std::vector<int> keep;
        for (auto& src : chains) {
            if (src.enabled) keep.push_back(src.uid);
            for (auto& dst : S->chains) {
                if (dst.uid != src.uid) continue;
                dst.live = src.live;
                dst.id_hex = src.id_hex;
                dst.prev_hex = src.prev_hex;
                dst.sig = src.sig;
                dst.live_ok = src.live_ok;
                dst.session = src.session;
                dst.ready = src.ready;
                dst.degraded = src.degraded;
                dst.udp_ok = src.udp_ok;
                dst.face = src.face;
                dst.phase = src.phase;
                dst.face_since = src.face_since;
                dst.applied_gen = src.applied_gen;
                dst.last_advance = src.last_advance;
                dst.last_announce = src.last_announce;
                dst.next_try = src.next_try;
                dst.fail_streak = src.fail_streak;
                dst.proto = src.proto;
                dst.eff_profile = src.eff_profile;
                if (dst.force_gen < src.force_gen) dst.force_gen = src.force_gen;
                dst.status = src.status;
                dst.hops = src.hops;
            }
            if (src.enabled) {
                if (src.ready) any = true;
                if (src.degraded) deg = true;
                if (!src.ready) bad = true;
            }
        }
        if (any && deg) S->status = "Работает нестабильно";
        else if (any) S->status = "Маршрут готов";
        else if (bad) S->status = "Ошибка";
        // Удалённые и выключенные цепочки больше не держат общее соединение.
        std::lock_guard<std::mutex> gm(g_mux.mu);
        for (auto it = g_mux.byUid.begin(); it != g_mux.byUid.end();) {
            if (std::find(keep.begin(), keep.end(), it->first) != keep.end()) {
                ++it;
                continue;
            }
            staleMux.push_back(it->second.group);
            it = g_mux.byUid.erase(it);
        }
        for (auto it = g_mux.retired.begin(); it != g_mux.retired.end();) {
            if (std::find(keep.begin(), keep.end(), it->uid) != keep.end()) {
                ++it;
                continue;
            }
            staleMux.push_back(it->group);
            it = g_mux.retired.erase(it);
        }
    }
    // Закрываем вне S->mu: close() ждёт поток-насос, а он не должен упираться
    // в блокировки состояния приложения.
    for (auto& grp : staleMux) grp->closeAll();
    muxPruneRetired();
}

// Через сколько миллисекунд снова запускать объявление: ближайший срок по
// цепочкам (интервал переобъявления, backoff после неудачи или «пора впервые»).
int announceWaitMs(const State& s) {
    auto now = std::chrono::steady_clock::now();
    if (!s.enabled) return 60000;
    int best = 60000;
    for (const auto& c : s.chains) {
        if (!c.enabled || c.hops.empty()) continue;
        std::chrono::steady_clock::time_point due;
        bool needRotate = !c.ready || c.force_gen != c.applied_gen;
        if (needRotate) {
            due = c.next_try.time_since_epoch().count() != 0 ? c.next_try : now;
        } else if (c.last_announce.time_since_epoch().count() != 0) {
            due = c.last_announce + std::chrono::seconds(s.reannounce) +
                  std::chrono::milliseconds(announceJitterMs(c.uid, c.last_announce, s.reannounce));
            if (c.next_try > due) due = c.next_try;
        } else {
            due = now;
        }
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(due - now).count();
        if (ms < best) best = (int)ms;
    }
    if (best < 0) best = 0;
    if (best > 60000) best = 60000;
    return best;
}

