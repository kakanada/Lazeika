#pragma once
// Цепочки и соединения клиента: TLS-труба (ClientPipe), профили маскировки
// объявления, объявление цепочки на узле, пул общих соединений версии 2
// (MuxGroup/MuxRegistry с ротацией и «отставными» группами).
#include "client_types.hpp"

// Профиль провода: размеры исходящих TLS-записей. Вид TLS-рукопожатия больше
// не зависит от профиля маскировки: единый браузероподобный ClientHello (TLS
// 1.3 + 1.2) уходит во всех соединениях клиента — объявлении, общем пуле,
// проверках и TUN. Байты копятся крупными записями 12–16 КиБ со случайным
// хвостом, без квантования, как у браузера на bulk-потоке.
struct WireProfile {
    bool browser = true;   // всегда браузероподобный ClientHello (оставлено для журнала)
    int rec_lo = 12288;    // нижняя граница полезной части TLS-записи
    int rec_hi = 16184;    // верхняя: 16 КиБ минус случайный хвост
    int tail_max = 200;    // случайный хвост к каждой записи, байт
};

WireProfile wireProfileFor(const QString& profile);
void ensureTlsBackend();
void applyBrowserTls(QSslConfiguration& conf);
void logTlsProbe(const QSslConfiguration& conf, const QSslSocket& sock, const WireProfile& wp,
                 const QString& sni, bool ticketOffered);

// Кэш сессионных тикетов TLS (session resumption). Ключ — SNI, адрес TCP и
// порт: один и тот же тикет нельзя предлагать чужому имени или другому узлу.
// Тикеты живут в памяти процесса, на диск не пишутся.
QByteArray tlsTicketLoad(const QString& key);
void tlsTicketSave(const QString& key, const QByteArray& ticket, int lifetimeSec);

// Клиентское TLS-соединение с раздельными адресом TCP и TLS-именем:
// TCP идёт на host, а SNI/ALPN/проверка сертификата — на tlsName.
class ClientPipe : public mpx::BytePipe {
public:
    void set_profile(const WireProfile& wp) { prof_ = wp; }

    bool connect_host(const QString& host, quint16 port, bool insecure,
                      const QString& tlsName = QString(), const WireProfile& wp = WireProfile()) {
        prof_ = wp;
        ensureTlsBackend();
        QSslConfiguration conf = QSslConfiguration::defaultConfiguration();
        conf.setAllowedNextProtocols({QByteArrayLiteral("h2")});
        // Единый профиль для ВСЕХ соединений: и для объявления, и для пула, и
        // для коротких проверок. Раньше профиль маскировки мог выбрать
        // «приложение» и тогда в ClientHello предлагались TLS 1.0/1.1 — это и
        // выдавало клиента, теперь так не бывает.
        applyBrowserTls(conf);
        if (insecure) conf.setPeerVerifyMode(QSslSocket::VerifyNone);
        // SNI и проверка сертификата — по домену, TCP — по host (может быть IP).
        const QString sni = tlsName.trimmed().isEmpty() ? host : tlsName.trimmed();
        // Тикет прошлой сессии к этому же узлу: TLS 1.3 делает shortened
        // handshake без повторной передачи сертификата. Ключ включает адрес
        // TCP, чтобы не предлагать тикет одного узла другому с тем же SNI.
        ticket_key_ = sni.toLower() + "|" + host.toLower() + ":" + QString::number(port);
        const QByteArray cached = tlsTicketLoad(ticket_key_);
        ticket_offered_ = !cached.isEmpty();
        if (ticket_offered_) conf.setSessionTicket(cached);
        sock_.setProxy(QNetworkProxy::NoProxy);
        sock_.setSslConfiguration(conf);
        // Как у браузера: без задержки Нейгла и с TCP keep-alive на долгих h2.
        sock_.setSocketOption(QAbstractSocket::LowDelayOption, 1);
        sock_.setSocketOption(QAbstractSocket::KeepAliveOption, 1);
        if (!ticket_hookup_) {
            ticket_hookup_ = true;
            QObject::connect(&sock_, &QSslSocket::newSessionTicketReceived, &sock_,
                             [this] { rememberTicket(); }, Qt::DirectConnection);
        }
        sock_.connectToHostEncrypted(host, port, sni);
        if (!sock_.waitForEncrypted(7000)) {
            err_ = sock_.errorString();
            return false;
        }
        // NewSessionTicket может прийти прямо в полёте рукопожатия.
        rememberTicket();
        logTlsProbe(conf, sock_, prof_, sni, ticket_offered_);
        target_ = next_target();
        return true;
    }
    int read_some(uint8_t* buf, int cap, int timeout_ms) override {
        if (sock_.bytesAvailable() <= 0 && !sock_.waitForReadyRead(timeout_ms))
            return sock_.state() == QAbstractSocket::ConnectedState ? 0 : -1;
        const int n = (int)sock_.read(reinterpret_cast<char*>(buf), cap);
        // Тикет приходит уже после рукопожатия, отдельной записью; ловим его на
        // первом же чтении, чтобы следующее соединение возобновилось.
        if (n > 0 && last_ticket_.isEmpty()) rememberTicket();
        return n;
    }
    int write_all(const uint8_t* buf, int n) override {
        if (failed_) return -1;
        if (n <= 0) return n;
        if (out_.size() == off_) {
            out_.clear();
            off_ = 0;
            since_ = std::chrono::steady_clock::now();
        }
        out_.insert(out_.end(), buf, buf + (size_t)n);
        return pump(false) ? n : -1;
    }
    void flush_pending(bool force) override { pump(force); }
    void close() override {
        // Не терять уже накопленное: досылаем и только потом закрываем.
        if (!failed_) pump(true);
        if (sock_.state() == QAbstractSocket::ConnectedState) {
            // Дочитываем хвост: закрытие с непрочитанными данными ядро делает
            // через RST, а после close_notify собеседник вправе закрыть сам.
            sock_.readAll();
            sock_.disconnectFromHost();  // close_notify + FIN
            if (sock_.state() != QAbstractSocket::UnconnectedState) sock_.waitForDisconnected(250);
        }
        if (sock_.state() != QAbstractSocket::UnconnectedState) sock_.abort();
    }
    QString error() const { return err_; }
    QString peer_ip() const {
        QHostAddress a = sock_.peerAddress();
        if (a.isNull()) return {};
        if (a.protocol() == QAbstractSocket::IPv4Protocol) return a.toString();
        bool ok = false;
        quint32 v4 = a.toIPv4Address(&ok);
        if (ok) return QHostAddress(v4).toString();
        return a.toString();
    }

private:
    // Сколько держать неполную запись, чтобы дождаться соседних кадров:
    // короткая пауза не мешает протоколу, но убирает мозаику мелких записей.
    static std::chrono::milliseconds hold_ms() { return std::chrono::milliseconds(6); }

    // Запомнить тикет TLS-сессии для следующего соединения к тому же узлу.
    // Зовётся из сигнала newSessionTicketReceived и после рукопожатия/чтения.
    void rememberTicket() {
        const QSslConfiguration conf = sock_.sslConfiguration();
        const QByteArray t = conf.sessionTicket();
        if (t.isEmpty() || t == last_ticket_) return;
        last_ticket_ = t;
        tlsTicketSave(ticket_key_, t, conf.sessionTicketLifeTimeHint());
    }

    size_t next_target() {
        const mpx::Bytes r = mpx::random_bytes(6);
        const uint32_t a = (uint32_t)r[0] | ((uint32_t)r[1] << 8) | ((uint32_t)r[2] << 16) |
                           ((uint32_t)r[3] << 24);
        const uint32_t b = (uint32_t)r[4] | ((uint32_t)r[5] << 8);
        int span = prof_.rec_hi - prof_.rec_lo + 1;
        if (span < 1) span = 1;
        const int base = prof_.rec_lo + (int)(a % (uint32_t)span);
        const int tail = prof_.tail_max > 0 ? (int)(b % (uint32_t)(prof_.tail_max + 1)) : 0;
        size_t t = (size_t)std::max(1, base + tail);
        if (t > 16384) t = 16384;  // предел полезной части записи TLS
        return t;
    }

    bool write_raw(size_t n) {
        size_t sent = 0;
        while (sent < n) {
            const qint64 w = sock_.write(reinterpret_cast<const char*>(out_.data() + off_ + sent),
                                         (qint64)(n - sent));
            if (w <= 0) return false;
            if (!sock_.waitForBytesWritten(8000)) return false;
            sent += (size_t)w;
        }
        return true;
    }

    // Отправить готовые записи. force — не ждать накопления (короткие
    // одноразовые запросы), иначе отдаём, когда набралась запись или вышло
    // время удержания.
    bool pump(bool force) {
        if (failed_) return false;
        while (true) {
            if (target_ == 0) target_ = next_target();
            size_t have = out_.size() - off_;
            if (have == 0) {
                out_.clear();
                off_ = 0;
                target_ = next_target();
                since_ = {};
                return true;
            }
            bool due = force || have >= target_;
            if (!due) {
                auto since = since_.time_since_epoch().count() != 0 ? since_
                                                                   : std::chrono::steady_clock::now();
                if (std::chrono::steady_clock::now() - since >= hold_ms()) due = true;
            }
            if (!due) return true;
            const size_t n = have >= target_ ? target_ : have;
            if (!write_raw(n)) {
                failed_ = true;
                return false;
            }
            off_ += n;
            target_ = next_target();
            since_ = std::chrono::steady_clock::now();
            if (off_ == out_.size()) {
                out_.clear();
                off_ = 0;
                since_ = {};
            } else if (off_ >= (256u << 10)) {
                out_.erase(out_.begin(), out_.begin() + (std::ptrdiff_t)off_);
                off_ = 0;
            }
            if (force && (out_.size() - off_) < target_) return true;
        }
    }

    QSslSocket sock_;
    QString err_;
    WireProfile prof_;
    QString ticket_key_;          // SNI + адрес TCP + порт, к которым относится тикет
    QByteArray last_ticket_;      // последний сохранённый тикет этой трубы
    bool ticket_offered_ = false; // предложили серверу возобновление
    bool ticket_hookup_ = false;  // сигнал newSessionTicketReceived подключён
    std::vector<uint8_t> out_;
    size_t off_ = 0;
    size_t target_ = 0;
    std::chrono::steady_clock::time_point since_{};
    bool failed_ = false;
};

// --- Общие соединения версии 2 (несколько на цепочку) ----------------------
// На цепочку держим N независимых соединений (по умолчанию 3, минимум 2):
// объявление уходит в каждое, новые потоки раскидываются round-robin. Так на
// проводе видно несколько параллельных TLS-соединений к одному узлу, как у
// обычного браузера, а сбой одного соединения не рвёт остальные.
struct MuxGroup {
    QString key;
    std::mutex mu;
    std::vector<std::shared_ptr<mpx::H2Mux>> muxes;
    size_t rr = 0;
    std::chrono::steady_clock::time_point born = std::chrono::steady_clock::now();

    // Следующее живое соединение по кругу. Пусто — все мертвы.
    std::shared_ptr<mpx::H2Mux> pick() {
        std::lock_guard<std::mutex> g(mu);
        if (muxes.empty()) return {};
        for (size_t i = 0; i < muxes.size(); i++) {
            const size_t at = (rr + i) % muxes.size();
            if (muxes[at] && muxes[at]->alive()) {
                rr = (at + 1) % muxes.size();
                return muxes[at];
            }
        }
        return {};
    }
    void add(const std::shared_ptr<mpx::H2Mux>& m) {
        if (!m) return;
        std::lock_guard<std::mutex> g(mu);
        muxes.push_back(m);
    }
    size_t aliveCount() {
        std::lock_guard<std::mutex> g(mu);
        size_t n = 0;
        for (auto& m : muxes)
            if (m && m->alive()) n++;
        return n;
    }
    size_t size() {
        std::lock_guard<std::mutex> g(mu);
        return muxes.size();
    }
    std::vector<std::shared_ptr<mpx::H2Mux>> snapshot() {
        std::lock_guard<std::mutex> g(mu);
        return muxes;
    }
    // Убрать мёртвые из группы, вернув их закрыть вызывающему.
    std::vector<std::shared_ptr<mpx::H2Mux>> pruneDead() {
        std::vector<std::shared_ptr<mpx::H2Mux>> dead;
        std::lock_guard<std::mutex> g(mu);
        std::vector<std::shared_ptr<mpx::H2Mux>> keep;
        for (auto& m : muxes) {
            if (!m) continue;
            if (m->alive()) keep.push_back(m);
            else dead.push_back(m);
        }
        muxes.swap(keep);
        if (rr >= muxes.size()) rr = 0;
        return dead;
    }
    size_t streamCount() {
        size_t n = 0;
        for (auto& m : snapshot())
            if (m) n += m->streamCount();
        return n;
    }
    void closeAll() {
        for (auto& m : snapshot())
            if (m) m->close();
    }
};

struct MuxRegistry {
    std::mutex mu;
    struct Entry {
        std::shared_ptr<MuxGroup> group;
        QString key;
    };
    // Группа прежней цепочки после смены. Не рвём её сразу: потоки, начатые до
    // ротации, должны дожить до конца, иначе каждый переход рвёт загрузки.
    // Закрываем, когда потоков не осталось (с небольшим запасом) или когда
    // истекает срок жизни прежней цепочки на узле (150 с).
    struct Retired {
        int uid = 0;
        std::shared_ptr<MuxGroup> group;
        std::chrono::steady_clock::time_point born{};
        std::chrono::steady_clock::time_point until{};
    };
    std::map<int, Entry> byUid;
    std::vector<Retired> retired;
};

// Профили маскировки объявления. Список и диапазоны добивки те же, что у
// узла (server.cpp kProfileTable), чтобы клиент и релей не расходились.
extern const char* const kCoverProfiles[];
bool coverProfileKnown(const QString& p);
QString coverProfileNormalized(const QString& p);
void pad_random(mpx::Bytes& out, const std::array<uint8_t, 16>& chain, const std::string& profile);

// Подпись auth-билета и идентификатор цепочки.
QString make_auth(const uint8_t sec[32], const QString& slot, const std::array<uint8_t, 16>& chain,
                  int hop);
void set_id(ChainCfg& c, bool rotate);
void markPhase(ChainCfg& c, Face face, const QString& phase);

// Адрес/имя для TCP и TLS: connect_ip (если задан) и SNI по домену.
QString portOf(const ServerInfo& s);
QString dialHost(const ServerInfo& s, const QString& domain);
QString dialTlsName(const ServerInfo& s, const QString& domain);
bool dialServer(ClientPipe& pipe, const ServerInfo& s, const QString& domain, bool insecure,
                const WireProfile& wp = WireProfile());
QString host_ip(const QString& host);

// Пул общих соединений: ключ цепочки + первый узел.
QString muxKeyFor(const std::array<uint8_t, 16>& chain, const ServerInfo& srv, const QString& domain);
std::shared_ptr<MuxGroup> muxGet(int uid, const QString& key);
void muxInstall(int uid, const QString& key, const std::shared_ptr<MuxGroup>& group);
void muxPruneRetired();
void muxDropIf(int uid, const std::shared_ptr<MuxGroup>& group);
void muxPrune(const std::vector<int>& keep);
void muxCloseAll();

// Объявление цепочек на узлах и ожидание следующего круга.
void announceSoon();
void chainNeedsReannounce(int uid, const std::array<uint8_t, 16>& chain);
void publish_hop_ips(std::vector<ChainCfg>& chains, const std::vector<ServerInfo>& servers);
bool announce_chain(ChainCfg& c, const std::vector<ServerInfo>& servers, const QString& peer,
                    bool insecure, bool bypass_global, int reannounce_sec, int want_conns);
void announce_all();
int announceWaitMs(const State& s);

// Фоновый поток объявления: просыпается по таймеру ближайшей цепочки.
class AnnThread : public QThread {
    void run() override {
        while (!isInterruptionRequested()) {
            {
                std::lock_guard<std::mutex> g(S->mu);
                S->announce_now = false;
            }
            announce_all();
            muxPruneRetired();
            int waitMs = 60000;
            {
                std::lock_guard<std::mutex> g(S->mu);
                waitMs = announceWaitMs(*S);
            }
            if (waitMs < 200) waitMs = 200;
            int slept = 0;
            while (slept < waitMs && !isInterruptionRequested()) {
                QThread::msleep(100);
                slept += 100;
                bool wake = false;
                {
                    std::lock_guard<std::mutex> g(S->mu);
                    wake = S->announce_now;
                }
                if (wake) break;
                if (slept % 5000 == 0) muxPruneRetired();
            }
        }
    }
};
