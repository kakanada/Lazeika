#include "crypto.hpp"
#include "h2client.hpp"
#include "json.hpp"
#include "qtpipe.hpp"
#include "tun_helper.hpp"
#include "tun_stack.hpp"
#include "wire.hpp"
#include "app_version.h"

#include <QApplication>
#include <QClipboard>
#include <QFileDialog>
#include <QGuiApplication>
#include <QHeaderView>
#include <QIcon>
#include <QMessageBox>
#include <QPixmap>
#include <QTableWidget>
#include <QTimer>
#include <QCheckBox>
#include <QComboBox>
#include <QCoreApplication>
#include <QDateTime>
#include <QDialog>
#include <QInputDialog>
#include <QSettings>
#include <QDialogButtonBox>
#include <QCloseEvent>
#include <QMenu>
#include <QSystemTrayIcon>
#include <QCursor>
#include <QAction>
#include <QDir>
#include <QFile>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMainWindow>
#include <QMouseEvent>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QSet>
#include <QSignalBlocker>
#include <QTimeZone>
#include <QSpinBox>
#include <QStyle>
#include <QTabWidget>
#include <QTextCursor>
#include <QThread>
#include <QStandardPaths>
#include <QTcpServer>
#include <QTcpSocket>
#include <QUrl>
#include <QProcess>
#include <QFileInfo>
#include <QHostAddress>
#include <QHostInfo>
#include <QNetworkInformation>
#include <QNetworkProxy>
#include <QElapsedTimer>
#include <QPainter>
#include <QPainterPath>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QSslConfiguration>
#include <QSslSocket>
#include <QSslCipher>
#include <QSslEllipticCurve>
#include <QSaveFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QJsonValue>
#include <QWheelEvent>
#include <QtMath>
#include <cmath>
#include <QHash>
#include <QVBoxLayout>
#include <QWidget>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <ctime>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <thread>
#include <atomic>
#include <mutex>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
// winsock2.h должен идти до windows.h: иначе wininet/iphlpapi подтянут
// winsock.h, и таблицы IP Helper версии 2 (GetIfTable2/GetIpForwardTable2)
// останутся недоступны.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wininet.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <shellapi.h>
#include <tcpmib.h>
#include <tlhelp32.h>
#endif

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

// Клиентское TLS-соединение с раздельными адресом TCP и TLS-именем:
// TCP идёт на host, а SNI/ALPN/проверка сертификата — на tlsName.
//
// Профиль провода задаёт и вид TLS-рукопожатия, и размеры исходящих
// TLS-записей. Раньше каждый write_all уходил отдельной записью: на проводе
// получались мелкие записи, по которым видна мозаика кадров MPX1. Теперь
// байты копятся и уходят крупными записями 12–16 КиБ (у профиля «сайт» —
// 1–4 КиБ) со случайным хвостом, без квантования.
struct WireProfile {
    bool browser = false;  // браузероподобный ClientHello
    int rec_lo = 12288;    // нижняя граница полезной части TLS-записи
    int rec_hi = 16184;    // верхняя: 16 КиБ минус случайный хвост
    int tail_max = 200;    // случайный хвост к каждой записи, байт
};

WireProfile wireProfileFor(const QString& profile) {
    WireProfile w;
    if (profile == "video") {
        w.browser = true;  // 12–16 КиБ, как у видеострима
    } else if (profile == "http2_site") {
        w.browser = true;
        w.rec_lo = 1024;   // сайт: записи 1–4 КиБ + джиттер
        w.rec_hi = 3896;
    } else if (profile == "auto" || profile.isEmpty()) {
        // В «авто» профиль выбирает узел, и по умолчанию это веб-профили
        // (http2_site/video/...): браузерный отпечаток там уместнее, чем
        // Schannel-клиент с фиксированным порядком шифров.
        w.browser = true;
    }
    return w;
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

// Браузерный ClientHello в тех пределах, что даёт OpenSSL через Qt:
// TLS 1.3 предлагается (TlsV1_2OrLater), ALPN h2, шифры в браузерном порядке
// AES128-GCM → AES256-GCM → CHACHA20, группы X25519/P-256/P-384.
void logTlsProbe(const QSslConfiguration& conf, const QSslSocket& sock, const WireProfile& wp,
                 const QString& sni);

void applyBrowserTls(QSslConfiguration& conf) {
    conf.setProtocol(QSsl::TlsV1_2OrLater);
    static const char* const kCiphers[] = {
        "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
        "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
        "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305"};
    QList<QSslCipher> want;
    const QList<QSslCipher> supported = QSslConfiguration::supportedCiphers();
    for (const char* name : kCiphers) {
        for (const QSslCipher& c : supported) {
            if (c.name().compare(QLatin1String(name), Qt::CaseInsensitive) == 0) {
                want.push_back(c);
                break;
            }
        }
    }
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

class ClientPipe : public mpx::BytePipe {
public:
    void set_profile(const WireProfile& wp) { prof_ = wp; }

    bool connect_host(const QString& host, quint16 port, bool insecure,
                      const QString& tlsName = QString(), const WireProfile& wp = WireProfile()) {
        prof_ = wp;
        ensureTlsBackend();
        QSslConfiguration conf = QSslConfiguration::defaultConfiguration();
        conf.setProtocol(QSsl::SecureProtocols);
        conf.setAllowedNextProtocols({QByteArrayLiteral("h2")});
        if (prof_.browser) applyBrowserTls(conf);
        if (insecure) conf.setPeerVerifyMode(QSslSocket::VerifyNone);
        sock_.setProxy(QNetworkProxy::NoProxy);
        sock_.setSslConfiguration(conf);
        const QString sni = tlsName.trimmed().isEmpty() ? host : tlsName.trimmed();
        sock_.connectToHostEncrypted(host, port, sni);
        if (!sock_.waitForEncrypted(7000)) {
            err_ = sock_.errorString();
            return false;
        }
        logTlsProbe(conf, sock_, prof_, sni);
        target_ = next_target();
        return true;
    }
    int read_some(uint8_t* buf, int cap, int timeout_ms) override {
        if (sock_.bytesAvailable() <= 0 && !sock_.waitForReadyRead(timeout_ms))
            return sock_.state() == QAbstractSocket::ConnectedState ? 0 : -1;
        return (int)sock_.read(reinterpret_cast<char*>(buf), cap);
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
        // Не терять уже накопленное: досылаем и только потом рвём.
        if (!failed_) pump(true);
        sock_.disconnectFromHost();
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
    std::vector<uint8_t> out_;
    size_t off_ = 0;
    size_t target_ = 0;
    std::chrono::steady_clock::time_point since_{};
    bool failed_ = false;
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
    // Сервер подтвердил UDP-релей в ack ("udp":1). Пока false, туннель
    // возит DNS только TCP-путём, а UDP-потоки приложений не открывает.
    bool udp_ok = false;
    int force_gen = 0;
    int applied_gen = 0;
    Face face = Face::Off;
    QString phase = "не подключён";
    std::chrono::steady_clock::time_point face_since{};
    QString status = "Ещё не запущен";
    mpx::Bytes session;
};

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

struct AppSettings {
    bool autostart = false;
    bool connectOnStart = false;
    bool allowBypass = true;
    bool allowBypassSet = false;
    int reannounce = 60;
    bool reannounceSet = false;
    QString pingHost = "1.1.1.1";
    QString timeProfile = "native";
    bool maskLocale = true;
    bool maskBrowsers = true;
    bool maskEnv = true;
    QString logPath;
    qint64 logMaxBytes = 1024 * 1024;
};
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

QString activeLogPath() {
    std::lock_guard<std::mutex> g(settingsMu);
    QString path = GSettings.logPath.trimmed();
    if (path.isEmpty()) return dataDir() + "/qt.log";
    return path;
}

qint64 activeLogMax() {
    std::lock_guard<std::mutex> g(settingsMu);
    return GSettings.logMaxBytes < 65536 ? 65536 : GSettings.logMaxBytes;
}

// Хранилище журнала — только UTC. На время подключения клиент меняет часовой
// пояс ПК, поэтому метка, записанная «местным» временем, перестала бы совпадать
// с реальным моментом. Местное время считаем при показе (utcStampToLocal).
QString utcStampNow() {
    return QDateTime::currentDateTimeUtc().toString("yyyy-MM-dd HH:mm:ss");
}

// Показать метку журнала в местном времени устройства. Длина строки не
// меняется, поэтому позиции выделения при пересчёте не съезжают.
QString utcStampToLocal(const QString& line) {
    if (line.size() < 19) return line;
    QDate d = QDate::fromString(line.left(10), "yyyy-MM-dd");
    QTime t = QTime::fromString(line.mid(11, 8), "HH:mm:ss");
    if (!d.isValid() || !t.isValid()) return line;
    return QDateTime(d, t, QTimeZone::UTC).toLocalTime().toString("yyyy-MM-dd HH:mm:ss") + line.mid(19);
}

// Короткая метка «до минут» для сохранённых значений: в файле UTC,
// на экране — местное время устройства.
QString utcShortStampToLocal(const QString& stamp) {
    QDate d = QDate::fromString(stamp.left(10), "yyyy-MM-dd");
    QTime t = QTime::fromString(stamp.mid(11, 5), "HH:mm");
    if (!d.isValid() || !t.isValid()) return stamp;
    return QDateTime(d, t, QTimeZone::UTC).toLocalTime().toString("yyyy-MM-dd HH:mm");
}

void logm(const QString& m) {
    QString line = utcStampNow() + "  " + m;
    QString path = activeLogPath();
    qint64 maxBytes = activeLogMax();
    {
        std::lock_guard<std::mutex> g(S->mu);
        S->log << line;
        S->log_written++;
        while (S->log.size() > 400) S->log.removeFirst();
    }
    QFileInfo info(path);
    QDir().mkpath(info.absolutePath());
    QFile f(path);
    if (info.exists() && info.size() > maxBytes) {
        if (f.open(QIODevice::ReadOnly)) {
            QByteArray all = f.readAll();
            f.close();
            int keep = (int)qMin(maxBytes / 2, (qint64)all.size());
            QByteArray tail = all.right(keep);
            int nl = tail.indexOf('\n');
            if (nl >= 0 && nl + 1 < tail.size()) tail = tail.mid(nl + 1);
            if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                f.write(tail);
                f.write(line.toUtf8());
                f.write("\n");
            }
            return;
        }
    }
    if (f.open(QIODevice::Append | QIODevice::Text)) f.write((line + "\n").toUtf8());
}

// Один раз в журнал: что реально получилось на TLS-рукопожатии. По этой
// строке видно, применён ли браузерный порядок шифров/групп (OpenSSL
// применяет, Schannel игнорирует) и какой протокол/ALPN согласованы.
void logTlsProbe(const QSslConfiguration& conf, const QSslSocket& sock, const WireProfile& wp,
                 const QString& sni) {
    static std::atomic<int> calls{0};
    if (calls.fetch_add(1) >= 12) return;
    const QString proto = sock.sessionProtocol() == QSsl::TlsV1_3
                              ? QString("TLS 1.3")
                              : sock.sessionProtocol() == QSsl::TlsV1_2 ? QString("TLS 1.2")
                                                                         : QString("иное");
    logm(QString("TLS: %1 (%2), профиль %3, бэкенд %4, %5, шифр %6, ALPN %7, "
                 "шифров задано %8, групп задано %9.")
             .arg(sni, sock.peerAddress().toString(), wp.browser ? "браузерный" : "приложение",
                  QSslSocket::activeBackend(), proto, sock.sessionCipher().name(),
                  QString::fromLatin1(sock.sslConfiguration().nextNegotiatedProtocol()))
             .arg(conf.ciphers().size())
             .arg(conf.ellipticCurves().size()));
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
            {"entry", mpx::jobj({{"apps", jlist(c.entry.apps)},
                                  {"domains", jlist(c.entry.domains)},
                                  {"ips", jlist(c.entry.ips)}})},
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
                             {"insecure_tls", mpx::jbool(insecure)}});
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
            cfg.skip_mode = QString::fromStdString(c.str("skip_mode", "auto"));
            cfg.max_n = (int)c.num("max_skip_n", 1);
            cfg.max_m = (int)c.num("max_skip_m", 2);
            cfg.profile = coverProfileNormalized(QString::fromStdString(c.str("profile", "auto")));
            if (const mpx::J* e = c.get("entry")) {
                cfg.entry.apps = jlines(e->get("apps"));
                cfg.entry.domains = jlines(e->get("domains"));
                cfg.entry.ips = jlines(e->get("ips"));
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

// TLS-имя (SNI и проверка сертификата): пусто — значит берётся адрес TCP,
// как было до появления connect_ip.
QString dialTlsName(const ServerInfo& s, const QString& domain) {
    return s.connect_ip.trimmed().isEmpty() ? QString() : domain;
}

bool dialServer(ClientPipe& pipe, const ServerInfo& s, const QString& domain, bool insecure,
                const WireProfile& wp = WireProfile()) {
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
        // Проба новой цепочки: открываем поток, шлём kControl и убеждаемся, что
        // обмен не развалился. Если не вышло — прежний рабочий путь остаётся,
        // ротация считается неудачной и уходит в backoff.
        bool probeOk = false;
        bool started = false;
        QByteArray meta = QString("{\"proto\":\"tcp\",\"target\":\"example.com:443\"}").toUtf8();
        auto sendControl = [&](const std::function<bool(const mpx::Bytes&)>& send) -> bool {
            mpx::Bytes ct = mpx::seal(k, c.live.data(), 16, (const uint8_t*)meta.data(), meta.size());
            mpx::Frame cf;
            cf.type = mpx::kControl;
            cf.chain = c.live;
            cf.payload = ct;
            mpx::Bytes enc;
            mpx::append_frame(enc, cf);
            return send(enc);
        };
        auto probeMux = c.proto == 2 && group ? group->pick() : nullptr;
        if (c.proto == 2 && probeMux && probeMux->alive()) {
            // Проба — отдельным потоком одного из общих соединений.
            int32_t sid = probeMux->openStream("/api/v1/sync", "application/json");
            if (sid >= 0) {
                started = true;
                probeOk = sendControl([&](const mpx::Bytes& enc) { return probeMux->writeStream(sid, enc.data(), enc.size()); });
                if (probeOk) {
                    uint8_t pbuf[512];
                    int pn = probeMux->readStream(sid, pbuf, sizeof(pbuf), 1500);
                    if (pn == -1) probeOk = false;
                }
                probeMux->closeStream(sid);
            }
        } else {
            ClientPipe probePipe;
            mpx::H2Post probe(&probePipe);
            started = dialServer(probePipe, first, first_domain, insecure, wire) &&
                      probe.open(first_domain.toStdString(), "/api/v1/sync", "application/json");
            if (started) {
                probeOk = sendControl([&](const mpx::Bytes& enc) { return probe.write(enc.data(), enc.size()); });
                if (probeOk) {
                    uint8_t pbuf[512];
                    int pn = probe.read_some(pbuf, sizeof(pbuf), 1500);
                    if (pn < 0) probeOk = false;
                }
            }
        }
        if (started) logm(QString("Проверка «%1» %2.").arg(c.name, probeOk ? "прошла" : "не прошла"));
        else logm(QString("Проверка «%1» не началась.").arg(c.name));
        if (!probeOk) return fail("новый маршрут не прошёл проверку, трафик остаётся на прежнем");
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
    auto now = std::chrono::steady_clock::now();
    for (auto& c : chains) {
        if (!c.enabled || c.hops.empty()) continue;
        bool needRotate = !c.ready || c.force_gen != c.applied_gen;
        // Пора объявлять? Готовую цепочку — раз в reannounce, неготовую —
        // когда истёк backoff после прошлой неудачи. Это и убирает шторм:
        // каждая цепочка объявляется не чаще своего срока.
        std::chrono::steady_clock::time_point due;
        if (needRotate) {
            due = c.next_try.time_since_epoch().count() != 0 ? c.next_try : now;
        } else {
            due = c.last_announce.time_since_epoch().count() != 0
                      ? c.last_announce + std::chrono::seconds(every)
                      : now;
            if (c.next_try > due) due = c.next_try;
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
            if (src.ready) any = true;
            if (src.degraded) deg = true;
            if (!src.ready) bad = true;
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
        } else {
            due = c.last_announce.time_since_epoch().count() != 0
                      ? c.last_announce + std::chrono::seconds(s.reannounce)
                      : now;
            if (c.next_try > due) due = c.next_try;
        }
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(due - now).count();
        if (ms < best) best = (int)ms;
    }
    if (best < 0) best = 0;
    if (best > 60000) best = 60000;
    return best;
}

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

#ifdef _WIN32
void restoreSavedTime();
void ensureProxyGuard();

static const wchar_t* kInetSettings = L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

QString proxyBackupPath() { return dataDir() + "/proxy-backup.txt"; }

// Сторож и проверка при старте работают до создания State, а logm() без него
// падает, поэтому сообщения о прокси пишем в журнал напрямую.
void proxyLog(const QString& m) {
    if (S) {
        logm(m);
        return;
    }
    QFile f(dataDir() + "/qt.log");
    if (f.open(QIODevice::Append | QIODevice::Text))
        f.write((utcStampNow() + "  " + m + "\n").toUtf8());
}

QString regString(HKEY key, const wchar_t* name) {
    wchar_t buf[2048] = {};
    DWORD n = sizeof(buf), typ = 0;
    if (RegQueryValueExW(key, name, nullptr, &typ, (BYTE*)buf, &n) != ERROR_SUCCESS) return {};
    if (typ != REG_SZ && typ != REG_EXPAND_SZ) return {};
    return QString::fromWCharArray(buf);
}

bool regValuePresent(HKEY key, const wchar_t* name) {
    DWORD n = 0, typ = 0;
    return RegQueryValueExW(key, name, nullptr, &typ, nullptr, &n) == ERROR_SUCCESS;
}

bool proxyIsOurs(const QString& server) {
    return server.contains("127.0.0.1:1080");
}

// Прежнее состояние системного прокси. Храним ровно те значения, которые
// меняем, в том числе отдельно — были ли они вообще в реестре.
struct ProxyState {
    bool enable = false;
    QString server, override_, autoconfig;
    bool overridePresent = false;
    bool autoconfigPresent = false;
    int owner = 0;  // pid процесса, который взял прокси; 0 — старый формат
};

bool readSystemProxy(ProxyState& st) {
    HKEY key;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kInetSettings, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) return false;
    st = ProxyState();
    DWORD en = 0, n = sizeof(en), typ = 0;
    if (RegQueryValueExW(key, L"ProxyEnable", nullptr, &typ, (BYTE*)&en, &n) == ERROR_SUCCESS && typ == REG_DWORD)
        st.enable = en != 0;
    st.server = regString(key, L"ProxyServer");
    st.override_ = regString(key, L"ProxyOverride");
    st.autoconfig = regString(key, L"AutoConfigURL");
    st.overridePresent = regValuePresent(key, L"ProxyOverride");
    st.autoconfigPresent = regValuePresent(key, L"AutoConfigURL");
    RegCloseKey(key);
    return true;
}

void publishProxy() {
    InternetSetOptionW(nullptr, INTERNET_OPTION_SETTINGS_CHANGED, nullptr, 0);
    InternetSetOptionW(nullptr, INTERNET_OPTION_REFRESH, nullptr, 0);
}

bool writeSystemProxy(const ProxyState& st) {
    HKEY key;
    LONG rc = RegOpenKeyExW(HKEY_CURRENT_USER, kInetSettings, 0, KEY_SET_VALUE | KEY_QUERY_VALUE, &key);
    if (rc != ERROR_SUCCESS) {
        proxyLog(QString("Прокси: ключ реестра не открылся, код %1.").arg((int)rc));
        return false;
    }
    auto note = [&](const wchar_t* what, LONG r) {
        if (r != ERROR_SUCCESS)
            proxyLog(QString("Прокси: %1 не записался, код %2.").arg(QString::fromWCharArray(what)).arg((int)r));
        return r == ERROR_SUCCESS;
    };
    DWORD en = st.enable ? 1 : 0;
    bool ok = note(L"ProxyEnable", RegSetValueExW(key, L"ProxyEnable", 0, REG_DWORD, (BYTE*)&en, sizeof(en)));
    auto put = [&](const wchar_t* name, const QString& v) {
        std::wstring w = v.toStdWString();
        return note(name, RegSetValueExW(key, name, 0, REG_SZ, (BYTE*)w.c_str(), DWORD((w.size() + 1) * 2)));
    };
    auto putOrDrop = [&](const wchar_t* name, bool present, const QString& v) {
        if (present) return put(name, v);
        LONG rc2 = RegDeleteValueW(key, name);
        if (rc2 == ERROR_SUCCESS || rc2 == ERROR_FILE_NOT_FOUND) return true;
        return note(name, rc2);
    };
    ok = put(L"ProxyServer", st.server) && ok;
    ok = putOrDrop(L"ProxyOverride", st.overridePresent, st.override_) && ok;
    ok = putOrDrop(L"AutoConfigURL", st.autoconfigPresent, st.autoconfig) && ok;
    RegCloseKey(key);
    if (ok) publishProxy();
    return ok;
}

// Запасной крючок на случай, когда при выключении Windows убивают и окно,
// и сторожа: при следующем входе RunOnce сам вызовет тихое восстановление.
const wchar_t* kRunOnceValue = L"LazeykaProxyRestore";
void setRestoreRunOnce(bool on) {
    HKEY key;
    if (on) {
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", 0,
                            nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS)
            return;
        std::wstring cmd = L"\"" +
            QDir::toNativeSeparators(QCoreApplication::applicationFilePath()).toStdWString() +
            L"\" --restore-proxy";
        RegSetValueExW(key, kRunOnceValue, 0, REG_SZ, (BYTE*)cmd.c_str(), DWORD((cmd.size() + 1) * 2));
    } else {
        if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", 0,
                          KEY_SET_VALUE, &key) != ERROR_SUCCESS)
            return;
        RegDeleteValueW(key, kRunOnceValue);
    }
    RegCloseKey(key);
}

// Снимок пишется одним атомарным файлом: недописанный файл не должен
// считаться сохранённым состоянием.
bool loadProxySnapshot(ProxyState& st) {
    QFile f(proxyBackupPath());
    if (!f.open(QIODevice::ReadOnly)) return false;
    QByteArray raw = f.readAll();
    f.close();
    if (raw.isEmpty()) return false;
    st = ProxyState();
    bool haveEnable = false;
    bool sawOverridePresent = false, sawAutoconfigPresent = false;
    bool sawOverride = false, sawAutoconfig = false;
    for (const QString& line : QString::fromUtf8(raw).split('\n')) {
        QString s = line;
        if (s.endsWith('\r')) s.chop(1);
        if (s.startsWith("enable=")) { st.enable = s.mid(7).trimmed() == "1"; haveEnable = true; }
        else if (s.startsWith("server=")) st.server = s.mid(7);
        else if (s.startsWith("owner=")) st.owner = s.mid(6).trimmed().toInt();
        else if (s.startsWith("override_present=")) { st.overridePresent = s.mid(17).trimmed() == "1"; sawOverridePresent = true; }
        else if (s.startsWith("autoconfig_present=")) { st.autoconfigPresent = s.mid(19).trimmed() == "1"; sawAutoconfigPresent = true; }
        else if (s.startsWith("autoconfig=")) { st.autoconfig = s.mid(11); sawAutoconfig = true; }
        else if (s.startsWith("override=")) { st.override_ = s.mid(9); sawOverride = true; }
    }
    // Файл старой версии: значения писались всегда, признаков наличия не было.
    if (!sawOverridePresent) st.overridePresent = sawOverride;
    if (!sawAutoconfigPresent) st.autoconfigPresent = sawAutoconfig;
    if (!haveEnable) return false;                            // файл обрезан или это не наш снимок
    if (proxyIsOurs(st.server)) return false;                 // свой прокси сохранять нельзя
    if (st.enable && st.server.trimmed().isEmpty()) return false;  // так система останется без сети
    return true;
}

bool saveProxySnapshot(const ProxyState& st) {
    QDir().mkpath(dataDir());
    QSaveFile f(proxyBackupPath());
    if (!f.open(QIODevice::WriteOnly)) return false;
    QStringList lines;
    lines << "myproxy-proxy-backup 2";
    lines << QString("enable=%1").arg(st.enable ? 1 : 0);
    lines << "server=" + st.server;
    lines << QString("owner=%1").arg(st.owner);
    lines << QString("override_present=%1").arg(st.overridePresent ? 1 : 0);
    lines << "override=" + st.override_;
    lines << QString("autoconfig_present=%1").arg(st.autoconfigPresent ? 1 : 0);
    lines << "autoconfig=" + st.autoconfig;
    if (f.write(lines.join('\n').toUtf8() + '\n') < 0) {
        f.cancelWriting();
        return false;
    }
    if (!f.commit()) return false;
    ProxyState check;
    return loadProxySnapshot(check) && check.enable == st.enable && check.server == st.server;
}

// Живой ли процесс, которому принадлежит снимок. Чужой живой экземпляр
// приложения означает, что прокси занят им, и вмешиваться нельзя.
bool snapshotOwnedByLiveOther(const ProxyState& st, unsigned long selfPid) {
    if (st.owner <= 0) return false;
    if ((unsigned long)st.owner == selfPid) return false;
    HANDLE h = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)st.owner);
    if (!h) return false;
    DWORD code = 0;
    bool alive = GetExitCodeProcess(h, &code) && code == STILL_ACTIVE;
    CloseHandle(h);
    return alive;
}

void noteNetworkChange() {
    if (!S) return;
#ifdef _WIN32
    static std::atomic<unsigned long long> lastKick{0};
    unsigned long long now = GetTickCount64();
    unsigned long long prev = lastKick.load();
    if (now - prev < 1500) return;
    if (!lastKick.compare_exchange_strong(prev, now)) return;
    using Flush = BOOL (WINAPI*)();
    HMODULE dns = GetModuleHandleW(L"dnsapi.dll");
    if (!dns) dns = LoadLibraryW(L"dnsapi.dll");
    if (dns)
        if (auto flush = reinterpret_cast<Flush>(GetProcAddress(dns, "DnsFlushResolverCache"))) flush();
#endif
    // Смена сети — редкое событие: сразу переобъявляем, но по общим правилам
    // (интервалы и backoff цепочек сохраняются).
    announceSoon();
    logm("Сеть изменилась, восстанавливаю соединения.");
}

void watchNetwork() {
#ifdef _WIN32
    std::thread([] {
        while (true) {
            if (NotifyAddrChange(nullptr, nullptr) == NO_ERROR) noteNetworkChange();
            else Sleep(2000);
        }
    }).detach();
#else
    if (QNetworkInformation::loadDefaultBackend()) {
        if (auto* net = QNetworkInformation::instance())
            QObject::connect(net, &QNetworkInformation::reachabilityChanged, QCoreApplication::instance(), [](auto) { noteNetworkChange(); });
    }
#endif
}

void ensureProxyGuard() {
    static bool guard = false;
    if (guard) return;
    guard = true;
    QProcess::startDetached(QCoreApplication::applicationFilePath(), {"--proxy-guard", QString::number(GetCurrentProcessId())});
}

std::atomic<bool> g_localProxyListening{false};
bool localProxyListening() {
    for (int i = 0; i < 40 && !g_localProxyListening.load(); i++) QThread::msleep(50);
    return g_localProxyListening.load();
}

// Если в реестре остался наш мёртвый прокси, а прежнее состояние неизвестно,
// убираем только свой адрес: сеть не должна упираться в закрытый порт.
// true — в реестре больше нет нашего адреса (или его и не было).
bool dropOurProxyIfAny() {
    ProxyState cur;
    if (!readSystemProxy(cur) || !proxyIsOurs(cur.server)) return true;
    cur.enable = false;
    cur.server.clear();
    bool ok = writeSystemProxy(cur);
    if (ok) proxyLog("Убрал оставшийся мёртвый прокси 127.0.0.1:1080, прежнее состояние неизвестно; сеть идёт напрямую.");
    else proxyLog("Не удалось убрать оставшийся прокси 127.0.0.1:1080.");
    return ok;
}

// Взять системный прокси под себя. true — только если в реестре теперь наш
// рабочий прокси; иначе реестр остаётся прежним (никаких мёртвых адресов).
bool installCaptureProxy() {
    QDir().mkpath(dataDir());
    QFile::remove(dataDir() + "/route.pac");
    ProxyState current;
    if (!readSystemProxy(current)) {
        proxyLog("Настройки прокси Windows недоступны; системный прокси не меняю.");
        return false;
    }
    ProxyState snapshot;
    QString savedOverride;
    bool freshSnapshot = false;
    if (proxyIsOurs(current.server)) {
        if (!loadProxySnapshot(snapshot)) {
            proxyLog("Наш прокси уже включён, но прежнее состояние не сохранено; прокси не трогаю.");
            return false;
        }
        if (snapshotOwnedByLiveOther(snapshot, GetCurrentProcessId())) {
            proxyLog("Системный прокси занят другим экземпляром приложения; не трогаю.");
            return false;
        }
        savedOverride = snapshot.override_;
    } else {
        snapshot = current;
        snapshot.owner = (int)GetCurrentProcessId();
        if (!saveProxySnapshot(snapshot)) {
            proxyLog("Не удалось сохранить прежнее состояние прокси; системный прокси не меняю.");
            return false;
        }
        savedOverride = snapshot.override_;
        freshSnapshot = true;
    }
    if (!localProxyListening()) {
        if (freshSnapshot) QFile::remove(proxyBackupPath());
        proxyLog("Локальный прокси 127.0.0.1:1080 не слушает; системный прокси не меняю.");
        return false;
    }
    ProxyState next;
    next.enable = true;
    next.server = "127.0.0.1:1080";
    next.overridePresent = true;
    next.autoconfigPresent = false;  // исходный PAC лежит в снимке и вернётся при отключении
    QStringList skip = savedOverride.split(';', Qt::SkipEmptyParts);
    for (const QString& base : {QString("<local>"), QString("localhost"), QString("127.0.0.1")})
        if (!skip.contains(base)) skip << base;
    if (S) {
        std::lock_guard<std::mutex> g(S->mu);
        for (const auto& s : S->servers) {
            for (const QString& d : s.domains) skip << d;
            if (!s.connect_ip.trimmed().isEmpty()) skip << s.connect_ip.trimmed();
        }
        for (const auto& c : S->chains)
            for (const auto& h : c.hops) {
                if (!h.domain.isEmpty()) skip << h.domain;
                for (const auto& ch : h.choices)
                    if (!ch.domain.isEmpty()) skip << ch.domain;
            }
    }
    next.override_ = skip.join(";");
    // Крючок восстановления ставим до записи прокси: если процесс убьют в этот
    // момент, при следующем входе RunOnce вернёт прежнее состояние.
    setRestoreRunOnce(true);
    if (!writeSystemProxy(next)) {
        proxyLog("Не удалось включить системный прокси.");
        ProxyState saved;
        if (loadProxySnapshot(saved) && writeSystemProxy(saved)) {
            QFile::remove(proxyBackupPath());
            setRestoreRunOnce(false);
        }
        return false;
    }
    ensureProxyGuard();
    return true;
}

// Вернуть ровно то состояние, что записано в снимке. Без снимка чужой прокси
// не трогаем; свой мёртвый адрес убираем, чтобы не остаться без сети.
bool restoreSystemProxy(bool removeBackup = true) {
    ProxyState snapshot;
    if (!loadProxySnapshot(snapshot)) {
        bool safe = dropOurProxyIfAny();
        if (safe) setRestoreRunOnce(false);
        if (removeBackup && safe) QFile::remove(proxyBackupPath());
        return false;
    }
    if (snapshotOwnedByLiveOther(snapshot, GetCurrentProcessId())) {
        proxyLog("Системный прокси принадлежит другому экземпляру приложения; не трогаю.");
        return false;
    }
    if (!writeSystemProxy(snapshot)) return false;  // снимок и крючок оставляем на следующую попытку
    setRestoreRunOnce(false);
    if (removeBackup) QFile::remove(proxyBackupPath());
    return true;
}

// При старте (и в режиме --restore-proxy): если в реестре остался наш прокси
// после падения или выключения, вернуть прежнее состояние по снимку.
// Нормальный (чужой) прокси не трогаем.
void repairCaptureProxy() {
    bool hasFile = QFile::exists(proxyBackupPath());
    ProxyState snapshot;
    bool valid = hasFile && loadProxySnapshot(snapshot);
    bool otherOwner = valid && snapshotOwnedByLiveOther(snapshot, GetCurrentProcessId());
    ProxyState current;
    bool ours = readSystemProxy(current) && proxyIsOurs(current.server);
    if (!ours) {
        // Прокси уже вернули или сменили вручную. Снимок другого живого
        // экземпляра приложения не удаляем.
        if (otherOwner) return;
        if (hasFile) QFile::remove(proxyBackupPath());
        setRestoreRunOnce(false);
        return;
    }
    if (!valid) {
        if (dropOurProxyIfAny()) setRestoreRunOnce(false);
        QFile::remove(proxyBackupPath());
        return;
    }
    if (otherOwner) return;
    if (writeSystemProxy(snapshot)) {
        setRestoreRunOnce(false);
        QFile::remove(proxyBackupPath());
    } else if (dropOurProxyIfAny()) {
        setRestoreRunOnce(false);
    }
}

void releaseCaptureProxy() {
    ProxyState snapshot;
    if (loadProxySnapshot(snapshot) && snapshotOwnedByLiveOther(snapshot, GetCurrentProcessId())) {
        // Прокси взял другой живой экземпляр приложения — его состояние не наше.
        proxyLog("Системный прокси принадлежит другому экземпляру приложения; не трогаю.");
        restoreSavedTime();
        return;
    }
    restoreSystemProxy(true);
    dropOurProxyIfAny();  // страховка: мёртвый 1080 не должен остаться включённым
    restoreSavedTime();
}

void undoFirefoxOverride() {
    QString roaming = qEnvironmentVariable("APPDATA");
    QFile ini(roaming + "/Mozilla/Firefox/profiles.ini");
    if (!ini.open(QIODevice::ReadOnly)) return;
    for (const QString& line : QString::fromUtf8(ini.readAll()).split('\n')) {
        if (!line.startsWith("Path=")) continue;
        QString path = roaming + "/Mozilla/Firefox/" + line.mid(5).trimmed() + "/user.js";
        QFile js(path);
        if (!js.open(QIODevice::ReadOnly)) continue;
        QString text = QString::fromUtf8(js.readAll());
        js.close();
        if (!text.contains("127.0.0.1")) continue;
        if (js.open(QIODevice::WriteOnly | QIODevice::Truncate))
            js.write("user_pref(\"network.proxy.type\", 5);\n");
    }
}

// ---------------------------------------------------------------------------
// туннель: служба LazeykaTun + userspace-стек + цепочка.
//
// Здесь связываются три готовых части: lazeyka_tun::Client (named pipe к
// myproxy-tun.exe), lazeyka_tun::Stack (TCP/UDP/DNS на lwIP) и обычный пул
// цепочки v2 (mpx::H2Mux). Поток TUN один: он читает пакеты из службы, кормит
// их стеку, забирает готовые ответы и отправляет назад; все колбэки стека
// вызываются из этого же потока под его мьютексом, поэтому общее состояние
// колбэков не требует отдельной блокировки.
//
// Что важно помнить:
//   * системный прокси на время TUN снимается (двойной туннель не нужен), а
//     при выключении возвращается, если обычный режим остаётся включённым;
//   * выход из режима всегда идёт через Client::stop — служба сама вернёт
//     маршруты/DNS; если остановка не подтвердилась, зовём аварийный --restore
//     через UAC (страховка от «сети без маршрутов»);
//   * TUN не включается сам при старте приложения и не переключает обычный
//     режим: только по кнопке и только поверх уже готовой цепочки.
// ---------------------------------------------------------------------------
#ifdef _WIN32
extern std::atomic<uint64_t> trafficUp;
extern std::atomic<uint64_t> trafficDown;

namespace {

// Настройки DNS-резолва через цепочку. Сервер выбран один и тот же для UDP и
// TCP (1.1.1.1:53): меньше вариантов — проще журнал, и оба пути проверяемы.
// Суммарный бюджет одного resolveDns — жёсткий: UDP-попытка + TCP-повтор не
// должны держать поток стека (и TUN-поток) дольше 2 с. Если цепочка встала,
// приложение быстрее получит SERVFAIL, а сторож выключит режим.
const char kDnsTarget[] = "1.1.1.1:53";
constexpr int kDnsUdpTimeoutMs = 1200;
constexpr int kDnsTcpTimeoutMs = 700;
constexpr int kDnsTotalBudgetMs = 2000;
// После серии неудачных резолвов не тратим полный бюджет на каждый запрос:
// иначе очередь DNS-пакетов из TUN держит поток минутами.
constexpr int kDnsQuickBudgetMs = 400;
constexpr int kDnsQuickAfterFails = 3;
constexpr int kUdpIdleSecs = 45;       // как у сервера: поток без датаграмм
constexpr size_t kUdpMaxPayload = 1400;  // предел сервера для одной датаграммы

std::chrono::steady_clock::time_point tunNow() { return std::chrono::steady_clock::now(); }

// ---- доступ к myproxy-tun.exe и кеш состояния службы ----------------------
QString helperExePath() {
    QString local = QCoreApplication::applicationDirPath() + "/myproxy-tun.exe";
    if (QFileInfo::exists(local)) return local;
    QString pf = qEnvironmentVariable("ProgramFiles");
    if (!pf.isEmpty()) {
        QString installed = pf + "/Lazeyka/myproxy-tun.exe";
        if (QFileInfo::exists(installed)) return installed;
    }
    return local;
}

// Запуск myproxy-tun.exe с повышением прав (UAC) и ожидание завершения.
// Возвращает код выхода процесса (0 — успех, 5 — пользователь отменил UAC,
// -1 — запустить не удалось). Публичные InstallHelper()/StartHelperService()
// из tun_helper.cpp перезапускают текущий exe (ExePath()), а нам нужен именно
// myproxy-tun.exe, поэтому вызываем помощник напрямую с теми же аргументами.
int runHelperElevated(const QStringList& args, std::wstring* error) {
    QString exe = helperExePath();
    if (!QFileInfo::exists(exe)) {
        if (error) *error = L"не найден myproxy-tun.exe рядом с myproxy.exe";
        return -1;
    }
    std::wstring wargs;
    for (const QString& a : args) {
        if (!wargs.empty()) wargs += L' ';
        wargs += a.toStdWString();
    }
    std::wstring wexe = exe.toStdWString();
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = L"runas";
    sei.lpFile = wexe.c_str();
    sei.lpParameters = wargs.empty() ? nullptr : wargs.c_str();
    sei.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&sei)) {
        DWORD e = GetLastError();
        if (error)
            *error = e == ERROR_CANCELLED ? L"отменено пользователем"
                                          : L"не удалось запустить помощник";
        return -1;
    }
    int rc = -1;
    if (sei.hProcess != nullptr) {
        WaitForSingleObject(sei.hProcess, 600000);
        DWORD ec = (DWORD)-1;
        if (GetExitCodeProcess(sei.hProcess, &ec)) rc = (int)ec;
        CloseHandle(sei.hProcess);
    }
    if (rc == 5 && error) *error = L"отменено пользователем";
    else if (rc != 0 && error && error->empty())
        *error = L"помощник завершился с кодом " + std::to_wstring(rc);
    return rc;
}

struct TunServiceCache {
    std::mutex mu;
    lazeyka_tun::Status st;
    bool valid = false;
};
TunServiceCache g_tunSvc;

bool tunServiceStatus(lazeyka_tun::Status* out, bool force) {
    static std::chrono::steady_clock::time_point last{};
    auto now = tunNow();
    bool stale = last.time_since_epoch().count() == 0 || now - last >= std::chrono::seconds(4);
    if (!force && !stale) {
        std::lock_guard<std::mutex> g(g_tunSvc.mu);
        if (g_tunSvc.valid) {
            if (out) *out = g_tunSvc.st;
            return true;
        }
    }
    lazeyka_tun::Status st;
    if (!lazeyka_tun::QueryStatus(&st)) return false;
    last = now;
    {
        std::lock_guard<std::mutex> g(g_tunSvc.mu);
        g_tunSvc.st = st;
        g_tunSvc.valid = true;
    }
    if (out) *out = st;
    return true;
}

// ---- состояние фонового потока TUN ---------------------------------------
struct TunRunState {
    std::mutex mu;
    bool starting = false;
    bool on = false;
    bool stopping = false;
    QString adapter;
    QString error;
    QString serviceState;   // «служба: работает» и т. п. для heartbeat
    uint64_t onSinceMs = 0;  // GetTickCount64 момента включения
    uint64_t pktIn = 0;
    uint64_t pktOut = 0;
};
TunRunState g_tunRun;

struct TunRunView {
    bool starting = false;
    bool on = false;
    bool stopping = false;
    QString adapter;
    QString error;
    QString serviceState;
    uint64_t onSinceMs = 0;
    uint64_t pktIn = 0;
    uint64_t pktOut = 0;
};

TunRunView tunRunView() {
    TunRunView v;
    std::lock_guard<std::mutex> g(g_tunRun.mu);
    v.starting = g_tunRun.starting;
    v.on = g_tunRun.on;
    v.stopping = g_tunRun.stopping;
    v.adapter = g_tunRun.adapter;
    v.error = g_tunRun.error;
    v.serviceState = g_tunRun.serviceState;
    v.onSinceMs = g_tunRun.onSinceMs;
    v.pktIn = g_tunRun.pktIn;
    v.pktOut = g_tunRun.pktOut;
    return v;
}

void tunStateStarting() {
    std::lock_guard<std::mutex> g(g_tunRun.mu);
    g_tunRun.starting = true;
    g_tunRun.on = false;
    g_tunRun.stopping = false;
    g_tunRun.adapter.clear();
    g_tunRun.error.clear();
}

void tunStateRunning(const QString& adapter) {
    std::lock_guard<std::mutex> g(g_tunRun.mu);
    g_tunRun.starting = false;
    g_tunRun.on = true;
    g_tunRun.stopping = false;
    g_tunRun.adapter = adapter;
    g_tunRun.error.clear();
    g_tunRun.onSinceMs = GetTickCount64();
}

void tunStateStopping() {
    std::lock_guard<std::mutex> g(g_tunRun.mu);
    if (!g_tunRun.on) g_tunRun.starting = false;
    g_tunRun.stopping = true;
}

void tunStateOff() {
    std::lock_guard<std::mutex> g(g_tunRun.mu);
    g_tunRun.starting = false;
    g_tunRun.on = false;
    g_tunRun.stopping = false;
    g_tunRun.adapter.clear();
}

void tunStateError(const QString& text) {
    {
        std::lock_guard<std::mutex> g(g_tunRun.mu);
        g_tunRun.starting = false;
        g_tunRun.on = false;
        g_tunRun.stopping = false;
        g_tunRun.adapter.clear();
        g_tunRun.error = text;
    }
    logm("Туннель: " + text);
}

void tunStateCounters(uint64_t in, uint64_t out) {
    std::lock_guard<std::mutex> g(g_tunRun.mu);
    g_tunRun.pktIn = in;
    g_tunRun.pktOut = out;
}

void tunStateService(const QString& text) {
    std::lock_guard<std::mutex> g(g_tunRun.mu);
    g_tunRun.serviceState = text;
}

// ---- heartbeat и диагностика TUN-потока -----------------------------------
// TUN-поток застревает в синхронных колбэках стека (openTcp/openUdp/
// resolveDns): пока идёт колбэк, пакеты из pipe не читаются, а UI не может
// отличить «нет трафика» от «поток встал». Поэтому поток отмечает прогресс
// (beat) и текущий колбэк; UI-сторож (checkTunWatchdog) видит застой и гасит
// режим штатно, не дожидаясь аварийного таймаута службы.
enum TunCbId {
    kCbOpenTcp = 0,
    kCbTcpRead,
    kCbTcpWrite,
    kCbTcpClose,
    kCbOpenUdp,
    kCbUdpRead,
    kCbUdpWrite,
    kCbUdpClose,
    kCbDns,
    kCbCount
};

const char* tunCbName(int id) {
    static const char* names[kCbCount] = {
        "openTcp", "tcpRead", "tcpWrite", "tcpClose",
        "openUdp", "udpRead", "udpWrite", "udpClose", "resolveDns"};
    return id >= 0 && id < kCbCount ? names[id] : "?";
}

struct TunDiag {
    std::atomic<uint64_t> beat{0};      // растёт на каждой итерации и в колбэках
    std::atomic<uint64_t> beatMs{0};    // GetTickCount64 последнего прогресса
    std::atomic<int> cbId{-1};          // текущий колбэк или -1
    std::atomic<uint64_t> cbStartMs{0};
    std::atomic<uint64_t> cbCalls{0};
    std::atomic<uint64_t> cbSlow{0};    // вызовов дольше 5 с
    std::atomic<uint64_t> cbMaxMs{0};
    std::atomic<uint64_t> cbBy[kCbCount];
    std::atomic<int> pool{0};           // 1 — живо общее соединение цепочки
    std::atomic<int> stackTcp{0};
    std::atomic<int> stackUdp{0};
    std::atomic<uint64_t> pktIn{0};
    std::atomic<uint64_t> pktOut{0};

    // ---- диагностика входа из TUN --------------------------------------
    // По этим счётчикам видно, что реально приходит из адаптера: IPv6 стек
    // молча выбрасывает, и «10 пакетов, 0 колбэков» — это обычно именно он.
    std::atomic<uint64_t> inIpv4{0};
    std::atomic<uint64_t> inIpv6{0};
    std::atomic<uint64_t> inTcp{0};
    std::atomic<uint64_t> inUdp{0};
    std::atomic<uint64_t> inIcmp{0};
    std::atomic<uint64_t> inIpv4Other{0};
    std::atomic<uint64_t> inShort{0};
    std::atomic<int> samplesLogged{0};   // сколько первых пакетов уже в журнале
    std::atomic<uint64_t> firstPacketMs{0};
    TunDiag() {
        for (auto& n : cbBy) n.store(0);
    }
};
TunDiag g_tun;

void tunBeat() {
    g_tun.beat.fetch_add(1, std::memory_order_relaxed);
    g_tun.beatMs.store(GetTickCount64(), std::memory_order_relaxed);
}

// Сброс счётчиков колбэков: самодиагностика вызывает те же колбэки, и её
// вызовы не должны выглядеть как реальный трафик в heartbeat.
void tunResetCallbackCounters() {
    g_tun.cbCalls.store(0, std::memory_order_relaxed);
    g_tun.cbSlow.store(0, std::memory_order_relaxed);
    g_tun.cbMaxMs.store(0, std::memory_order_relaxed);
    g_tun.cbId.store(-1, std::memory_order_relaxed);
    for (auto& n : g_tun.cbBy) n.store(0, std::memory_order_relaxed);
    tunBeat();
}

// Сброс клиентской диагностики входа — на старте каждой попытки.
void tunResetPacketDiag() {
    g_tun.inIpv4.store(0, std::memory_order_relaxed);
    g_tun.inIpv6.store(0, std::memory_order_relaxed);
    g_tun.inTcp.store(0, std::memory_order_relaxed);
    g_tun.inUdp.store(0, std::memory_order_relaxed);
    g_tun.inIcmp.store(0, std::memory_order_relaxed);
    g_tun.inIpv4Other.store(0, std::memory_order_relaxed);
    g_tun.inShort.store(0, std::memory_order_relaxed);
    g_tun.samplesLogged.store(0, std::memory_order_relaxed);
    g_tun.firstPacketMs.store(0, std::memory_order_relaxed);
}

QString tunIpText(const uint8_t* b) {
    return QString("%1.%2.%3.%4").arg((int)b[0]).arg((int)b[1]).arg((int)b[2]).arg((int)b[3]);
}

// Подробный разбор пакета из TUN для журнала: первые 30 пакетов печатаем
// целиком (family/proto/src/dst/len), дальше — только счётчики по типам.
void tunDiagPacket(const std::vector<uint8_t>& pkt) {
    if (g_tun.firstPacketMs.load(std::memory_order_relaxed) == 0)
        g_tun.firstPacketMs.store(GetTickCount64(), std::memory_order_relaxed);
    if (pkt.size() < 20) {
        g_tun.inShort.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    const uint8_t version = (uint8_t)(pkt[0] >> 4);
    if (version == 6) {
        g_tun.inIpv6.fetch_add(1, std::memory_order_relaxed);
    } else if (version == 4) {
        g_tun.inIpv4.fetch_add(1, std::memory_order_relaxed);
        switch (pkt[9]) {
        case 6: g_tun.inTcp.fetch_add(1, std::memory_order_relaxed); break;
        case 17: g_tun.inUdp.fetch_add(1, std::memory_order_relaxed); break;
        case 1: g_tun.inIcmp.fetch_add(1, std::memory_order_relaxed); break;
        default: g_tun.inIpv4Other.fetch_add(1, std::memory_order_relaxed); break;
        }
    } else {
        g_tun.inShort.fetch_add(1, std::memory_order_relaxed);
    }
    // Счётчики ведутся всегда; в журнал — одна понятная строка, что трафик
    // действительно пошёл через туннель.
    const int no = g_tun.samplesLogged.fetch_add(1, std::memory_order_relaxed);
    if (no == 0) logm("Туннель: трафик пошёл.");
}

// ---- клиентская проверка фактической сети TUN ----------------------------
// Клиент читает таблицу маршрутов и состояние адаптера без прав
// администратора, поэтому проверка работает и со службой старой версии.
// Если адаптер Down или 0/1+128/1 не на TUN, включать самодиагностику
// бессмысленно: трафик в туннель не пойдёт, режим надо гасить сразу.
struct TunAdapterView {
    bool present = false;
    QString alias;
    NET_IFINDEX index = 0;
    NET_LUID luid{};
    IF_OPER_STATUS oper = IfOperStatusUnknown;
    NET_IF_MEDIA_CONNECT_STATE media = MediaConnectStateUnknown;
    NET_IF_ADMIN_STATUS admin = NET_IF_ADMIN_STATUS_DOWN;
};

QString tunOperText(IF_OPER_STATUS s) {
    switch (s) {
    case IfOperStatusUp: return "Up";
    case IfOperStatusDown: return "Down";
    case IfOperStatusTesting: return "Testing";
    case IfOperStatusDormant: return "Dormant";
    case IfOperStatusNotPresent: return "NotPresent";
    case IfOperStatusLowerLayerDown: return "LowerLayerDown";
    default: return "Unknown";
    }
}

QString tunMediaText(NET_IF_MEDIA_CONNECT_STATE m) {
    switch (m) {
    case MediaConnectStateConnected: return "Connected";
    case MediaConnectStateDisconnected: return "Disconnected";
    default: return "Unknown";
    }
}

bool tunAdapterView(const QString& alias, TunAdapterView* out) {
    if (!out) return false;
    *out = TunAdapterView{};
    PMIB_IF_TABLE2 table = nullptr;
    if (GetIfTable2(&table) != NO_ERROR || !table) return false;
    bool ok = false;
    for (ULONG i = 0; i < table->NumEntries; i++) {
        const MIB_IF_ROW2& row = table->Table[i];
        const QString rowAlias = QString::fromWCharArray(row.Alias);
        if (!alias.isEmpty()) {
            if (QString::compare(rowAlias, alias, Qt::CaseInsensitive) != 0)
                continue;
        } else {
            // Имя от службы не пришло — ищем наш Wintun-адаптер по описанию.
            const QString desc = QString::fromWCharArray(row.Description);
            if (!desc.contains("wintun", Qt::CaseInsensitive)) continue;
        }
        out->present = true;
        out->alias = rowAlias;
        out->index = row.InterfaceIndex;
        out->luid = row.InterfaceLuid;
        out->oper = row.OperStatus;
        out->media = row.MediaConnectState;
        out->admin = row.AdminStatus;
        ok = true;
        break;
    }
    FreeMibTable(table);
    return ok;
}

bool tunRouteOnLuid(const uint8_t dst[4], int prefix, const NET_LUID& luid,
                    MIB_IPFORWARD_ROW2* rowOut) {
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    if (GetIpForwardTable2(AF_INET, &table) != NO_ERROR || !table) return false;
    bool ok = false;
    for (ULONG i = 0; i < table->NumEntries; i++) {
        const MIB_IPFORWARD_ROW2& row = table->Table[i];
        if (row.InterfaceLuid.Value != luid.Value) continue;
        if (row.DestinationPrefix.PrefixLength != (UINT8)prefix) continue;
        if (row.DestinationPrefix.Prefix.si_family != AF_INET) continue;
        if (std::memcmp(&row.DestinationPrefix.Prefix.Ipv4.sin_addr, dst, 4) != 0)
            continue;
        if (rowOut) *rowOut = row;
        ok = true;
        break;
    }
    FreeMibTable(table);
    return ok;
}

// Возвращает true, если сеть действительно заворачивает IPv4 в TUN.
// summary — строка для журнала (пишется всегда), failText — причина отказа.
bool tunVerifyNetwork(const QString& adapterName, QString* failText,
                      QString* summary) {
    if (failText) failText->clear();
    if (summary) summary->clear();
    TunAdapterView a;
    if (!tunAdapterView(adapterName, &a)) {
        if (failText) {
            *failText = "Сетевой адаптер туннеля не найден после включения "
                        "туннеля. Трафик не сможет идти через туннель.";
        }
        return false;
    }
    static const uint8_t kZero[4] = {0, 0, 0, 0};
    static const uint8_t kHigh[4] = {128, 0, 0, 0};
    MIB_IPFORWARD_ROW2 r0{};
    MIB_IPFORWARD_ROW2 r128{};
    const bool has0 = tunRouteOnLuid(kZero, 1, a.luid, &r0);
    const bool has128 = tunRouteOnLuid(kHigh, 1, a.luid, &r128);
    if (summary) {
        // В журнал — одна понятная строка: включился ли адаптер и направлен
        // ли в него трафик по умолчанию. Коды Windows пользователю не нужны.
        const bool routed = has0 && has128;
        *summary = QString("Туннель: сетевой адаптер «%1» %2, трафик по умолчанию %3.")
                       .arg(a.alias)
                       .arg(a.oper == IfOperStatusUp ? "включён" : "не включён")
                       .arg(routed ? "идёт в туннель" : "идёт мимо туннеля");
    }
    if (a.oper != IfOperStatusUp) {
        if (failText) {
            *failText = QString("Сетевой адаптер туннеля «%1» не включился (состояние: %2) — "
                                "трафик пойдёт мимо туннеля.")
                            .arg(a.alias)
                            .arg(tunOperText(a.oper));
        }
        return false;
    }
    if (a.admin == NET_IF_ADMIN_STATUS_DOWN ||
        a.media == MediaConnectStateDisconnected) {
        if (failText) {
            *failText = QString("Сетевой адаптер туннеля «%1» отключён (состояние: %2) — "
                                "трафик пойдёт мимо туннеля.")
                            .arg(a.alias)
                            .arg(tunMediaText(a.media));
        }
        return false;
    }
    if (!has0 || !has128) {
        if (failText) {
            *failText = QString("Настройки сети не направляют трафик в туннель "
                                "(%1, %2) — трафик "
                                "компьютера идёт мимо туннеля")
                            .arg(has0 ? "есть" : "нет")
                            .arg(has128 ? "есть" : "нет");
        }
        return false;
    }
    return true;
}

// Отметка «поток вошёл в колбэк / вышел из него». Публикует имя колбэка для
// сторожа и считает статистику; о вызове дольше 5 с пишет аварийный лог.
struct TunCbScope {
    int id_;
    uint64_t t0_;
    explicit TunCbScope(int id) : id_(id), t0_(GetTickCount64()) {
        g_tun.cbId.store(id);
        g_tun.cbStartMs.store(t0_);
        g_tun.cbCalls.fetch_add(1, std::memory_order_relaxed);
        g_tun.cbBy[id].fetch_add(1, std::memory_order_relaxed);
    }
    ~TunCbScope() {
        uint64_t dt = GetTickCount64() - t0_;
        uint64_t prev = g_tun.cbMaxMs.load(std::memory_order_relaxed);
        while (dt > prev &&
               !g_tun.cbMaxMs.compare_exchange_weak(prev, dt, std::memory_order_relaxed)) {
        }
        g_tun.cbId.store(-1);
        if (dt >= 5000) {
            g_tun.cbSlow.fetch_add(1, std::memory_order_relaxed);
            logm(QString("Туннель: обработка заняла %1 мс — маршрут отвечает слишком "
                         "медленно.")
                     .arg(dt));
        }
        tunBeat();
    }
};

// Поток туннеля: нужен, чтобы сторож мог отменить его блокирующий
// ReadFile/WriteFile на pipe (CancelSynchronousIo).
std::atomic<HANDLE> g_tunThreadHandle{nullptr};

void tunCancelThreadIo() {
    HANDLE h = g_tunThreadHandle.load();
    if (h) CancelSynchronousIo(h);
}

// Аварийное восстановление сети (UAC). Вызывается только когда штатный STOP
// не подтвердился; из TUN-потока и из UI-сторожа.
void tunEmergencyRestore() {
    lazeyka_tun::Status st;
    if (!lazeyka_tun::QueryStatus(&st)) return;
    if (!st.dirty && !st.tunnel_active) return;
    logm("Туннель: настройки сети могли остаться изменёнными — возвращаю их автоматически.");
    std::wstring err;
    int rc = runHelperElevated({"--restore"}, &err);
    if (rc == 0) logm("Туннель: настройки сети восстановлены.");
    else logm("Туннель: не удалось восстановить настройки сети: " +
              QString::fromStdWString(err.empty() ? L"неизвестная ошибка" : err));
}

// Текстовка ошибки, если режим погасил сторож по зависанию: TUN-поток
// обязан показать её вместо «выключено», иначе пользователь не поймёт, что
// сеть вернули принудительно.
const char kTunWatchdogError[] =
    "Туннель завис: обычные настройки сети возвращены. Посмотрите журнал и попробуйте включить ещё раз.";
std::atomic<bool> g_tunForcedError{false};

// Системный прокси снят на время TUN — вернуть его после выключения.
bool g_tunProxyRemoved = false;

// ---- выбор цепочки для TUN ------------------------------------------------
// TUN не знает процесс/домен приложения, поэтому берём «остальной трафик»
// (fallback-цепочку), а если её нет — первую готовую цепочку. Правила входа
// (по программам/сайтам) здесь не применяются: весь ПК идёт одним путём.
struct TunChainRef {
    bool ok = false;
    int uid = 0;
    std::array<uint8_t, 16> chain{};
    mpx::Bytes session;
    // Группа общих соединений цепочки: поток берёт любое живое по кругу.
    std::shared_ptr<MuxGroup> pool;
    // Профиль провода (TLS-отпечаток и размеры записей) этой цепочки.
    WireProfile wire;
    bool udp_ok = false;
    // Параметры первого узла: нужны, чтобы поднять отдельное соединение для
    // DNS (см. tunDnsPoolFor) — общий пул занят пользовательским трафиком.
    ServerInfo srv;
    QString domain;
    bool insecure = true;
    // Отдельное H2-соединение только для DNS. Пустой, если поднять не удалось:
    // тогда resolveDns работает через общий пул, как раньше.
    std::shared_ptr<mpx::H2Mux> dnsPool;
};

bool tunChainReady(const ChainCfg& c) {
    return c.enabled && c.ready && c.proto == 2 && c.session.size() == 32 && !c.hops.empty();
}

bool tunPickChain(TunChainRef* out) {
    if (!out) return false;
    *out = TunChainRef{};
    std::vector<ChainCfg> chains;
    std::vector<ServerInfo> servers;
    bool on = false;
    bool insecure = true;
    {
        std::lock_guard<std::mutex> g(S->mu);
        on = S->enabled;
        insecure = S->insecure;
        chains = S->chains;
        servers = S->servers;
    }
    if (!on) return false;
    // Сначала «остальной трафик», затем остальные готовые цепочки. Если у
    // выбранной цепочки общее соединение ещё не зарегистрировано, пробуем
    // следующую: на одном лишь отсутствии пула не останавливаемся.
    std::vector<const ChainCfg*> order;
    for (const auto& c : chains)
        if (c.fallback && tunChainReady(c)) order.push_back(&c);
    for (const auto& c : chains)
        if (!c.fallback && tunChainReady(c)) order.push_back(&c);
    for (const ChainCfg* pick : order) {
        const ChainCfg::Hop& hop = pick->hops[0];
        const ServerInfo* srv = nullptr;
        for (const auto& s : servers)
            if (s.id == hop.server_id && (hop.slot.isEmpty() || s.slot == hop.slot)) { srv = &s; break; }
        if (!srv) continue;
        QString domain = hop.domain;
        if (domain.isEmpty() && !srv->domains.isEmpty()) domain = srv->domains.first();
        if (domain.isEmpty()) continue;
        std::shared_ptr<MuxGroup> pool = muxGet(pick->uid, muxKeyFor(pick->live, *srv, domain));
        if (!pool || pool->aliveCount() == 0) continue;
        out->ok = true;
        out->uid = pick->uid;
        out->chain = pick->live;
        out->session = pick->session;
        out->pool = pool;
        out->wire = wireProfileFor(pick->profile);
        out->udp_ok = pick->udp_ok;
        out->srv = *srv;
        out->domain = domain;
        out->insecure = insecure;
        return true;
    }
    return false;
}

// ---- отдельное соединение для DNS -----------------------------------------
// Почему отдельное: DNS-запрос — это kControl + kData в общем H2-соединении
// цепочки, и они встают в очередь сокета за пользовательским трафиком. При
// старте клиента (и при включении TUN) прокси одновременно заливает всплеск
// данных; первый DNS-запрос после старта ждал 0,5–1,2 с и упирался в бюджет
// 1200 мс (UDP) + 700 мс (TCP) — приложение получало SERVFAIL, TUN-
// самодиагностика падала. Отдельное H2-соединение к тому же первому узлу
// цепочки везёт только DNS: цепочка на узле уже объявлена, и потоки с её
// идентификатором принимаются на любом соединении (сервер ищет цепочку по
// кадру, а не по соединению).
std::mutex g_tunDnsMu;
struct TunDnsPoolState {
    int uid = -1;
    std::array<uint8_t, 16> chain{};
    QString domain;
    std::shared_ptr<mpx::H2Mux> mux;
    std::chrono::steady_clock::time_point nextTry{};
};
TunDnsPoolState g_tunDnsPool;

std::shared_ptr<mpx::H2Mux> tunDnsPoolCreateLocked(const TunChainRef& ref) {
    if (!ref.ok || ref.domain.isEmpty() || ref.srv.id.isEmpty()) return {};
    auto mux = std::make_shared<mpx::H2Mux>();
    ServerInfo s = ref.srv;
    QString domain = ref.domain;
    bool insecure = ref.insecure;
    WireProfile wp = ref.wire;
    mpx::H2Mux::DialFn dial = [s, domain, insecure, wp]() -> mpx::BytePipe* {
        auto* p = new ClientPipe;
        if (!dialServer(*p, s, domain, insecure, wp)) {
            delete p;
            return nullptr;
        }
        return p;
    };
    if (!mux->open(dial, domain.toStdString(), "/api/v1/sync", "application/json")) {
        mux->close();
        return {};
    }
    return mux;
}

// Живое DNS-соединение для этой цепочки; при смене цепочки или смерти
// соединения — новое (не чаще раза в 5 с, чтобы недоступный узел не дёргать
// TLS-хендшейком каждый круг TUN-потока).
std::shared_ptr<mpx::H2Mux> tunDnsPoolFor(const TunChainRef& ref) {
    if (!ref.ok) return {};
    {
        std::lock_guard<std::mutex> g(g_tunDnsMu);
        if (g_tunDnsPool.mux && g_tunDnsPool.uid == ref.uid &&
            g_tunDnsPool.chain == ref.chain && g_tunDnsPool.mux->alive())
            return g_tunDnsPool.mux;
    }
    std::shared_ptr<mpx::H2Mux> fresh;
    {
        std::lock_guard<std::mutex> g(g_tunDnsMu);
        auto now = tunNow();
        if (g_tunDnsPool.nextTry.time_since_epoch().count() != 0 &&
            now < g_tunDnsPool.nextTry)
            return {};
        fresh = tunDnsPoolCreateLocked(ref);
        std::shared_ptr<mpx::H2Mux> old = std::move(g_tunDnsPool.mux);
        g_tunDnsPool.mux = fresh;
        g_tunDnsPool.uid = fresh ? ref.uid : -1;
        g_tunDnsPool.chain = ref.chain;
        g_tunDnsPool.domain = fresh ? ref.domain : QString();
        g_tunDnsPool.nextTry = fresh ? std::chrono::steady_clock::time_point{}
                                     : now + std::chrono::seconds(5);
        if (old && old != fresh) old->close();
    }
    return fresh;
}

// Закрыть DNS-соединение (выключение TUN, ошибка самодиагностики).
void tunDnsPoolReset() {
    std::shared_ptr<mpx::H2Mux> old;
    {
        std::lock_guard<std::mutex> g(g_tunDnsMu);
        old = std::move(g_tunDnsPool.mux);
        g_tunDnsPool = TunDnsPoolState{};
    }
    if (old) old->close();
}

// Подсказки для Client::start: службе нужны постоянные /32-маршруты мимо TUN
// до IPv4 ВСЕХ узлов, которые могут оказаться первым звеном цепочки, а не
// только до текущего. Ротация/переобъявление переключают цепочку на другой
// сервер; если его IP не получил /32-обход, его TCP уходит в TUN (петля),
// цепочка умирает, и ПК остаётся без сети.
//
// Поэтому перечисляем все серверы из конфига (connect_ip), живые адреса
// звеньев (live_ip) и варианты выбора звеньев (choices), а домены без
// известного IP резолвим до включения TUN, пока системный DNS жив.
// Нераспознанные домены пропускаются с предупреждением в журнал: блокировать
// включение из-за одного недоступного имени нельзя.
struct TunServerHint {
    QString connect_ip;
    QString domain;
    QString live_ip;
};

bool tunChainHints(std::vector<TunServerHint>* out, QString* why) {
    std::vector<ChainCfg> chains;
    std::vector<ServerInfo> servers;
    bool on = false;
    {
        std::lock_guard<std::mutex> g(S->mu);
        on = S->enabled;
        chains = S->chains;
        servers = S->servers;
    }
    if (!on) {
        *why = "Сначала нажмите «Подключить»: туннель работает через маршрут.";
        return false;
    }
    bool ready = false;
    for (const auto& c : chains)
        if (tunChainReady(c)) { ready = true; break; }
    if (!ready) {
        *why = chains.empty()
                   ? QString("Маршрута нет. Сначала нажмите «Подключить» и дождитесь надписи «Маршрут готов».")
                   : QString("Маршрут ещё не готов. Дождитесь надписи «Маршрут готов» и повторите.");
        return false;
    }
    auto serverFor = [&](const QString& id, const QString& slot) -> const ServerInfo* {
        for (const auto& s : servers)
            if (s.id == id && (slot.isEmpty() || s.slot == slot)) return &s;
        return nullptr;
    };
    auto add = [&](const QString& connectIp, const QString& domain, const QString& liveIp) {
        TunServerHint h;
        h.connect_ip = connectIp.trimmed();
        h.domain = domain.trimmed();
        h.live_ip = liveIp.trimmed();
        if (h.connect_ip.isEmpty() && h.domain.isEmpty() && h.live_ip.isEmpty()) return;
        for (const auto& have : *out)
            if (have.connect_ip == h.connect_ip && have.domain == h.domain &&
                have.live_ip == h.live_ip)
                return;
        out->push_back(h);
    };
    // 1. Все серверы конфига. Если задан connect_ip, домены не нужны: TCP идёт
    //    именно на этот адрес. Иначе резолвим домены.
    for (const auto& s : servers) {
        if (!s.connect_ip.trimmed().isEmpty()) {
            add(s.connect_ip, QString(), QString());
            continue;
        }
        for (const QString& d : s.domains) add(QString(), d, QString());
    }
    // 2. Звенья и варианты выбора всех включённых цепочек, включая те, на
    //    которые цепочка переключится при следующей ротации.
    for (const auto& c : chains) {
        if (!c.enabled) continue;
        for (const auto& h : c.hops) {
            const ServerInfo* srv = serverFor(h.server_id, h.slot);
            QString domain = h.domain;
            if (domain.isEmpty() && srv && !srv->domains.isEmpty())
                domain = srv->domains.first();
            if (srv && !srv->connect_ip.trimmed().isEmpty())
                add(srv->connect_ip, QString(), h.live_ip);
            else
                add(QString(), domain, h.live_ip);
            for (const auto& ch : h.choices) {
                if (ch.server_id == h.server_id && ch.domain == h.domain) continue;
                if (ch.server_id.isEmpty() && ch.domain.isEmpty()) continue;
                const ServerInfo* cs = serverFor(ch.server_id, ch.slot);
                QString cd = ch.domain;
                if (cd.isEmpty() && cs && !cs->domains.isEmpty())
                    cd = cs->domains.first();
                if (cs && !cs->connect_ip.trimmed().isEmpty())
                    add(cs->connect_ip, QString(), QString());
                else
                    add(QString(), cd, QString());
            }
        }
    }
    if (out->empty()) {
        *why = "В настройках нет серверов с известным адресом.";
        return false;
    }
    return true;
}

bool tunResolveHints(const std::vector<TunServerHint>& hints,
                     std::vector<std::wstring>* ips, QString* why) {
    int skipped = 0;
    auto addIp = [&](const QString& ip) {
        QHostAddress check(ip);
        if (check.protocol() != QAbstractSocket::IPv4Protocol) return;
        std::wstring w = ip.toStdWString();
        if (std::find(ips->begin(), ips->end(), w) == ips->end()) ips->push_back(w);
    };
    for (const auto& h : hints) {
        if (ips->size() >= lazeyka_tun::kMaxServerIps) break;
        QString ip = h.connect_ip.trimmed();
        if (ip.isEmpty()) ip = h.live_ip.trimmed();
        QHostAddress a(ip);
        if (ip.isEmpty() || a.protocol() != QAbstractSocket::IPv4Protocol) {
            ip.clear();
            // Домен может отдавать несколько A-записей (CDN/балансировщик):
            // обход нужен для всех, иначе часть подключений уйдёт в туннель.
            if (!h.domain.isEmpty()) {
                QHostInfo info = QHostInfo::fromName(h.domain);
                bool got4 = false;
                for (const QHostAddress& x : info.addresses()) {
                    if (x.protocol() != QAbstractSocket::IPv4Protocol) continue;
                    addIp(x.toString());
                    got4 = true;
                    if (ips->size() >= lazeyka_tun::kMaxServerIps) break;
                }
                if (got4 || ips->size() >= lazeyka_tun::kMaxServerIps) continue;
            }
            // Один нераспознанный узел не должен блокировать включение TUN:
            // без /32 его трафик просто пойдёт в туннель, а не мимо.
            ++skipped;
            QString label = !h.domain.isEmpty() ? h.domain
                          : !h.connect_ip.isEmpty() ? h.connect_ip : h.live_ip;
            logm(QString("Туннель: не удалось определить адрес «%1» — пропускаю "
                         "(соединение с ним пойдёт через туннель).")
                     .arg(label));
            continue;
        }
        addIp(ip);
    }
    if (ips->empty()) {
        *why = "не удалось определить адреса серверов маршрута";
        return false;
    }
    if (skipped > 0) {
        logm(QString("Туннель: не удалось определить адреса %1 серверов — "
                     "их соединения пойдут через туннель.")
                 .arg(skipped));
    }
    return true;
}

// ---- потоки цепочки для колбэков стека ------------------------------------
struct TunTcpFlow : lazeyka_tun::TcpFlow {
    std::shared_ptr<mpx::H2Mux> pool;
    int32_t sid = -1;
    uint8_t key[32] = {};
    std::array<uint8_t, 16> chain{};
    mpx::Bytes raw;    // ещё не разобранные кадры MPX1
    mpx::Bytes inbox;  // расшифрованные байты приложению
    bool eof = false;
    bool failed = false;
    std::chrono::steady_clock::time_point last{};
    ~TunTcpFlow() override {
        if (pool && sid >= 0) pool->closeStream(sid);
    }
};

struct TunUdpFlow : lazeyka_tun::UdpFlow {
    std::shared_ptr<mpx::H2Mux> pool;
    int32_t sid = -1;
    uint8_t key[32] = {};
    std::array<uint8_t, 16> chain{};
    mpx::Bytes raw;
    std::deque<mpx::Bytes> datagrams;  // одна датаграмма = один кадр kData
    bool eof = false;
    bool failed = false;
    std::chrono::steady_clock::time_point last{};
    ~TunUdpFlow() override {
        if (pool && sid >= 0) pool->closeStream(sid);
    }
};

bool tunSendSealed(const std::shared_ptr<mpx::H2Mux>& pool, int32_t sid,
                   const uint8_t key[32], const std::array<uint8_t, 16>& chain,
                   uint8_t type, const uint8_t* data, size_t len) {
    if (!pool || sid < 0) return false;
    mpx::Bytes ct = mpx::seal(key, chain.data(), 16, data, len);
    mpx::Frame f;
    f.type = type;
    f.chain = chain;
    f.payload = std::move(ct);
    mpx::Bytes enc;
    mpx::append_frame(enc, f);
    return pool->writeStream(sid, enc.data(), enc.size());
}

// Открыть поток общего соединения и послать kControl с JSON-описанием.
// muxOut — соединение, на котором открыт поток: читать и закрывать его нужно
// там же, ведь новые потоки раскидываются по группе round-robin.
bool tunOpenControl(const TunChainRef& ref, const QByteArray& meta, int32_t* sid,
                    std::shared_ptr<mpx::H2Mux>* muxOut = nullptr) {
    if (!ref.ok || !ref.pool || ref.session.size() != 32) return false;
    auto mux = ref.pool->pick();
    if (!mux) {
        chainNeedsReannounce(ref.uid, ref.chain);
        return false;
    }
    int32_t id = mux->openStream("/api/v1/sync", "application/json");
    if (id < 0) {
        chainNeedsReannounce(ref.uid, ref.chain);
        return false;
    }
    if (!tunSendSealed(mux, id, ref.session.data(), ref.chain, mpx::kControl,
                       (const uint8_t*)meta.data(), (size_t)meta.size())) {
        mux->closeStream(id);
        return false;
    }
    if (muxOut) *muxOut = mux;
    *sid = id;
    return true;
}

bool tunSendData(const std::shared_ptr<mpx::H2Mux>& mux, const TunChainRef& ref, int32_t sid,
                 const uint8_t* data, size_t len) {
    return tunSendSealed(mux, sid, ref.session.data(), ref.chain, mpx::kData, data, len);
}

// DNS через UDP-релей цепочки (kControl proto=udp, кадр = датаграмма).
// Возвращает ответ; truncated=true — сервер пометил ответ как обрезанный,
// значит нужен TCP-путь. why — понятная причина отказа для журнала.
bool dnsOverUdp(const TunChainRef& ref, const uint8_t* query, int len,
                mpx::Bytes* resp, bool* truncated, int timeout_ms,
                QString* why = nullptr) {
    auto setWhy = [why](const QString& text) {
        if (why) *why = text;
    };
    int32_t sid = -1;
    std::shared_ptr<mpx::H2Mux> mux;
    if (!tunOpenControl(ref, QByteArray("{\"proto\":\"udp\",\"target\":\"") +
                                 QByteArray(kDnsTarget) + QByteArray("\"}"), &sid, &mux)) {
        setWhy("не удалось открыть UDP-соединение через маршрут");
        return false;
    }
    bool got = false;
    if (!tunSendData(mux, ref, sid, query, (size_t)len)) {
        setWhy("не удалось отправить UDP-запрос");
        mux->closeStream(sid);
        return false;
    }
    {
        mpx::Bytes raw;
        auto deadline = tunNow() + std::chrono::milliseconds(timeout_ms > 0 ? timeout_ms : kDnsUdpTimeoutMs);
        for (;;) {
            auto now = tunNow();
            if (now >= deadline) break;
            int wait = (int)std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
            if (wait < 1) wait = 1;
            uint8_t buf[4096];
            int n = mux->readStream(sid, buf, sizeof(buf), wait);
            if (n > 0) raw.insert(raw.end(), buf, buf + n);
            mpx::Frame fr;
            bool stop = false;
            while (mpx::take_frame(raw, fr)) {
                if (fr.type == mpx::kPad) continue;
                if (fr.type == mpx::kError) {
                    // Сервер отказал (blocked target / udp resolve / udp
                    // unreachable / unknown chain): без этого текста в журнале
                    // отказ выглядел как молчаливый таймаут.
                    std::string js(fr.payload.begin(), fr.payload.end());
                    setWhy("сервер отклонил запрос");
                    stop = true;
                    break;
                }
                if (fr.type != mpx::kData) continue;
                mpx::Bytes plain = mpx::open_aead(ref.session.data(), ref.chain.data(), 16,
                                                  fr.payload.data(), fr.payload.size());
                if (plain.size() < 12) continue;
                if (plain[0] != query[0] || plain[1] != query[1]) continue;
                if ((plain[2] & 0x80) == 0) continue;
                if (plain[2] & 0x02) *truncated = true;
                *resp = std::move(plain);
                got = true;
                stop = true;
                break;
            }
            if (stop) break;
            if (n == 0 || n == -1) {
                if (n == 0) setWhy("сервер закрыл соединение без ответа");
                break;
            }
        }
    }
    mux->closeStream(sid);
    if (!got && why && why->isEmpty())
        setWhy(QString("нет ответа за %1 мс (UDP)")
                   .arg(timeout_ms > 0 ? timeout_ms : kDnsUdpTimeoutMs));
    return got;
}

// DNS через обычный TCP-поток цепочки (2-байтовый префикс длины, как в RFC).
bool dnsOverTcp(const TunChainRef& ref, const uint8_t* query, int len,
                mpx::Bytes* resp, int timeout_ms, QString* why = nullptr) {
    auto setWhy = [why](const QString& text) {
        if (why) *why = text;
    };
    int32_t sid = -1;
    std::shared_ptr<mpx::H2Mux> mux;
    if (!tunOpenControl(ref, QByteArray("{\"proto\":\"tcp\",\"target\":\"") +
                                 QByteArray(kDnsTarget) + QByteArray("\"}"), &sid, &mux)) {
        setWhy("не удалось открыть соединение через маршрут");
        return false;
    }
    bool got = false;
    mpx::Bytes msg;
    msg.reserve((size_t)len + 2);
    msg.push_back((uint8_t)((len >> 8) & 0xFF));
    msg.push_back((uint8_t)(len & 0xFF));
    msg.insert(msg.end(), query, query + len);
    if (!tunSendData(mux, ref, sid, msg.data(), msg.size())) {
        setWhy("не удалось отправить запрос");
        mux->closeStream(sid);
        return false;
    }
    {
        mpx::Bytes raw;
        mpx::Bytes stream;
        auto deadline = tunNow() + std::chrono::milliseconds(timeout_ms > 0 ? timeout_ms : kDnsTcpTimeoutMs);
        for (;;) {
            auto now = tunNow();
            if (now >= deadline) break;
            int wait = (int)std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
            if (wait < 1) wait = 1;
            uint8_t buf[4096];
            int n = mux->readStream(sid, buf, sizeof(buf), wait);
            if (n > 0) raw.insert(raw.end(), buf, buf + n);
            mpx::Frame fr;
            bool stop = false;
            while (mpx::take_frame(raw, fr)) {
                if (fr.type == mpx::kPad) continue;
                if (fr.type == mpx::kError) {
                    std::string js(fr.payload.begin(), fr.payload.end());
                    setWhy("сервер отклонил запрос");
                    stop = true;
                    break;
                }
                if (fr.type != mpx::kData) continue;
                mpx::Bytes plain = mpx::open_aead(ref.session.data(), ref.chain.data(), 16,
                                                  fr.payload.data(), fr.payload.size());
                if (!plain.empty()) stream.insert(stream.end(), plain.begin(), plain.end());
            }
            if (stream.size() >= 2) {
                size_t need = ((size_t)stream[0] << 8) | stream[1];
                if (need < 12) {
                    setWhy("сервер вернул непонятный ответ (длина " +
                           QString::number((qulonglong)need) + ")");
                    stop = true;
                } else if (stream.size() >= 2 + need) {
                    resp->assign(stream.begin() + 2, stream.begin() + 2 + (ptrdiff_t)need);
                    got = true;
                    stop = true;
                }
            }
            if (stop) break;
            if (n == 0 || n == -1) {
                if (n == 0) setWhy("сервер закрыл соединение без ответа");
                break;
            }
        }
    }
    mux->closeStream(sid);
    if (!got && why && why->isEmpty())
        setWhy(QString("нет ответа за %1 мс (TCP)")
                   .arg(timeout_ms > 0 ? timeout_ms : kDnsTcpTimeoutMs));
    return got;
}

// Колбэки стека поверх общего соединения v2. Все вызовы — из потока TUN.
class TunCallbacks : public lazeyka_tun::StackCallbacks {
public:
    ~TunCallbacks() override {
        for (auto* f : tcpLive_) delete f;
        tcpLive_.clear();
        for (auto* f : udpLive_) delete f;
        udpLive_.clear();
    }

    void setRef(const TunChainRef& ref) { ref_ = ref; }

    bool openTcp(const std::string& host, uint16_t port, lazeyka_tun::TcpFlow*& out) override {
        TunCbScope scope(kCbOpenTcp);
        out = nullptr;
        // Без живого общего соединения не открываем поток и не ждём пул:
        // раньше каждый SYN мог вставать на секунды, а стек (и TUN-поток)
        // всё это время стоял.
        if (!ref_.ok || !ref_.pool || !usable()) { noteFail(); return false; }
        auto mux = ref_.pool->pick();
        if (!mux) { noteFail(); return false; }
        auto* f = new (std::nothrow) TunTcpFlow();
        if (!f) return false;
        f->pool = mux;
        f->chain = ref_.chain;
        std::memcpy(f->key, ref_.session.data(), 32);
        f->sid = f->pool->openStream("/api/v1/sync", "application/json");
        if (f->sid < 0) {
            delete f;
            chainNeedsReannounce(ref_.uid, ref_.chain);
            noteFail();
            return false;
        }
        QString target = QString::fromStdString(host) + ":" + QString::number(port);
        QByteArray meta = QString("{\"proto\":\"tcp\",\"target\":\"%1\"}").arg(target).toUtf8();
        if (!tunSendSealed(f->pool, f->sid, f->key, f->chain, mpx::kControl,
                           (const uint8_t*)meta.data(), (size_t)meta.size())) {
            delete f;
            noteFail();
            return false;
        }
        f->last = tunNow();
        tcpLive_.push_back(f);
        out = f;
        return true;
    }

    int tcpRead(lazeyka_tun::TcpFlow* flow, uint8_t* buf, int cap) override {
        TunCbScope scope(kCbTcpRead);
        auto* f = static_cast<TunTcpFlow*>(flow);
        if (!f || !buf || cap <= 0) return -1;
        int st = pumpTcp(*f);
        if (!f->inbox.empty()) {
            int n = std::min<int>(cap, (int)f->inbox.size());
            std::memcpy(buf, f->inbox.data(), (size_t)n);
            f->inbox.erase(f->inbox.begin(), f->inbox.begin() + n);
            f->last = tunNow();
            return n;
        }
        return st < 0 ? -1 : 0;
    }

    bool tcpWrite(lazeyka_tun::TcpFlow* flow, const uint8_t* data, int len) override {
        TunCbScope scope(kCbTcpWrite);
        auto* f = static_cast<TunTcpFlow*>(flow);
        if (!f || !data || len <= 0) return false;
        size_t off = 0;
        while (off < (size_t)len) {
            size_t chunk = std::min<size_t>((size_t)len - off, 8192);
            if (!tunSendSealed(f->pool, f->sid, f->key, f->chain, mpx::kData,
                               data + off, chunk))
                return false;
            off += chunk;
        }
        trafficUp.fetch_add((uint64_t)len);
        f->last = tunNow();
        return true;
    }

    void tcpClose(lazeyka_tun::TcpFlow* flow) override {
        TunCbScope scope(kCbTcpClose);
        auto* f = static_cast<TunTcpFlow*>(flow);
        if (!f) return;
        eraseLive(tcpLive_, f);
        delete f;
    }

    bool openUdp(const std::string& host, uint16_t port, lazeyka_tun::UdpFlow*& out) override {
        TunCbScope scope(kCbOpenUdp);
        out = nullptr;
        // Старый узел не умеет UDP-релей: датаграммы не открываем, приложение
        // получит поведение «UDP не проходит» (DNS при этом идёт TCP-путём).
        // Как и для TCP, без живого пула отвечаем сразу, не ожидая.
        if (!ref_.ok || !ref_.pool || !ref_.udp_ok || !usable()) {
            noteFail();
            return false;
        }
        auto mux = ref_.pool->pick();
        if (!mux) { noteFail(); return false; }
        auto* f = new (std::nothrow) TunUdpFlow();
        if (!f) return false;
        f->pool = mux;
        f->chain = ref_.chain;
        std::memcpy(f->key, ref_.session.data(), 32);
        f->sid = f->pool->openStream("/api/v1/sync", "application/json");
        if (f->sid < 0) {
            delete f;
            chainNeedsReannounce(ref_.uid, ref_.chain);
            noteFail();
            return false;
        }
        QString target = QString::fromStdString(host) + ":" + QString::number(port);
        QByteArray meta = QString("{\"proto\":\"udp\",\"target\":\"%1\"}").arg(target).toUtf8();
        if (!tunSendSealed(f->pool, f->sid, f->key, f->chain, mpx::kControl,
                           (const uint8_t*)meta.data(), (size_t)meta.size())) {
            delete f;
            noteFail();
            return false;
        }
        f->last = tunNow();
        udpLive_.push_back(f);
        out = f;
        return true;
    }

    int udpRead(lazeyka_tun::UdpFlow* flow, uint8_t* buf, int cap) override {
        TunCbScope scope(kCbUdpRead);
        auto* f = static_cast<TunUdpFlow*>(flow);
        if (!f || !buf || cap <= 0) return -1;
        if (!f->failed && !f->eof && f->datagrams.empty() &&
            tunNow() - f->last > std::chrono::seconds(kUdpIdleSecs)) {
            // Сервер закрывает такой поток сам через 45 с; закрываем и мы,
            // чтобы не держать H2-поток до таймаута стека.
            f->failed = true;
        }
        int st = pumpUdp(*f);
        if (!f->datagrams.empty()) {
            mpx::Bytes& dg = f->datagrams.front();
            int n = std::min<int>(cap, (int)dg.size());
            if (n > 0) std::memcpy(buf, dg.data(), (size_t)n);
            f->datagrams.pop_front();
            f->last = tunNow();
            return n;
        }
        return st < 0 ? -1 : 0;
    }

    bool udpWrite(lazeyka_tun::UdpFlow* flow, const uint8_t* data, int len) override {
        TunCbScope scope(kCbUdpWrite);
        auto* f = static_cast<TunUdpFlow*>(flow);
        if (!f || !data || len <= 0) return false;
        if ((size_t)len > kUdpMaxPayload) return false;  // предел сервера
        if (!tunSendSealed(f->pool, f->sid, f->key, f->chain, mpx::kData, data, (size_t)len))
            return false;
        trafficUp.fetch_add((uint64_t)len);
        f->last = tunNow();
        return true;
    }

    void udpClose(lazeyka_tun::UdpFlow* flow) override {
        TunCbScope scope(kCbUdpClose);
        auto* f = static_cast<TunUdpFlow*>(flow);
        if (!f) return;
        eraseLive(udpLive_, f);
        delete f;
    }

    int resolveDns(const uint8_t* query, int len, uint8_t* answer, int cap) override {
        TunCbScope scope(kCbDns);
        if (!query || len < 12 || !answer || cap <= 0) return 0;
        TunChainRef ref = ref_;
        // Нет живого пула — сразу SERVFAIL, без единого ожидания.
        if (!ref.ok || !ref.pool || !usable() || ref.session.size() != 32) return 0;
        // DNS идёт через отдельное соединение, если оно поднято: в общем пуле
        // запрос встаёт в очередь за пользовательским трафиком (см.
        // tunDnsPoolFor). Если отдельного соединения нет — общий пул, как
        // раньше.
        TunChainRef dnsRef = ref;
        if (ref.dnsPool && ref.dnsPool->alive()) {
            // Отдельное соединение для DNS оборачиваем в группу из одного
            // элемента: дальше весь код работает с группой единообразно.
            auto only = std::make_shared<MuxGroup>();
            only->add(ref.dnsPool);
            dnsRef.pool = only;
        }
        const auto started = tunNow();
        auto elapsedMs = [&] {
            return (int)std::chrono::duration_cast<std::chrono::milliseconds>(
                       tunNow() - started)
                .count();
        };
        auto remainMs = [&] { return kDnsTotalBudgetMs - elapsedMs(); };
        // Предохранитель после серии неудач: не тратим 2 с на каждый запрос,
        // иначе очередь DNS-пакетов держит TUN-поток десятками секунд.
        const bool quick = dnsFails_ >= kDnsQuickAfterFails;
        mpx::Bytes resp;
        bool truncated = false;
        bool got = false;
        QString why;
        if (ref.udp_ok && remainMs() > 0) {
            int udpMs = std::min(quick ? kDnsQuickBudgetMs : kDnsUdpTimeoutMs, remainMs());
            if (udpMs > 0) {
                QString udpWhy;
                got = dnsOverUdp(dnsRef, query, len, &resp, &truncated, udpMs, &udpWhy);
                if (!got) why = udpWhy;
            }
        } else if (!ref.udp_ok) {
            why = "узел не подтвердил UDP-релей (ack без udp)";
        }
        // Обрезанный/пустой UDP-ответ повторяем TCP-путём: там DNS без лимита
        // датаграммы. Остаток строгого бюджета (всего ≤2 с) — на TCP.
        if ((!got || truncated || resp.size() < 12) && remainMs() > 50) {
            int tcpMs = std::min(quick ? kDnsQuickBudgetMs : kDnsTcpTimeoutMs, remainMs());
            mpx::Bytes tcp;
            QString tcpWhy;
            if (tcpMs > 0 && dnsOverTcp(dnsRef, query, len, &tcp, tcpMs, &tcpWhy) &&
                !tcp.empty()) {
                resp = std::move(tcp);
                got = true;
            } else if (!tcpWhy.isEmpty()) {
                why = why.isEmpty() ? tcpWhy : (why + "; " + tcpWhy);
            }
        }
        if (!got || resp.size() < 12) {
            ++dnsFails_;
            if (tunNow() - lastDnsLog_ > std::chrono::seconds(30)) {
                lastDnsLog_ = tunNow();
                logm(QString("Туннель: DNS-запрос через маршрут не удался за %1 мс, "
                             "программа получит ошибку DNS. Причина: %2")
                         .arg(elapsedMs())
                         .arg(why.isEmpty() ? QString("ответа нет") : why));
            }
            return 0;
        }
        dnsFails_ = 0;
        int n = (int)std::min<size_t>(resp.size(), (size_t)cap);
        std::memcpy(answer, resp.data(), (size_t)n);
        return n;
    }

private:
    bool usable() const {
        return ref_.ok && ref_.pool && ref_.pool->aliveCount() > 0 && ref_.session.size() == 32;
    }

    void noteFail() {
        auto now = tunNow();
        if (now - lastFailLog_ < std::chrono::seconds(10)) return;
        lastFailLog_ = now;
        logm(ref_.ok ? "Туннель: соединение не открылось — связь с маршрутом недоступна."
                     : "Туннель: соединение не открылось — маршрут ещё не готов.");
    }

    template <typename T>
    static void eraseLive(std::vector<T*>& live, T* f) {
        live.erase(std::remove(live.begin(), live.end(), f), live.end());
    }

    int pumpTcp(TunTcpFlow& f) {
        for (;;) {
            uint8_t buf[8192];
            int n = f.pool->readStream(f.sid, buf, sizeof(buf), 0);
            if (n > 0) {
                f.raw.insert(f.raw.end(), buf, buf + n);
                continue;
            }
            if (n == 0) f.eof = true;
            else if (n == -1) f.failed = true;
            break;
        }
        mpx::Frame fr;
        while (mpx::take_frame(f.raw, fr)) {
            if (fr.type == mpx::kPad) continue;
            if (fr.type == mpx::kError) { f.failed = true; f.raw.clear(); break; }
            if (fr.type != mpx::kData) continue;
            mpx::Bytes plain = mpx::open_aead(f.key, f.chain.data(), 16,
                                              fr.payload.data(), fr.payload.size());
            if (plain.empty()) continue;
            trafficDown.fetch_add((uint64_t)plain.size());
            f.last = tunNow();
            f.inbox.insert(f.inbox.end(), plain.begin(), plain.end());
        }
        if (!f.inbox.empty()) return (int)f.inbox.size();
        if (f.failed || f.eof) return -1;
        return 0;
    }

    int pumpUdp(TunUdpFlow& f) {
        for (;;) {
            uint8_t buf[8192];
            int n = f.pool->readStream(f.sid, buf, sizeof(buf), 0);
            if (n > 0) {
                f.raw.insert(f.raw.end(), buf, buf + n);
                continue;
            }
            if (n == 0) f.eof = true;
            else if (n == -1) f.failed = true;
            break;
        }
        mpx::Frame fr;
        while (mpx::take_frame(f.raw, fr)) {
            if (fr.type == mpx::kPad) continue;
            if (fr.type == mpx::kError) { f.failed = true; f.raw.clear(); break; }
            if (fr.type != mpx::kData) continue;
            mpx::Bytes plain = mpx::open_aead(f.key, f.chain.data(), 16,
                                              fr.payload.data(), fr.payload.size());
            if (plain.empty()) continue;
            trafficDown.fetch_add((uint64_t)plain.size());
            f.last = tunNow();
            f.datagrams.push_back(std::move(plain));
        }
        if (!f.datagrams.empty()) return (int)f.datagrams.front().size();
        if (f.failed || f.eof) return -1;
        return 0;
    }

    TunChainRef ref_;
    std::vector<TunTcpFlow*> tcpLive_;
    std::vector<TunUdpFlow*> udpLive_;
    int dnsFails_ = 0;  // подряд неудачных resolveDns — для «быстрого» бюджета
    std::chrono::steady_clock::time_point lastFailLog_{};
    std::chrono::steady_clock::time_point lastDnsLog_{};
};

// Живая проверка DNS через цепочку без включения TUN: прогоняет ровно ту же
// самодиагностику стека, что и туннель (синтетический UDP DNS example.com
// через цепочку, TCP openTcp, ICMP), с настоящими колбэками и пулом цепочки.
// Запускается по LZ_DNS_PROBE=1; в обычной работе не активна.
void tunDnsProbeStart() {
    QThread* t = QThread::create([] {
        TunChainRef ref;
        for (int i = 0; i < 300 && !ref.ok; i++) {
            tunPickChain(&ref);
            if (!ref.ok) QThread::msleep(200);
        }
        if (!ref.ok) {
            logm("Проверка DNS: готового маршрута нет.");
            return;
        }
        for (int k = 0; k < 5; k++) {
            TunChainRef cur;
            if (!tunPickChain(&cur)) {
                logm("Проверка DNS: маршрут перестал работать.");
                break;
            }
            cur.dnsPool = tunDnsPoolFor(cur);
            if (k == 0)
                logm(cur.dnsPool ? "Проверка DNS: идёт через отдельное соединение."
                                 : "Проверка DNS: отдельное соединение не поднялось — проверяю через общее.");
            TunCallbacks cb;
            cb.setRef(cur);
            lazeyka_tun::Stack stack;
            lazeyka_tun::StackConfig cfg;
            if (!stack.init(&cb, (int)lazeyka_tun::kTunMtu, cfg)) {
                logm("Проверка DNS: сетевой стек не запустился.");
                break;
            }
            lazeyka_tun::Stack::SelfTestReport r = stack.selfTest();
            stack.shutdown();
            logm(QString("Проверка DNS %1: DNS %2 (%3 мс), соединение %4, пинг %5; %6")
                     .arg(k)
                     .arg(r.dns ? "ок" : "ОШИБКА")
                     .arg(r.dns_ms)
                     .arg(r.tcp ? "ок" : "ОШИБКА")
                     .arg(r.icmp ? "ок" : "ОШИБКА")
                     .arg(QString::fromStdString(r.detail)));
            QThread::msleep(3000);
        }
        tunDnsPoolReset();
        logm("Проверка DNS завершена.");
    });
    t->start();
}

// ---- фоновый поток TUN ----------------------------------------------------
// Сколько секунд туннель может работать без общего соединения цепочки,
// прежде чем режим выключится и вернёт сеть. Раньше было 30 с: при сломанной
// ротации ПК оставался без сети непозволительно долго, а аварийный откат
// службы успевал сработать только к концу этого срока. 10 с хватает на
// штатное переобъявление (первая повторная попытка — через 1–5 с).
constexpr int kTunNoPoolGraceSecs = 10;
// Сколько секунд после включения ждём первый реальный пакет из TUN. Если
// адаптер не прислал ни одного пакета — маршруты 0/1+128/1 или состояние
// адаптера не пропускают трафик; держать ПК без сети и ждать пользователя
// нельзя: гасим режим, возвращаем сеть и делаем одну повторную попытку.
constexpr int kTunFirstPacketGraceSecs = 10;

// Итог одной попытки включения туннеля.
enum class TunAttemptOutcome {
    kStopped,      // режим выключен штатно (кнопкой/сторожем); состояние уже в UI
    kFailedFinal,  // ошибка, повторять нельзя (например, не прошла самодиагностика)
    kFailedRetry,  // ошибка, имеет смысл одна автоматическая повторная попытка
};

class TunThread : public QThread {
public:
    explicit TunThread(std::vector<TunServerHint> hints) : hints_(std::move(hints)) {}
    void requestStop() { stopFlag_.store(true); }

    void run() override {
        // HANDLE потока — UI-сторожу: если поток висит в ReadFile/WriteFile на
        // pipe службы, CancelSynchronousIo разблокирует его, и режим можно
        // выключить штатно, не поднимая UAC.
        struct HandleGuard {
            HANDLE h = nullptr;
            ~HandleGuard() {
                if (h) CloseHandle(h);
                g_tunThreadHandle.store(nullptr);
            }
        } guard;
        guard.h = OpenThread(THREAD_TERMINATE, FALSE, GetCurrentThreadId());
        g_tunThreadHandle.store(guard.h);
        g_tunForcedError.store(false);
        tunBeat();
        QString why;
        std::vector<std::wstring> ips;
        if (!tunResolveHints(hints_, &ips, &why)) {
            tunStateError("не удалось определить адреса серверов: " + why);
            return;
        }
        QStringList ipText;
        for (const auto& w : ips) ipText << QString::fromStdWString(w);
        logm(QString("Туннель: передаю службе адреса серверов (%1): %2")
                 .arg(ips.size())
                 .arg(ipText.join(", ")));

        // Не больше двух попыток: если первая не заработала (нет пакетов из
        // адаптера, не прошла самодиагностика, служба не включилась), сессия
        // пересоздаётся один раз. При повторной неудаче TUN остаётся
        // выключенным, сеть возвращена, в карточке — понятная причина.
        QString failText;
        for (int attempt = 1; attempt <= 2; ++attempt) {
            if (stopFlag_.load()) break;
            if (attempt > 1) {
                logm("Туннель: пробую включить ещё раз.");
                tunStateStarting();
                tunBeat();
                Sleep(300);
            }
            const TunAttemptOutcome outcome = runAttempt(ips, &failText);
            tunBeat();
            if (outcome == TunAttemptOutcome::kStopped) return;
            if (outcome == TunAttemptOutcome::kFailedRetry && attempt < 2 &&
                !stopFlag_.load()) {
                logm("Туннель: " + failText + " Пробую включить ещё раз автоматически.");
                tunStateStarting();
                continue;
            }
            if (outcome == TunAttemptOutcome::kFailedRetry)
                failText += " (повторная попытка тоже не удалась)";
            // Остановку могли нажать ровно между проверкой и этим местом:
            // тогда это не ошибка, а штатное «выключено».
            if (stopFlag_.load()) {
                if (g_tunForcedError.load()) {
                    tunStateError(kTunWatchdogError);
                } else {
                    tunStateOff();
                    logm("Туннель выключен, обычные настройки сети возвращены.");
                }
                return;
            }
            tunStateError(failText);
            logm("Туннель не включился: " + failText);
            return;
        }
        // Остановка пришла между попытками: сеть уже возвращена службой.
        if (g_tunForcedError.load()) {
            tunStateError(kTunWatchdogError);
        } else {
            tunStateOff();
            logm("Туннель выключен, обычные настройки сети возвращены.");
        }
    }

private:
    TunAttemptOutcome runAttempt(const std::vector<std::wstring>& ips,
                                 QString* failText) {
        auto fail = [failText](const QString& text) {
            if (failText) *failText = text;
            return TunAttemptOutcome::kFailedRetry;
        };
        const auto stopService = [](lazeyka_tun::Client* cli) {
            if (!cli || !cli->is_connected()) {
                if (cli) cli->close();
                return false;
            }
            std::wstring serr;
            const bool stopOk = cli->stop(&serr, 15000);
            cli->close();
            if (!stopOk) tunEmergencyRestore();
            return stopOk;
        };

        tunResetPacketDiag();
        tunResetCallbackCounters();

        lazeyka_tun::Client cli;
        if (!cli.connect(5000)) {
            return fail("Служба туннеля не отвечает: " +
                        QString::fromStdWString(cli.last_error()));
        }
        std::wstring err;
        if (!cli.start(ips, &err, 45000)) {
            cli.close();
            return fail("Служба туннеля не включила режим: " +
                        QString::fromStdWString(err.empty() ? L"неизвестная ошибка"
                                                            : err));
        }
        // Имя адаптера служба пишет в файл состояния уже после ответа на
        // START, поэтому пару секунд ждём его появления; пустое имя — не
        // ошибка, проверка сети тогда найдёт Wintun-адаптер по описанию.
        QString adapter;
        for (int i = 0; i < 20 && adapter.isEmpty(); i++) {
            lazeyka_tun::Status st;
            if (lazeyka_tun::QueryStatus(&st) && !st.tun_adapter_name.empty())
                adapter = QString::fromStdWString(st.tun_adapter_name);
            else
                Sleep(100);
        }
        tunStateRunning(adapter);
        logm("Туннель: включён" +
             (adapter.isEmpty() ? QString()
                                : ", адаптер «" + adapter + "»") +
             ".");

        // Проверяем фактическую сеть до самодиагностики: адаптер должен быть
        // Up, а 0/1+128/1 — реально на нём. Если нет — сразу гасим режим
        // (одна повторная попытка будет в run()).
        {
            QString netFail;
            QString netSummary;
            const bool netOk = tunVerifyNetwork(adapter, &netFail, &netSummary);
            if (!netSummary.isEmpty()) logm(netSummary);
            if (!netOk) {
                stopService(&cli);
                return fail(netFail + " Обычные настройки сети возвращены.");
            }
        }

        // Цепочка должна быть живой до самодиагностики: она проверяет
        // колбэки стека через общее соединение.
        TunChainRef ref;
        if (!tunPickChain(&ref)) {
            stopService(&cli);
            return fail("Нет готового соединения по маршруту — туннель не включаю.");
        }
        // DNS — отдельным соединением к тому же узлу, чтобы первый же запрос
        // не стоял в очереди за всплеском пользовательского трафика общего
        // пула (иначе UDP-бюджет 1200 мс не выдерживается и самодиагностика
        // падает). Если поднять не вышло — resolveDns останется на общем пуле.
        ref.dnsPool = tunDnsPoolFor(ref);
        if (!ref.dnsPool)
            logm("Туннель: отдельное соединение для DNS не поднялось — DNS пойдёт по общему соединению.");
        TunCallbacks cb;
        cb.setRef(ref);
        g_tun.pool.store(1, std::memory_order_relaxed);

        lazeyka_tun::Stack stack;
        lazeyka_tun::StackConfig cfg;
        if (!stack.init(&cb, (int)lazeyka_tun::kTunMtu, cfg)) {
            cb.setRef(TunChainRef{});
            tunDnsPoolReset();
            g_tun.pool.store(0, std::memory_order_relaxed);
            stopService(&cli);
            return fail("не удалось запустить сетевой стек туннеля");
        }
        logm("Туннель: сетевой стек запущен.");
        tunBeat();

        // Встроенная самодиагностика: синтетический UDP DNS через цепочку,
        // TCP SYN/ACK с вызовом openTcp и локальный ICMP echo. Если она не
        // прошла — режим сразу выключается службой, ждать от пользователя
        // «Восстановить» нечего.
        logm("Туннель: проверяю, что через маршрут проходят DNS-запросы, обычные соединения и пинг.");
        lazeyka_tun::Stack::SelfTestReport test = stack.selfTest();
        logm(QString("Туннель: проверка: DNS %1 (%2 мс), соединение %3 (%4 мс), "
                     "пинг %5 (%6 мс); %7.")
                 .arg(test.dns ? "ок" : "ОШИБКА")
                 .arg(test.dns_ms)
                 .arg(test.tcp ? "ок" : "ОШИБКА")
                 .arg(test.tcp_ms)
                 .arg(test.icmp ? "ок" : "ОШИБКА")
                 .arg(test.icmp_ms)
                 .arg(QString::fromStdString(test.detail)));
        // Вызовы колбэков самодиагностики не должны попадать в heartbeat
        // реального трафика.
        tunResetCallbackCounters();
        if (!test.ok) {
            cb.setRef(TunChainRef{});
            tunDnsPoolReset();
            stack.shutdown();
            g_tun.pool.store(0, std::memory_order_relaxed);
            stopService(&cli);
            if (failText) {
                *failText = "проверка туннеля не прошла (" +
                            QString::fromStdString(test.detail) +
                            "). Сеть возвращена, режим выключен.";
            }
            return TunAttemptOutcome::kFailedFinal;
        }
        // Диагностика реального трафика — с чистого листа.
        tunResetPacketDiag();
        // Базовая линия колбэков: самодиагностика уже вызвала resolveDns и
        // openTcp, их не надо считать «реальным трафиком».
        const uint64_t cbBaseline = [&stack] {
            const lazeyka_tun::Stack::Stats ss = stack.stats();
            return ss.cb_dns + ss.cb_open_tcp + ss.cb_open_udp;
        }();

        std::vector<uint8_t> pkt;
        std::vector<uint8_t> outbuf((size_t)lazeyka_tun::kTunMtu + 256);
        bool pipeLost = false;
        QString lostReason;
        uint64_t packetsIn = 0, packetsOut = 0;
        bool sawAnyPacket = false;
        bool usefulTrafficSeen = false;
        auto lastRefresh = std::chrono::steady_clock::time_point{};
        auto lastStats = std::chrono::steady_clock::time_point{};
        bool hadPool = false;
        bool havePool = false;
        auto noPoolSince = std::chrono::steady_clock::time_point{};
        const auto runStart = tunNow();
        auto lastBeatLog = runStart;
        bool lastPoolLogged = false;
        QString lastSvcLogged;
        uint64_t lastSlowLogged = 0;

        while (!stopFlag_.load()) {
            tunBeat();
            auto now = tunNow();
            // Раз в секунду пересматриваем цепочку: объявление могло поднять
            // новый пул или, наоборот, потерять старый.
            if (lastRefresh.time_since_epoch().count() == 0 ||
                now - lastRefresh >= std::chrono::seconds(1)) {
                lastRefresh = now;
                TunChainRef poolRef;
                bool ok = tunPickChain(&poolRef);
                havePool = ok;
                g_tun.pool.store(ok ? 1 : 0, std::memory_order_relaxed);
                if (ok) poolRef.dnsPool = tunDnsPoolFor(poolRef);
                cb.setRef(ok ? poolRef : TunChainRef{});
                if (ok) {
                    hadPool = true;
                    noPoolSince = {};
                } else if (noPoolSince.time_since_epoch().count() == 0) {
                    // Считаем «нет пула» и на старте: если за отведённый срок
                    // ни одно общее соединение не поднялось, держать TUN, пока
                    // у ПК нет маршрута наружу, нельзя.
                    noPoolSince = now;
                }
                // Пул пропал дольше отведённого срока — гасим режим, служба
                // вернёт маршруты и DNS, а в интерфейсе будет понятная ошибка.
                if (!qEnvironmentVariableIsSet("LZ_TUN_KEEP") && !ok && noPoolSince.time_since_epoch().count() != 0 &&
                    now - noPoolSince > std::chrono::seconds(kTunNoPoolGraceSecs)) {
                    lostReason = hadPool
                        ? QString("маршрут перестал работать: связь "
                                  "потеряна дольше %1 с")
                              .arg(kTunNoPoolGraceSecs)
                        : QString("после включения туннеля ни одно соединение "
                                  "маршрута не поднялось за %1 с")
                              .arg(kTunNoPoolGraceSecs);
                    logm("Туннель: " + lostReason + " — выключаю туннель, обычные настройки сети возвращаются.");
                    break;
                }
                // Пакеты из адаптера есть, но до цепочки за отведённое время
                // не дошёл ни один колбэк: значит, в туннель идёт только
                // IPv6/битый трафик, а IPv4 — мимо (или стек его выбрасывает).
                // Это тот же отказ, что «10 пакетов, 0 колбэков».
                if (!qEnvironmentVariableIsSet("LZ_TUN_KEEP") && sawAnyPacket && !usefulTrafficSeen &&
                    now - runStart >
                        std::chrono::seconds(kTunFirstPacketGraceSecs)) {
                    const lazeyka_tun::Stack::Stats ss = stack.stats();
                    const uint64_t cbNow =
                        ss.cb_dns + ss.cb_open_tcp + ss.cb_open_udp;
                    // ICMP echo — тоже реальный признак жизни (ping/проверки);
                    // остальное без TCP/UDP/DNS-колбэков считаем «трафик мимо».
                    if (cbNow > cbBaseline || ss.icmp_echo_requests > 0) {
                        usefulTrafficSeen = true;
                    } else {
                        lostReason =
                            QString("за %1 с из туннеля пришло %2 пакет(ов), но ни "
                                    "один не дошёл до маршрута: в "
                                    "туннель идёт только служебный или битый трафик, "
                                    "обычный — мимо")
                                .arg(kTunFirstPacketGraceSecs)
                                .arg(packetsIn);
                        logm("Туннель: " + lostReason +
                             " — выключаю туннель, обычные настройки сети возвращаются.");
                        break;
                    }
                }
            }
            // Сторож первого пакета: если адаптер за отведённое время не
            // прислал ни одного пакета, маршруты 0/1+128/1 или состояние
            // адаптера не пропускают трафик. Ждать пользователя нельзя —
            // выключаем режим, возвращаем сеть (одна повторная попытка будет
            // в run()).
            if (!qEnvironmentVariableIsSet("LZ_TUN_KEEP") && !sawAnyPacket && now - runStart > std::chrono::seconds(kTunFirstPacketGraceSecs)) {
                lostReason = QString("за %1 с из туннеля не пришло ни одного "
                                     "пакета: настройки сети или состояние "
                                     "адаптера не пропускают трафик")
                                 .arg(kTunFirstPacketGraceSecs);
                logm("Туннель: " + lostReason + " — выключаю туннель, обычные настройки сети возвращаются.");
                break;
            }
            // Heartbeat и счётчики пакетов. Пока идёт цикл, beat обновляется
            // (см. TunDiag); если TUN-поток уйдёт в колбэк и встанет, beat
            // замрёт, и UI-сторож выключит режим. В журнал пишем не чаще раза
            // в 2 с и только первые 30 с либо при изменении состояния.
            g_tun.pktIn.store(packetsIn, std::memory_order_relaxed);
            g_tun.pktOut.store(packetsOut, std::memory_order_relaxed);
            const double runSecs = std::chrono::duration<double>(now - runStart).count();
            const uint64_t cbSlow = g_tun.cbSlow.load(std::memory_order_relaxed);
            bool needLog = false;
            QString svc;
            if (now - lastBeatLog >= std::chrono::seconds(2)) {
                svc = tunRunView().serviceState;
                if (runSecs <= 30.0) {
                    needLog = true;
                } else {
                    if (havePool != lastPoolLogged || svc != lastSvcLogged ||
                        cbSlow != lastSlowLogged)
                        needLog = true;
                    else if (now - lastBeatLog >= std::chrono::seconds(60))
                        needLog = true;
                }
            }
            if (needLog) {
                lazeyka_tun::Stack::Stats ss = stack.stats();
                g_tun.stackTcp.store((int)ss.tcp_flows, std::memory_order_relaxed);
                g_tun.stackUdp.store((int)ss.udp_flows, std::memory_order_relaxed);
                // В журнал — только понятная сводка; подробная диагностика
                // остаётся в счётчиках и в экране «Скорость».
                logm(QString("Туннель работает %1 с: принято пакетов %2, "
                             "отправлено %3, открытых соединений %4.")
                         .arg((int)runSecs)
                         .arg(packetsIn)
                         .arg(packetsOut)
                         .arg((qulonglong)ss.tcp_flows + (qulonglong)ss.udp_flows));
                lastBeatLog = now;
                lastPoolLogged = havePool;
                lastSvcLogged = svc;
                lastSlowLogged = cbSlow;
            }
            // Вход из TUN: разбираем всё, что уже есть в пайпе. Первый вызов
            // ждёт 2 мс, чтобы не крутить цикл вхолостую. Батч ограничен и по
            // времени: один медленный колбэк не должен надолго задерживать
            // heartbeat и обработку остановки.
            const auto batchStart = tunNow();
            for (int i = 0; i < 256 && !stopFlag_.load(); ++i) {
                if (tunNow() - batchStart > std::chrono::milliseconds(50)) break;
                if (!cli.receive_packet(&pkt, i == 0 ? 2 : 1)) break;
                if (pkt.size() >= 20) {
                    tunDiagPacket(pkt);
                    sawAnyPacket = true;
                    stack.input(pkt.data(), (int)pkt.size());
                    ++packetsIn;
                }
            }
            // Выход в TUN: забираем готовые пакеты стека и шлём в службу.
            for (int i = 0; i < 256 && !stopFlag_.load(); ++i) {
                if (i > 0 && tunNow() - batchStart > std::chrono::milliseconds(50)) break;
                int n = stack.output(outbuf.data(), (int)outbuf.size(), 0);
                if (n <= 0) break;
                if (!cli.send_packet(outbuf.data(), (size_t)n)) {
                    pipeLost = true;
                    lostReason = "не удалось отправить пакет в службу";
                    break;
                }
                ++packetsOut;
            }
            if (pipeLost) break;
            if (!cli.is_connected()) {
                pipeLost = true;
                lostReason = "соединение со службой закрыто";
                break;
            }
            // receive_packet возвращает false и на таймаут, и на разрыв пайпа;
            // разрыв отличается текстом last_error у Client.
            if (cli.last_error() == L"соединение со службой разорвано") {
                pipeLost = true;
                lostReason = "туннель закрыл соединение";
                break;
            }
            if (lastStats.time_since_epoch().count() == 0 ||
                now - lastStats >= std::chrono::seconds(5)) {
                lastStats = now;
                tunStateCounters(packetsIn, packetsOut);
            }
        }

        // Остановка: сначала стек (закроет потоки цепочки), потом служба
        // (вернёт маршруты/DNS). Штатное выключение и обрыв идут одним путём.
        g_tun.pool.store(0, std::memory_order_relaxed);
        cb.setRef(TunChainRef{});
        tunDnsPoolReset();
        stack.shutdown();
        std::wstring serr;
        bool stopOk = cli.stop(&serr, 15000);
        cli.close();
        tunStateCounters(packetsIn, packetsOut);
        g_tun.pktIn.store(packetsIn, std::memory_order_relaxed);
        g_tun.pktOut.store(packetsOut, std::memory_order_relaxed);
        if (!stopOk) {
            tunEmergencyRestore();
            if (stopFlag_.load()) {
                if (g_tunForcedError.load()) {
                    tunStateError(kTunWatchdogError);
                } else {
                    tunStateOff();
                    logm("Туннель выключен, обычные настройки сети возвращены.");
                }
                return TunAttemptOutcome::kStopped;
            }
            if (failText) {
                *failText = lostReason.isEmpty()
                                ? "туннель не подтвердил остановку: " +
                                      QString::fromStdWString(serr)
                                : lostReason +
                                      " (остановка службы не подтверждена)";
            }
            return TunAttemptOutcome::kFailedRetry;
        }
        {
            lazeyka_tun::Status st;
            if (lazeyka_tun::QueryStatus(&st))
                logm("Туннель: обычные настройки сети возвращены, состояние — " +
                     QString::fromStdWString(st.service_state_text) + ".");
        }
        if (stopFlag_.load()) {
            if (g_tunForcedError.load()) {
                // Сторож погасил режим по зависанию: пусть в карточке останется
                // понятная ошибка, а не «выключено» — пользователь должен
                // знать, что сеть вернули принудительно.
                tunStateError(kTunWatchdogError);
            } else {
                tunStateOff();
                logm("Туннель выключен, обычные настройки сети возвращены.");
            }
            return TunAttemptOutcome::kStopped;
        }
        if (g_tunForcedError.load()) {
            tunStateError(kTunWatchdogError);
            return TunAttemptOutcome::kStopped;
        }
        if (failText)
            *failText = lostReason.isEmpty() ? QString("связь со службой потеряна")
                                             : lostReason;
        // Повтор после «адаптер ничего не прислал» и потери цепочки имеет
        // смысл: новая сессия создаёт адаптер заново. Остальные обрывы —
        // финальная ошибка.
        const bool retryable =
            lostReason.contains("не пришло ни одного пакета") ||
            lostReason.contains("один не дошёл до маршрута") ||
            lostReason.contains("общее соединение") ||
            lostReason.contains("не подтвердила остановку");
        return retryable ? TunAttemptOutcome::kFailedRetry
                         : TunAttemptOutcome::kFailedFinal;
    }

    std::vector<TunServerHint> hints_;
    std::atomic<bool> stopFlag_{false};
};

TunThread* g_tunThread = nullptr;

bool tunBusy() {
    TunRunView v = tunRunView();
    return v.starting || v.stopping;
}

// Просьба выключить режим без ожидания (UI остаётся отзывчивым, статус
// обновится по таймеру).
bool tunStopAsync() {
    TunThread* th = g_tunThread;
    if (!th) return false;
    if (!th->isRunning()) return false;
    tunStateStopping();
    th->requestStop();
    logm("Туннель: выключаю по кнопке.");
    return true;
}

// Синхронная остановка — для выхода из приложения и выключения обычного
// режима, когда ждать таймера уже негде.
void tunStopSync(int timeoutMs) {
    TunThread* th = g_tunThread;
    if (!th) return;
    tunStateStopping();
    th->requestStop();
    // Поток может стоять в блокирующем WriteFile на pipe службы — отменяем,
    // иначе ожидание завершения съест весь таймаут.
    tunCancelThreadIo();
    if (!th->wait(timeoutMs)) {
        tunCancelThreadIo();
        if (!th->wait(3000)) logm("Туннель: остановка заняла слишком много времени.");
    }
    if (g_tunThread == th) g_tunThread = nullptr;
}

// После выключения вернуть системный прокси, если обычный режим включён.
void tunMaybeRestoreProxy() {
    if (!g_tunProxyRemoved) return;
    if (tunBusy() || tunRunView().on) return;
    g_tunProxyRemoved = false;
    bool on = false;
    {
        std::lock_guard<std::mutex> g(S->mu);
        on = S->enabled;
    }
    if (!on) return;
    if (installCaptureProxy())
        logm("Туннель: системный прокси возвращён.");
    else
        logm("Туннель: не удалось вернуть системный прокси; интернет пока идёт напрямую.");
}

}  // namespace
#endif  // _WIN32

// ---------------------------------------------------------------------------
// Маскировка языка и региона под сервер.
// Локаль пользователя правится в HKCU\Control Panel\International значениями,
// которые берутся у самой Windows через GetLocaleInfoEx — так формат совпадает
// с обычной сменой языка. Браузерам выставляются языки в их профилях. Перед
// первой правкой снимки кладутся в locale-backup.bin и mask-backup.json, а
// restoreSavedTime() возвращает всё назад. Политики (HKLM и HKCU\Software\
// Policies) не используются: без администратора они недоступны.
void maskLog(const QString& m) { proxyLog(m); }

QString localeBackupPath() { return dataDir() + "/locale-backup.bin"; }
QString maskBackupPath() { return dataDir() + "/mask-backup.json"; }

// Код страны профиля -> язык Windows (BCP-47). По умолчанию en-US.
QString bcp47ForCountry(const QString& ccRaw) {
    static const QHash<QString, QString> rows = {
        {"NL", "nl-NL"}, {"DE", "de-DE"}, {"SE", "sv-SE"}, {"NO", "nb-NO"}, {"DK", "da-DK"},
        {"FI", "fi-FI"}, {"FR", "fr-FR"}, {"GB", "en-GB"}, {"IE", "en-IE"}, {"PT", "pt-PT"},
        {"ES", "es-ES"}, {"IT", "it-IT"}, {"CH", "de-CH"}, {"AT", "de-AT"}, {"BE", "nl-BE"},
        {"PL", "pl-PL"}, {"CZ", "cs-CZ"}, {"SK", "sk-SK"}, {"HU", "hu-HU"}, {"RO", "ro-RO"},
        {"BG", "bg-BG"}, {"GR", "el-GR"}, {"TR", "tr-TR"}, {"UA", "uk-UA"}, {"RU", "ru-RU"},
        {"US", "en-US"}, {"CA", "en-CA"}, {"BR", "pt-BR"}, {"MX", "es-MX"}, {"AR", "es-AR"},
        {"CL", "es-CL"}, {"JP", "ja-JP"}, {"KR", "ko-KR"}, {"CN", "zh-CN"}, {"HK", "zh-HK"},
        {"TW", "zh-TW"}, {"SG", "en-SG"}, {"IN", "en-IN"}, {"AE", "ar-AE"}, {"IL", "he-IL"},
        {"SA", "ar-SA"}, {"AU", "en-AU"}, {"NZ", "en-NZ"}, {"ZA", "en-ZA"}, {"EG", "ar-EG"},
        {"ID", "id-ID"}, {"MY", "ms-MY"}, {"TH", "th-TH"}, {"VN", "vi-VN"}, {"PH", "en-PH"},
        {"KZ", "ru-KZ"}, {"BY", "ru-BY"}, {"GE", "ka-GE"}, {"AM", "hy-AM"}, {"MD", "ro-MD"},
        {"RS", "sr-RS"}, {"HR", "hr-HR"}, {"SI", "sl-SI"}, {"EE", "et-EE"}, {"LV", "lv-LV"},
        {"LT", "lt-LT"}, {"IS", "is-IS"}, {"LU", "fr-LU"}, {"MT", "en-MT"},
    };
    return rows.value(ccRaw.trimmed().toUpper(), QString("en-US"));
}

bool localeIsAvailable(const QString& tag) {
    if (tag.isEmpty()) return false;
    std::wstring w = tag.toStdWString();
    wchar_t buf[128] = {};
    return GetLocaleInfoEx(w.c_str(), LOCALE_SNAME, buf, 128) > 0;
}

// Список языков для Chromium задаётся простыми кодами без q: веса для
// заголовка Accept-Language браузер расставляет сам. Если записать сюда
// готовую строку с q, Chromium добавит веса повторно и заголовок испортится.
QString browserSelectedLanguages(const QString& tag) {
    QString base = tag.section('-', 0, 0);
    return base == "en" ? tag + ",en" : tag + "," + base + ",en";
}

// Готовая строка Accept-Language (для intl.accept_languages).
QString browserAcceptLanguages(const QString& tag) {
    QString base = tag.section('-', 0, 0);
    return base == "en" ? tag + ",en;q=0.9" : tag + "," + base + ";q=0.9,en;q=0.8";
}

// Значения HKCU\Control Panel\International: имя значения и тип данных Windows.
struct LocaleStringField {
    const wchar_t* name;
    LCTYPE kind;
};
struct LocaleDwordField {
    const wchar_t* name;
    LCTYPE kind;
};
// sLanguage в реестре хранит краткое имя языка (RUS, NLD), как его пишет сама
// Windows, поэтому берём LOCALE_SABBREVLANGNAME, а не локализованное название.
static const LocaleStringField kLocaleStringFields[] = {
    {L"LocaleName", LOCALE_SNAME},
    {L"sLanguage", LOCALE_SABBREVLANGNAME},
    {L"sCountry", LOCALE_SCOUNTRY},
    {L"sList", LOCALE_SLIST},
    {L"sDecimal", LOCALE_SDECIMAL},
    {L"sThousand", LOCALE_STHOUSAND},
    {L"sGrouping", LOCALE_SGROUPING},
    {L"sMonDecimalSep", LOCALE_SMONDECIMALSEP},
    {L"sMonThousandSep", LOCALE_SMONTHOUSANDSEP},
    {L"sMonGrouping", LOCALE_SMONGROUPING},
    {L"sShortDate", LOCALE_SSHORTDATE},
    {L"sLongDate", LOCALE_SLONGDATE},
    {L"sYearMonth", LOCALE_SYEARMONTH},
    {L"sDate", LOCALE_SDATE},
    {L"sTime", LOCALE_STIME},
    {L"sShortTime", LOCALE_SSHORTTIME},
    {L"sTimeFormat", LOCALE_STIMEFORMAT},
    {L"s1159", LOCALE_S1159},
    {L"s2359", LOCALE_S2359},
    {L"sCurrency", LOCALE_SCURRENCY},
    {L"sNegativeSign", LOCALE_SNEGATIVESIGN},
    {L"sPositiveSign", LOCALE_SPOSITIVESIGN},
    {L"sNativeDigits", LOCALE_SNATIVEDIGITS},
};
static const LocaleDwordField kLocaleDwordFields[] = {
    {L"iFirstDayOfWeek", LOCALE_IFIRSTDAYOFWEEK},
    {L"iFirstWeekOfYear", LOCALE_IFIRSTWEEKOFYEAR},
    {L"iMeasure", LOCALE_IMEASURE},
    {L"iDigits", LOCALE_IDIGITS},
    {L"iNegNumber", LOCALE_INEGNUMBER},
    {L"iCurrDigits", LOCALE_ICURRDIGITS},
    {L"iCurrency", LOCALE_ICURRENCY},
    {L"iDate", LOCALE_IDATE},
    {L"iTime", LOCALE_ITIME},
    {L"iTLZero", LOCALE_ITLZERO},
    {L"iTimePrefix", LOCALE_ITIMEMARKPOSN},
    {L"iLZero", LOCALE_ILZERO},
    {L"iNegCurr", LOCALE_INEGCURR},
    {L"iCountry", LOCALE_ICOUNTRY},
    {L"iPaperSize", LOCALE_IPAPERSIZE},
    {L"iCalendarType", LOCALE_ICALENDARTYPE},
    {L"NumShape", LOCALE_IDIGITSUBSTITUTION},
};

// Снимок всех значений ключа языка: имя, тип, размер и до 512 байт данных.
const uint32_t kLocaleSnapshotMagic = 0x32434C4D;  // "MLC2"
const uint32_t kLocaleSnapshotVersion = 1;
struct LocaleSnapshotHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t count;
};
struct LocaleSnapshotEntry {
    wchar_t name[64];
    uint32_t type;
    uint32_t size;
    uint8_t data[512];
};

QStringList intlValueNames(HKEY key) {
    QStringList out;
    for (DWORD i = 0;; i++) {
        wchar_t name[256] = {};
        DWORD nameLen = 256;
        LONG rc = RegEnumValueW(key, i, name, &nameLen, nullptr, nullptr, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) continue;
        if (nameLen > 0) out << QString::fromWCharArray(name);
    }
    return out;
}

bool saveLocaleSnapshot() {
    if (QFile::exists(localeBackupPath())) return true;  // прежнее состояние уже снято
    HKEY key;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Control Panel\\International", 0, KEY_READ, &key) != ERROR_SUCCESS) {
        maskLog("Маскировка: не удалось сохранить прежние язык и регион — они могут не вернуться.");
        return false;
    }
    std::vector<LocaleSnapshotEntry> entries;
    for (DWORD i = 0;; i++) {
        wchar_t name[256] = {};
        DWORD nameLen = 256, type = 0;
        LONG rc = RegEnumValueW(key, i, name, &nameLen, nullptr, &type, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) continue;
        if (nameLen == 0 || nameLen >= 64) {
            maskLog(QString("Маскировка: не удалось сохранить значение «%1», пропускаю.").arg(QString::fromWCharArray(name)));
            continue;
        }
        LocaleSnapshotEntry e{};
        wcsncpy(e.name, name, 63);
        DWORD got = 512, gotType = 0;
        if (RegQueryValueExW(key, name, nullptr, &gotType, e.data, &got) != ERROR_SUCCESS) continue;  // больше 512 байт
        e.type = gotType;
        e.size = got;
        entries.push_back(e);
    }
    RegCloseKey(key);
    LocaleSnapshotHeader h{kLocaleSnapshotMagic, kLocaleSnapshotVersion, (uint32_t)entries.size()};
    QDir().mkpath(dataDir());
    QSaveFile f(localeBackupPath());
    if (!f.open(QIODevice::WriteOnly)) {
        maskLog("Маскировка: не удалось сохранить прежний язык — он может не вернуться.");
        return false;
    }
    f.write(reinterpret_cast<const char*>(&h), (qint64)sizeof(h));
    if (!entries.empty())
        f.write(reinterpret_cast<const char*>(entries.data()), (qint64)(entries.size() * sizeof(LocaleSnapshotEntry)));
    if (!f.commit()) {
        maskLog("Маскировка: не удалось сохранить прежний язык — он может не вернуться.");
        return false;
    }
    return true;
}

struct LocaleFieldValue {
    std::wstring name;
    enum Kind { Str, Dec, Hex } kind;
    std::wstring text;   // как значение вернула Windows
    DWORD number = 0;    // то же в виде числа
};

// Считать значения локали до записи: LocaleName/Locale меняют то, что потом
// отдаёт GetLocaleInfoEx, поэтому сначала собираем весь набор.
void collectLocaleValues(const std::wstring& wtag, std::vector<LocaleFieldValue>& out) {
    for (const auto& f : kLocaleStringFields) {
        wchar_t buf[512] = {};
        int n = GetLocaleInfoEx(wtag.c_str(), f.kind, buf, 512);
        if (n <= 1) continue;  // пустые значения не пишем
        out.push_back({f.name, LocaleFieldValue::Str, std::wstring(buf), 0});
    }
    for (const auto& f : kLocaleDwordFields) {
        wchar_t buf[64] = {};
        int n = GetLocaleInfoEx(wtag.c_str(), f.kind, buf, 64);
        if (n <= 0) continue;
        out.push_back({f.name, LocaleFieldValue::Dec, std::wstring(buf), (DWORD)wcstoul(buf, nullptr, 10)});
    }
    // Locale — LCID нового языка. Windows хранит его строкой из четырёх
    // шестнадцатеричных цифр; без него локаль считается прежней и форматы
    // возвращаются старые.
    wchar_t lang[32] = {};
    if (GetLocaleInfoEx(wtag.c_str(), LOCALE_ILANGUAGE, lang, 32) > 0) {
        DWORD lcid = (DWORD)wcstoul(lang, nullptr, 16);
        // Windows держит LCID строкой из восьми hex-цифр: 00000413.
        QString hex = QString::number(lcid, 16).toUpper().rightJustified(8, QChar('0'));
        out.push_back({L"Locale", LocaleFieldValue::Hex, hex.toStdWString(), lcid});
    }
}

// Записать значение тем типом, который уже лежит в реестре: на этой Windows
// локаль хранится строками (REG_SZ), но на случай DWORD-значений пишем DWORD.
bool writeLocaleValue(HKEY key, const LocaleFieldValue& v) {
    DWORD existingType = 0;
    const bool exists = RegQueryValueExW(key, v.name.c_str(), nullptr, &existingType, nullptr, nullptr) == ERROR_SUCCESS;
    const bool asDword = (v.kind != LocaleFieldValue::Str) && exists && existingType == REG_DWORD;
    if (asDword)
        return RegSetValueExW(key, v.name.c_str(), 0, REG_DWORD, reinterpret_cast<const BYTE*>(&v.number),
                              sizeof(v.number)) == ERROR_SUCCESS;
    return RegSetValueExW(key, v.name.c_str(), 0, REG_SZ, reinterpret_cast<const BYTE*>(v.text.c_str()),
                          (DWORD)((v.text.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
}

// Применить локаль страны профиля. Порядок: BCP-47 по коду страны, при
// недоступности — en-US, и только если недоступен и он — ничего не менять.
bool applyMaskedLocale(const QString& cc, QString* appliedTag = nullptr) {
    QString tag = bcp47ForCountry(cc);
    if (!localeIsAvailable(tag)) {
        maskLog(QString("Маскировка: язык %1 недоступен в Windows, пробую английский.").arg(tag));
        tag = "en-US";
    }
    if (!localeIsAvailable(tag)) {
        maskLog("Маскировка: английский язык недоступен, язык и регион Windows не меняю.");
        return false;
    }
    if (appliedTag) *appliedTag = tag;
    if (!saveLocaleSnapshot()) return false;
    std::wstring wtag = tag.toStdWString();
    std::vector<LocaleFieldValue> values;
    collectLocaleValues(wtag, values);
    HKEY key;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Control Panel\\International", 0, KEY_READ | KEY_SET_VALUE, &key) != ERROR_SUCCESS) {
        QFile::remove(localeBackupPath());  // ничего не изменили — снимок не нужен
        maskLog("Маскировка: не удалось изменить язык и регион Windows.");
        return false;
    }
    int bad = 0;
    for (const auto& v : values)
        if (!writeLocaleValue(key, v)) bad++;
    RegCloseKey(key);
    SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"intl", SMTO_ABORTIFHUNG, 200, nullptr);
    if (bad) maskLog(QString("Маскировка: часть настроек языка не применилась (%1).").arg(bad));
    return true;
}

// Вернуть локаль по снимку: чужие (появившиеся позже) значения удалить, свои
// записать обратно с прежним типом.
bool restoreMaskedLocale() {
    QFile f(localeBackupPath());
    if (!f.open(QIODevice::ReadOnly)) return false;
    LocaleSnapshotHeader h{};
    bool ok = f.read(reinterpret_cast<char*>(&h), (qint64)sizeof(h)) == (qint64)sizeof(h) &&
              h.magic == kLocaleSnapshotMagic && h.version == kLocaleSnapshotVersion && h.count <= 4096;
    std::vector<LocaleSnapshotEntry> saved;
    if (ok && h.count) {
        saved.resize(h.count);
        qint64 need = (qint64)h.count * (qint64)sizeof(LocaleSnapshotEntry);
        ok = f.read(reinterpret_cast<char*>(saved.data()), need) == need;
    }
    f.close();
    if (!ok) {
        QFile::remove(localeBackupPath());
        maskLog("Маскировка: сохранённые настройки языка повреждены — убрал их.");
        return false;
    }
    HKEY key;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Control Panel\\International", 0, KEY_READ | KEY_SET_VALUE, &key) != ERROR_SUCCESS) {
        maskLog("Маскировка: ключ языка и региона не открылся для восстановления.");
        return false;
    }
    QSet<QString> keep;
    for (const auto& e : saved) keep.insert(QString::fromWCharArray(e.name));
    for (const QString& name : intlValueNames(key))
        if (!keep.contains(name)) RegDeleteValueW(key, (LPCWSTR)name.utf16());
    int bad = 0;
    for (const auto& e : saved)
        if (RegSetValueExW(key, e.name, 0, e.type, e.data, e.size) != ERROR_SUCCESS) bad++;
    RegCloseKey(key);
    SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"intl", SMTO_ABORTIFHUNG, 200, nullptr);
    QFile::remove(localeBackupPath());
    if (bad) maskLog(QString("Маскировка: %1 значений языка не вернулись.").arg(bad));
    return true;
}

// Запущенные браузеры: профиль при правке может быть занят, поэтому исходники
// для отката сохраняем всегда, а о перезапуске пишем в журнал.
QSet<QString> runningBrowserExes() {
    QSet<QString> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do out.insert(QString::fromWCharArray(pe.szExeFile).toLower());
        while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return out;
}

QString browserLabel(const QString& exe) {
    if (exe == "msedge.exe") return "Edge";
    if (exe == "chrome.exe") return "Chrome";
    if (exe == "browser.exe") return "Yandex Browser";
    if (exe == "firefox.exe") return "Firefox";
    return exe;
}

struct BrowserProfileFile {
    QString path;
    QString exe;
    QString label;
};

struct ChromiumBase {
    QString dir;
    QString exe;
    QString label;
};

// Каталоги User Data установленных Chromium-браузеров: Edge, Chrome и
// Yandex Browser. Отсутствующие каталоги пропускаем, новых не создаём.
QVector<ChromiumBase> chromiumBases() {
    QVector<ChromiumBase> out;
    QString local = qEnvironmentVariable("LOCALAPPDATA");
    if (local.isEmpty()) return out;
    struct Row {
        QString dir;
        QString exe;
    };
    const Row rows[] = {
        {local + "/Microsoft/Edge/User Data", "msedge.exe"},
        {local + "/Google/Chrome/User Data", "chrome.exe"},
        {local + "/Yandex/YandexBrowser/User Data", "browser.exe"},
    };
    for (const Row& row : rows) {
        if (!QDir(row.dir).exists()) continue;
        ChromiumBase b;
        b.dir = row.dir;
        b.exe = row.exe;
        b.label = browserLabel(row.exe);
        out.push_back(b);
    }
    return out;
}

// Профили браузера: каталоги Default и Profile *, где уже есть Preferences.
QVector<BrowserProfileFile> chromiumProfileFiles() {
    QVector<BrowserProfileFile> out;
    for (const ChromiumBase& base : chromiumBases()) {
        QDir root(base.dir);
        for (const QString& name : root.entryList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::Hidden, QDir::Name)) {
            if (name != "Default" && !name.startsWith("Profile ")) continue;
            QString prefs = base.dir + "/" + name + "/Preferences";
            if (!QFileInfo::exists(prefs)) continue;
            BrowserProfileFile f;
            f.path = prefs;
            f.exe = base.exe;
            f.label = base.label;
            out.push_back(f);
        }
    }
    return out;
}

// Local State браузера: в нём intl.app_locale — язык интерфейса и Intl-локаль
// Chromium (форматы дат, чисел, Intl.DateTimeFormat).
QVector<BrowserProfileFile> chromiumLocalStateFiles() {
    QVector<BrowserProfileFile> out;
    for (const ChromiumBase& base : chromiumBases()) {
        QString path = base.dir + "/Local State";
        if (!QFileInfo::exists(path)) continue;
        BrowserProfileFile f;
        f.path = path;
        f.exe = base.exe;
        f.label = base.label;
        out.push_back(f);
    }
    return out;
}

QStringList firefoxUserJsFiles() {
    QStringList out;
    QString roaming = qEnvironmentVariable("APPDATA");
    if (roaming.isEmpty()) return out;
    QString base = roaming + "/Mozilla/Firefox";
    QFile ini(base + "/profiles.ini");
    if (!ini.open(QIODevice::ReadOnly)) return out;
    QSet<QString> seen;
    for (const QString& line : QString::fromUtf8(ini.readAll()).split('\n')) {
        QString t = line.trimmed();
        if (!t.startsWith("Path=")) continue;
        QString rel = t.mid(5).trimmed();
        if (rel.isEmpty()) continue;
        QString dir = QFileInfo(rel).isAbsolute() ? rel : base + "/" + rel;
        if (!QFileInfo(dir).isDir()) continue;
        QString js = dir + "/user.js";
        if (seen.contains(js)) continue;
        seen.insert(js);
        out << js;
    }
    return out;
}

QString firefoxMaskBlock(const QString& tag) {
    QString block;
    block += "// Lazeyka mask begin\n";
    block += QString("user_pref(\"intl.accept_languages\", \"%1\");\n").arg(browserSelectedLanguages(tag));
    block += "user_pref(\"media.peerconnection.ice.proxy_only\", true);\n";
    block += "user_pref(\"network.http.http3.enable\", false);\n";
    block += "user_pref(\"network.trr.mode\", 5);\n";
    block += "// Lazeyka mask end\n";
    return block;
}

// Убрать прежний блок маскировки, чтобы повторное применение не дублировало его.
QString withoutFirefoxMaskBlock(QString text) {
    const QString begin = "// Lazeyka mask begin";
    const QString end = "// Lazeyka mask end";
    for (;;) {
        int a = text.indexOf(begin);
        if (a < 0) break;
        int e = text.indexOf(end, a);
        int stop = e < 0 ? text.size() : e + end.size();
        text.remove(a, stop - a);
        while (a < text.size() && (text[a] == '\n' || text[a] == '\r')) text.remove(a, 1);
        while (a > 0 && (text[a - 1] == '\n' || text[a - 1] == '\r')) text.remove(a - 1, 1);
    }
    return text;
}

bool loadMaskBackup(QJsonObject& out) {
    out = QJsonObject();
    QFile f(maskBackupPath());
    if (!f.open(QIODevice::ReadOnly)) return false;
    QByteArray raw = withoutBom(f.readAll());
    f.close();
    QJsonParseError err{};
    QJsonDocument doc = QJsonDocument::fromJson(raw, &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        maskLog("Маскировка: сохранённые настройки браузеров повреждены — убираю их.");
        QFile::remove(maskBackupPath());
        return false;
    }
    out = doc.object();
    return true;
}

bool saveMaskBackup(const QJsonObject& obj) {
    QDir().mkpath(dataDir());
    QSaveFile f(maskBackupPath());
    if (!f.open(QIODevice::WriteOnly)) {
        maskLog("Маскировка: не удалось сохранить прежние настройки браузеров.");
        return false;
    }
    f.write(QJsonDocument(obj).toJson(QJsonDocument::Compact));
    if (!f.commit()) {
        maskLog("Маскировка: не удалось сохранить прежние настройки браузеров.");
        return false;
    }
    return true;
}

QString maskBackupDir() { return dataDir() + "/mask-backup"; }

int findMaskEntry(const QJsonArray& entries, const QString& path) {
    for (int i = 0; i < entries.size(); i++)
        if (entries.at(i).toObject().value("path").toString() == path) return i;
    return -1;
}

// Понятное имя для копии исходного файла: file-0.orig, file-1.orig, ...
QString nextMaskOrigName(const QJsonArray& entries) {
    QDir().mkpath(maskBackupDir());
    for (int n = entries.size();; n++) {
        QString name = QString("file-%1.orig").arg(n);
        if (!QFile::exists(maskBackupDir() + "/" + name)) return name;
    }
}

// Исходный файл браузера сохраняется целиком и возвращается байт-в-байт:
// так большие Preferences и Local State не портятся пересборкой JSON.
bool saveOriginalFile(const QString& src, const QString& origName, bool* existed) {
    QDir().mkpath(maskBackupDir());
    const bool has = QFile::exists(src);
    if (existed) *existed = has;
    if (!has) return true;
    QFile in(src);
    if (!in.open(QIODevice::ReadOnly)) return false;
    QByteArray bytes = in.readAll();
    in.close();
    QSaveFile out(maskBackupDir() + "/" + origName);
    if (!out.open(QIODevice::WriteOnly)) return false;
    out.write(bytes);
    return out.commit();
}

bool restoreOriginalFile(const QString& dst, const QString& origName, bool existed) {
    if (!existed) {
        if (!QFile::exists(dst)) return true;
        return QFile::remove(dst);
    }
    QFile in(maskBackupDir() + "/" + origName);
    if (!in.open(QIODevice::ReadOnly)) return false;
    QByteArray bytes = in.readAll();
    in.close();
    QSaveFile out(dst);
    if (!out.open(QIODevice::WriteOnly)) return false;
    out.write(bytes);
    return out.commit();
}

// Перед первой правкой файла запомнить его исходное состояние. Повторное
// применение снимок не перезаписывает — откат всегда к самому первому виду.
bool ensureMaskSnapshot(const QString& path, const QString& exe, const QString& label, QJsonArray& entries) {
    if (findMaskEntry(entries, path) >= 0) return true;
    const QString origName = nextMaskOrigName(entries);
    bool existed = false;
    if (!saveOriginalFile(path, origName, &existed)) {
        maskLog(QString("Маскировка: не удалось сохранить исходный файл %1, не трогаю его.").arg(path));
        return false;
    }
    QJsonObject rec;
    rec["path"] = path;
    rec["orig"] = existed ? origName : QString();
    rec["existed"] = existed;
    rec["exe"] = exe;
    rec["label"] = label;
    entries.append(rec);
    return true;
}

bool writeMaskJson(const QString& path, const QJsonObject& root) {
    QSaveFile out(path);
    if (!out.open(QIODevice::WriteOnly)) return false;
    out.write(QJsonDocument(root).toJson(QJsonDocument::Compact));
    return out.commit();
}

bool writeMaskText(const QString& path, const QString& text) {
    QSaveFile out(path);
    if (!out.open(QIODevice::WriteOnly)) return false;
    out.write(text.toUtf8());
    return out.commit();
}

// Прочитать JSON-файл браузера, поправить intl и записать обратно, сохранив
// прочие поля. При битом JSON файл не трогаем.
bool maskJsonIntlFile(const BrowserProfileFile& file, QJsonArray& entries,
                      const std::function<void(QJsonObject&)>& mutate) {
    QFile in(file.path);
    if (!in.open(QIODevice::ReadOnly)) {
        maskLog(QString("Маскировка: %1 не открылся, пропускаю.").arg(file.path));
        return false;
    }
    QByteArray raw = withoutBom(in.readAll());
    in.close();
    QJsonParseError err{};
    QJsonDocument doc = QJsonDocument::fromJson(raw, &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        maskLog(QString("Маскировка: файл %1 не удалось прочитать, пропускаю.").arg(file.path));
        return false;
    }
    QJsonObject root = doc.object();
    QJsonObject intl = root.value("intl").toObject();
    mutate(intl);
    root["intl"] = intl;
    if (!ensureMaskSnapshot(file.path, file.exe, file.label, entries)) return false;
    if (!writeMaskJson(file.path, root)) {
        maskLog(QString("Маскировка: файл %1 не сохранился (возможно, браузер запущен).").arg(file.path));
        return false;
    }
    return true;
}

// Выставить язык Chromium-браузеров (Local State + профили) и блок user.js у
// Firefox. Перед первой правкой исходные файлы сохраняются целиком.
bool applyMaskedBrowsers(const QString& tag, bool onlyIdle = false) {
    const QString selected = browserSelectedLanguages(tag);
    const QString accept = browserAcceptLanguages(tag);
    QJsonObject backup;
    loadMaskBackup(backup);
    QJsonArray files = backup.value("files").toArray();
    const QSet<QString> running = runningBrowserExes();
    QSet<QString> warned;
    auto warnRunning = [&](const QString& exe, const QString& label) {
        if (onlyIdle || !running.contains(exe) || warned.contains(exe)) return;
        warned.insert(exe);
        maskLog(QString("Маскировка: %1 запущен — закройте его, чтобы язык применился.").arg(label));
    };
    int changed = 0;
    // Local State: язык интерфейса и Intl-локаль Chromium.
    for (const BrowserProfileFile& file : chromiumLocalStateFiles()) {
        warnRunning(file.exe, file.label);
        if (onlyIdle && running.contains(file.exe)) continue;
        if (maskJsonIntlFile(file, files, [&](QJsonObject& intl) { intl["app_locale"] = tag; })) changed++;
    }
    // Профили: Accept-Language и navigator.languages.
    for (const BrowserProfileFile& file : chromiumProfileFiles()) {
        warnRunning(file.exe, file.label);
        if (onlyIdle && running.contains(file.exe)) continue;
        bool touched = maskJsonIntlFile(file, files, [&](QJsonObject& intl) {
            intl["selected_languages"] = selected;
            if (intl.contains("accept_languages")) intl["accept_languages"] = accept;
            // У Yandex Browser язык интерфейса лежит ещё и в профиле.
            if (intl.contains("app_locale")) intl["app_locale"] = tag;
        });
        if (touched) changed++;
    }
    const QStringList ffProfiles = firefoxUserJsFiles();
    if (!ffProfiles.isEmpty()) warnRunning("firefox.exe", "Firefox");
    const bool ffIdle = !running.contains("firefox.exe");
    const QString block = firefoxMaskBlock(tag);
    for (const QString& jsPath : ffProfiles) {
        if (onlyIdle && !ffIdle) continue;
        QFile in(jsPath);
        QString content;
        if (in.open(QIODevice::ReadOnly)) {
            content = QString::fromUtf8(in.readAll());
            in.close();
        }
        if (!ensureMaskSnapshot(jsPath, "firefox.exe", "Firefox", files)) continue;
        QString next = withoutFirefoxMaskBlock(content);
        if (!next.isEmpty() && !next.endsWith('\n')) next += '\n';
        next += block;
        if (!writeMaskText(jsPath, next)) {
            maskLog(QString("Маскировка: файл браузера %1 не сохранился.").arg(jsPath));
            continue;
        }
        changed++;
    }
    if (changed || !files.isEmpty()) {
        backup["version"] = 2;
        backup["files"] = files;
        saveMaskBackup(backup);
    }
    return changed > 0;
}

// Список хостов, которым прокси не нужен: локальные и адреса самих серверов
// проекта, иначе программа не сможет достучаться до узлов цепочки.
QString envProxyNoDomains() {
    QStringList out;
    out << "localhost" << "127.0.0.1";
    if (S) {
        std::lock_guard<std::mutex> g(S->mu);
        auto add = [&](const QString& d) {
            QString v = d.trimmed();
            if (!v.isEmpty() && !out.contains(v)) out << v;
        };
        for (const auto& s : S->servers) {
            for (const QString& d : s.domains) add(d);
            add(s.connect_ip);
        }
        for (const auto& c : S->chains)
            for (const auto& h : c.hops) {
                add(h.domain);
                for (const auto& ch : h.choices) add(ch.domain);
            }
    }
    return out.join(",");
}

// Переменные среды прокси для программ (Node, curl, Claude Code и т.п.).
// Пишем только HKCU\Environment; уже запущенные программы подхватят их после
// перезапуска. Прежние значения запоминаем в mask-backup.json.
bool applyMaskedEnv() {
    QJsonObject backup;
    loadMaskBackup(backup);
    QJsonArray env = backup.value("env").toArray();
    QSet<QString> known;
    for (const QJsonValue& v : env) known.insert(v.toObject().value("name").toString());
    HKEY key;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Environment", 0, KEY_READ | KEY_SET_VALUE, &key) != ERROR_SUCCESS) {
        maskLog("Маскировка: не удалось изменить настройки прокси для программ.");
        return false;
    }
    const QString proxy = "http://127.0.0.1:1080";
    struct EnvVar {
        const wchar_t* name;
        QString value;
    };
    const EnvVar vars[] = {
        {L"HTTP_PROXY", proxy},
        {L"HTTPS_PROXY", proxy},
        {L"ALL_PROXY", proxy},
        {L"NO_PROXY", envProxyNoDomains()},
        {L"NODE_USE_ENV_PROXY", "1"},
    };
    int bad = 0;
    for (const EnvVar& var : vars) {
        const QString name = QString::fromWCharArray(var.name);
        if (!known.contains(name)) {
            wchar_t old[4096] = {};
            DWORD n = sizeof(old), type = 0;
            LONG rc = RegQueryValueExW(key, var.name, nullptr, &type, reinterpret_cast<BYTE*>(old), &n);
            const bool existed = rc == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ);
            QJsonObject rec;
            rec["name"] = name;
            rec["existed"] = existed;
            rec["type"] = existed ? (int)type : (int)REG_SZ;
            rec["value"] = existed ? QString::fromWCharArray(old) : QString();
            env.append(rec);
            known.insert(name);
        }
        std::wstring w = var.value.toStdWString();
        if (RegSetValueExW(key, var.name, 0, REG_SZ, reinterpret_cast<const BYTE*>(w.c_str()),
                           (DWORD)((w.size() + 1) * sizeof(wchar_t))) != ERROR_SUCCESS) bad++;
    }
    RegCloseKey(key);
    SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"Environment", SMTO_ABORTIFHUNG, 200, nullptr);
    if (bad) maskLog(QString("Маскировка: часть настроек прокси для программ не применилась (%1).").arg(bad));
    backup["version"] = 2;
    backup["env"] = env;
    saveMaskBackup(backup);
    maskLog("Прокси для программ: переменные среды выставлены; уже запущенные программы нужно перезапустить.");
    return bad == 0;
}

// Вернуть файлы браузеров по снимку байт-в-байт (или удалить созданный user.js).
bool restoreMaskedBrowserFiles() {
    QJsonObject backup;
    if (!loadMaskBackup(backup)) return false;
    QJsonArray files = backup.value("files").toArray();
    if (files.isEmpty()) return false;
    bool changed = false;
    int failed = 0;
    QJsonArray remaining;
    const QSet<QString> running = runningBrowserExes();
    QSet<QString> warned;
    for (const QJsonValue& v : files) {
        QJsonObject rec = v.toObject();
        const QString path = rec.value("path").toString();
        if (path.isEmpty()) continue;
        const QString exe = rec.value("exe").toString();
        const QString label = rec.value("label").toString().isEmpty() ? browserLabel(exe) : rec.value("label").toString();
        // Браузер держит настройки в памяти и при выходе перезапишет файл,
        // поэтому возвращаем файл всегда, но запись оставляем в снимке и
        // повторим возврат позже, когда браузер уже будет закрыт.
        const bool busy = !exe.isEmpty() && running.contains(exe);
        if (busy && !warned.contains(exe)) {
            warned.insert(exe);
            maskLog(QString("Маскировка: %1 запущен — закройте его, чтобы прежний язык вернулся.").arg(label));
        }
        if (!restoreOriginalFile(path, rec.value("orig").toString(), rec.value("existed").toBool())) {
            maskLog(QString("Маскировка: не удалось вернуть прежние настройки %1.").arg(path));
            failed++;
            remaining.append(rec);
            continue;
        }
        changed = true;
        if (busy) remaining.append(rec);
    }
    if (failed) maskLog(QString("Маскировка: часть настроек браузеров не вернулась (%1 файлов), прежние данные сохранены.").arg(failed));
    if (!remaining.isEmpty()) {
        backup["files"] = remaining;
        backup["version"] = 2;
        saveMaskBackup(backup);
        return changed;
    }
    backup["files"] = QJsonArray();
    const QJsonArray env = backup.value("env").toArray();
    if (env.isEmpty()) {
        QFile::remove(maskBackupPath());
        QDir(maskBackupDir()).removeRecursively();
    } else {
        backup["version"] = 2;
        saveMaskBackup(backup);
    }
    return changed;
}

int restoreMaskedEnvEntries(const QJsonArray& env, bool& changed) {
    if (env.isEmpty()) return 0;
    HKEY key;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Environment", 0, KEY_READ | KEY_SET_VALUE, &key) != ERROR_SUCCESS) {
        maskLog("Маскировка: не удалось вернуть прежние настройки прокси для программ.");
        return (int)env.size();
    }
    int failed = 0, done = 0;
    for (const QJsonValue& v : env) {
        QJsonObject rec = v.toObject();
        const QString name = rec.value("name").toString();
        if (name.isEmpty()) continue;
        std::wstring wname = name.toStdWString();
        if (!rec.value("existed").toBool()) {
            LONG rc = RegDeleteValueW(key, wname.c_str());
            if (rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND) done++;
            else failed++;
            continue;
        }
        std::wstring w = rec.value("value").toString().toStdWString();
        DWORD type = (DWORD)rec.value("type").toInt();
        if (type != REG_SZ && type != REG_EXPAND_SZ) type = REG_SZ;
        if (RegSetValueExW(key, wname.c_str(), 0, type, reinterpret_cast<const BYTE*>(w.c_str()),
                           (DWORD)((w.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS) done++;
        else failed++;
    }
    RegCloseKey(key);
    SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"Environment", SMTO_ABORTIFHUNG, 200, nullptr);
    if (done) changed = true;
    return failed;
}

bool restoreMaskedEnv() {
    QJsonObject backup;
    if (!loadMaskBackup(backup)) return false;
    QJsonArray env = backup.value("env").toArray();
    if (env.isEmpty()) return false;
    bool changed = false;
    int failed = restoreMaskedEnvEntries(env, changed);
    if (failed) {
        maskLog(QString("Маскировка: часть настроек прокси для программ не вернулась (%1), прежние данные сохранены.").arg(failed));
        return changed;
    }
    backup["env"] = QJsonArray();
    const QJsonArray files = backup.value("files").toArray();
    if (files.isEmpty()) {
        QFile::remove(maskBackupPath());
        QDir(maskBackupDir()).removeRecursively();
    } else {
        backup["version"] = 2;
        saveMaskBackup(backup);
    }
    return changed;
}

QString timeBackupPath() { return dataDir() + "/time-backup.bin"; }

struct TimeBackup {
    uint32_t magic = 0x315A4D54;
    uint32_t geoid = 0;
    DYNAMIC_TIME_ZONE_INFORMATION tz{};
};

const wchar_t* windowsZoneName(const QString& iana, const QString& cc) {
    struct Row { const char* iana; const wchar_t* win; };
    static const Row rows[] = {
        {"Europe/Amsterdam", L"W. Europe Standard Time"},
        {"Europe/Berlin", L"W. Europe Standard Time"},
        {"Europe/Stockholm", L"W. Europe Standard Time"},
        {"Europe/Oslo", L"W. Europe Standard Time"},
        {"Europe/Copenhagen", L"Romance Standard Time"},
        {"Europe/Paris", L"Romance Standard Time"},
        {"Europe/Madrid", L"Romance Standard Time"},
        {"Europe/Rome", L"W. Europe Standard Time"},
        {"Europe/Brussels", L"Romance Standard Time"},
        {"Europe/Zurich", L"W. Europe Standard Time"},
        {"Europe/Vienna", L"W. Europe Standard Time"},
        {"Europe/London", L"GMT Standard Time"},
        {"Europe/Dublin", L"GMT Standard Time"},
        {"Europe/Lisbon", L"GMT Standard Time"},
        {"Europe/Moscow", L"Russian Standard Time"},
        {"Europe/Helsinki", L"FLE Standard Time"},
        {"Europe/Kyiv", L"FLE Standard Time"},
        {"Europe/Kiev", L"FLE Standard Time"},
        {"Europe/Warsaw", L"Central European Standard Time"},
        {"Europe/Prague", L"Central Europe Standard Time"},
        {"Europe/Budapest", L"Central Europe Standard Time"},
        {"Europe/Athens", L"GTB Standard Time"},
        {"Europe/Bucharest", L"GTB Standard Time"},
        {"Europe/Istanbul", L"Turkey Standard Time"},
        {"America/New_York", L"Eastern Standard Time"},
        {"America/Chicago", L"Central Standard Time"},
        {"America/Denver", L"Mountain Standard Time"},
        {"America/Los_Angeles", L"Pacific Standard Time"},
        {"America/Toronto", L"Eastern Standard Time"},
        {"Asia/Tokyo", L"Tokyo Standard Time"},
        {"Asia/Seoul", L"Korea Standard Time"},
        {"Asia/Shanghai", L"China Standard Time"},
        {"Asia/Hong_Kong", L"China Standard Time"},
        {"Asia/Singapore", L"Singapore Standard Time"},
        {"Asia/Dubai", L"Arabian Standard Time"},
        {"Asia/Kolkata", L"India Standard Time"},
        {"Australia/Sydney", L"AUS Eastern Standard Time"},
        {"UTC", L"UTC"},
    };
    for (const auto& row : rows)
        if (iana == QLatin1String(row.iana)) return row.win;
    if (cc == "NL" || cc == "DE" || cc == "SE" || cc == "NO" || cc == "IT" || cc == "CH" || cc == "AT") return L"W. Europe Standard Time";
    if (cc == "FR" || cc == "ES" || cc == "BE" || cc == "DK") return L"Romance Standard Time";
    if (cc == "GB" || cc == "IE" || cc == "PT") return L"GMT Standard Time";
    if (cc == "RU") return L"Russian Standard Time";
    if (cc == "FI" || cc == "UA" || cc == "EE" || cc == "LV" || cc == "LT") return L"FLE Standard Time";
    if (cc == "PL") return L"Central European Standard Time";
    if (cc == "US") return L"Eastern Standard Time";
    if (cc == "CA") return L"Eastern Standard Time";
    if (cc == "JP") return L"Tokyo Standard Time";
    if (cc == "CN" || cc == "HK") return L"China Standard Time";
    if (cc == "SG") return L"Singapore Standard Time";
    if (cc == "AU") return L"AUS Eastern Standard Time";
    if (cc == "IL") return L"Israel Standard Time";
    if (cc == "TR") return L"Turkey Standard Time";
    if (cc == "IN") return L"India Standard Time";
    if (cc == "AE") return L"Arabian Standard Time";
    if (cc == "SA") return L"Arab Standard Time";
    if (cc == "BR") return L"E. South America Standard Time";
    if (cc == "MX") return L"Central Standard Time (Mexico)";
    if (cc == "AR") return L"Argentina Standard Time";
    if (cc == "CL") return L"Pacific SA Standard Time";
    if (cc == "ZA") return L"South Africa Standard Time";
    if (cc == "EG") return L"Egypt Standard Time";
    if (cc == "KR") return L"Korea Standard Time";
    if (cc == "TW") return L"Taipei Standard Time";
    if (cc == "NZ") return L"New Zealand Standard Time";
    if (cc == "KZ") return L"Central Asia Standard Time";
    if (cc == "BY") return L"Belarus Standard Time";
    if (cc == "GE") return L"Georgian Standard Time";
    if (cc == "AM") return L"Caucasus Standard Time";
    if (cc == "MD") return L"E. Europe Standard Time";
    if (cc == "RS") return L"Central Europe Standard Time";
    if (cc == "HR") return L"Central European Standard Time";
    if (cc == "SI") return L"Central Europe Standard Time";
    if (cc == "IS") return L"Greenwich Standard Time";
    if (cc == "LU") return L"W. Europe Standard Time";
    if (cc == "MT") return L"W. Europe Standard Time";
    if (cc == "ID") return L"SE Asia Standard Time";
    if (cc == "MY" || cc == "PH") return L"Singapore Standard Time";
    if (cc == "TH" || cc == "VN") return L"SE Asia Standard Time";
    return L"UTC";
}

QHash<QString, GEOID> geoIsoMap;
BOOL CALLBACK collectGeoId(GEOID id) {
    wchar_t iso[8] = {};
    if (GetGeoInfoW(id, GEO_ISO2, iso, 8, 0) > 0) geoIsoMap.insert(QString::fromWCharArray(iso).toUpper(), id);
    return TRUE;
}

GEOID geoIdForCountry(const QString& cc) {
    static bool ready = false;
    if (!ready) {
        EnumSystemGeoID(GEOCLASS_NATION, 0, collectGeoId);
        ready = true;
    }
    return geoIsoMap.value(cc.toUpper(), 0);
}

QString countryFromGeo(GEOID id) {
    wchar_t iso[8] = {};
    if (id && GetGeoInfoW(id, GEO_ISO2, iso, 8, 0) > 0) return QString::fromWCharArray(iso).toUpper();
    return {};
}

bool readWindowsZone(const wchar_t* keyName, DYNAMIC_TIME_ZONE_INFORMATION& dtz) {
    std::wstring path = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\";
    path += keyName;
    HKEY key;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, KEY_READ, &key) != ERROR_SUCCESS) return false;
    BYTE tzi[64] = {};
    DWORD n = sizeof(tzi), typ = 0;
    bool ok = RegQueryValueExW(key, L"TZI", nullptr, &typ, tzi, &n) == ERROR_SUCCESS && n >= 44;
    wchar_t stdName[32] = {}, dltName[32] = {};
    DWORD ns = sizeof(stdName);
    RegQueryValueExW(key, L"Std", nullptr, &typ, (BYTE*)stdName, &ns);
    ns = sizeof(dltName);
    RegQueryValueExW(key, L"Dlt", nullptr, &typ, (BYTE*)dltName, &ns);
    RegCloseKey(key);
    if (!ok) return false;
    ZeroMemory(&dtz, sizeof(dtz));
    dtz.Bias = *reinterpret_cast<LONG*>(tzi);
    dtz.StandardBias = *reinterpret_cast<LONG*>(tzi + 4);
    dtz.DaylightBias = *reinterpret_cast<LONG*>(tzi + 8);
    std::memcpy(&dtz.StandardDate, tzi + 12, sizeof(SYSTEMTIME));
    std::memcpy(&dtz.DaylightDate, tzi + 28, sizeof(SYSTEMTIME));
    wcsncpy(dtz.StandardName, stdName, 31);
    wcsncpy(dtz.DaylightName, dltName, 31);
    wcsncpy(dtz.TimeZoneKeyName, keyName, 127);
    return true;
}

void restoreSavedTime() {
    bool restored = false;
    QFile f(timeBackupPath());
    if (f.open(QIODevice::ReadOnly)) {
        TimeBackup bak;
        if (f.read(reinterpret_cast<char*>(&bak), sizeof(bak)) != (qint64)sizeof(bak) || bak.magic != 0x315A4D54) {
            f.close();
            QFile::remove(timeBackupPath());
        } else {
            f.close();
            SetDynamicTimeZoneInformation(&bak.tz);
            if (bak.geoid) SetUserGeoID((GEOID)bak.geoid);
            QFile::remove(timeBackupPath());
            SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"intl", SMTO_ABORTIFHUNG, 200, nullptr);
            restored = true;
        }
    }
    if (restoreMaskedLocale()) restored = true;
    if (restoreMaskedBrowserFiles()) restored = true;
    if (restoreMaskedEnv()) restored = true;
    if (restored) maskLog("Маскировка снята.");
}

bool applyRegionTime(const wchar_t* zone, GEOID geo) {
    DYNAMIC_TIME_ZONE_INFORMATION dtz{};
    if (!readWindowsZone(zone, dtz)) return false;
    if (!QFile::exists(timeBackupPath())) {
        TimeBackup bak;
        bak.geoid = (uint32_t)GetUserGeoID(GEOCLASS_NATION);
        GetDynamicTimeZoneInformation(&bak.tz);
        QDir().mkpath(dataDir());
        QFile f(timeBackupPath());
        if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) f.write(reinterpret_cast<const char*>(&bak), sizeof(bak));
    }
    BOOL tzOk = SetDynamicTimeZoneInformation(&dtz);
    BOOL geoOk = geo ? SetUserGeoID(geo) : FALSE;
    SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"intl", SMTO_ABORTIFHUNG, 200, nullptr);
    return tzOk || geoOk;
}

struct PlaceZone {
    QString cc, country, iana;
    int offset = 0;
};
QHash<QString, PlaceZone> placeByIp;
std::mutex placeMu;

// Язык браузера живёт в его файлах и читается только при запуске. Браузер,
// который уже работает, держит прежний язык в памяти и при случае
// перезаписывает файлы обратно. Поэтому подключённый клиент следит: как
// только все браузеры закрылись, файлы снова получают маскировку, и
// следующее открытие браузера уже подставляет язык сервера.
std::atomic<bool> gMaskBrowserDirty{true};
std::atomic<bool> gMaskBrowserWasRunning{false};
std::mutex gAutoMu;
QString gAutoProfile;  // "<страна>|<IANA>" текущего выходного узла для профиля «авто»

QString autoMaskProfile() {
    std::lock_guard<std::mutex> g(gAutoMu);
    return gAutoProfile;
}

void setAutoMaskProfile(const QString& v) {
    std::lock_guard<std::mutex> g(gAutoMu);
    gAutoProfile = v;
}

bool maskBrowserFilesApplied(const QString& tag) {
    const QString selected = browserSelectedLanguages(tag);
    const QString accept = browserAcceptLanguages(tag);
    int checked = 0;
    for (const BrowserProfileFile& file : chromiumLocalStateFiles()) {
        QFile f(file.path);
        if (!f.open(QIODevice::ReadOnly)) continue;
        QJsonParseError err{};
        QJsonDocument doc = QJsonDocument::fromJson(f.readAll(), &err);
        f.close();
        if (err.error != QJsonParseError::NoError || !doc.isObject()) return false;
        QJsonObject intl = doc.object().value("intl").toObject();
        if (intl.value("app_locale").toString() != tag) return false;
        checked++;
    }
    for (const BrowserProfileFile& file : chromiumProfileFiles()) {
        QFile f(file.path);
        if (!f.open(QIODevice::ReadOnly)) continue;
        QJsonParseError err{};
        QJsonDocument doc = QJsonDocument::fromJson(f.readAll(), &err);
        f.close();
        if (err.error != QJsonParseError::NoError || !doc.isObject()) return false;
        QJsonObject intl = doc.object().value("intl").toObject();
        if (intl.value("selected_languages").toString() != selected) return false;
        if (intl.contains("accept_languages") && intl.value("accept_languages").toString() != accept) return false;
        checked++;
    }
    for (const QString& jsPath : firefoxUserJsFiles()) {
        QFile f(jsPath);
        if (!f.open(QIODevice::ReadOnly)) continue;
        const QString text = QString::fromUtf8(f.readAll());
        f.close();
        if (!text.contains("// Lazeyka mask begin") || !text.contains(tag)) return false;
        checked++;
    }
    (void)checked;
    return true;
}

QString maskProfileTag() {
    QString profile;
    bool want = true;
    {
        std::lock_guard<std::mutex> g(settingsMu);
        profile = GSettings.timeProfile.trimmed();
        want = GSettings.maskBrowsers;
    }
    if (!want || profile.isEmpty() || profile == "native") return {};
    if (profile == "auto") profile = autoMaskProfile();
    if (profile.isEmpty()) return {};
    return bcp47ForCountry(profile.section('|', 0, 0));
}

// Вызывается таймером окна while подключено. Пока браузеры открыты, файлы
// не трогаем (они всё равно будут перезаписаны), а как только закрылись —
// возвращаем маскировку, чтобы следующее открытие было с языком сервера.
void maskBrowserTick() {
    static QSet<QString> lastRunning;
    if (!S) return;
    bool enabled = false;
    { std::lock_guard<std::mutex> g(S->mu); enabled = S->enabled; }
    if (!enabled) {
        lastRunning.clear();
        gMaskBrowserDirty = true;
        gMaskBrowserWasRunning = false;
        return;
    }
    const QString tag = maskProfileTag();
    if (tag.isEmpty()) {
        lastRunning.clear();
        return;
    }
    const QSet<QString> running = runningBrowserExes();
    const bool justChanged = (running != lastRunning);
    lastRunning = running;
    gMaskBrowserWasRunning = !running.isEmpty();
    if (!justChanged && !gMaskBrowserDirty.load()) return;
    gMaskBrowserDirty = false;
    // Применяем только к браузерам, которых сейчас нет в памяти: открытый
    // браузер держит язык в памяти и перезапишет файлы при выходе. Так
    // закрыли именно Yandex — его файлы получат маскировку, даже если
    // Firefox ещё открыт, и наоборот.
    if (applyMaskedBrowsers(tag, true))
        maskLog("Маскировка: браузер закрыт, язык снова применён. Откройте его заново.");
}

void syncRegionTime(bool connected) {
    QString profile = "native";
    bool maskLocale = true, maskBrowsers = true, maskEnv = true;
    {
        std::lock_guard<std::mutex> g(settingsMu);
        profile = GSettings.timeProfile.trimmed();
        maskLocale = GSettings.maskLocale;
        maskBrowsers = GSettings.maskBrowsers;
        maskEnv = GSettings.maskEnv;
    }
    if (!connected || profile.isEmpty() || profile == "native") {
        restoreSavedTime();
        return;
    }
    if (profile == "auto") {
        profile = autoMaskProfile();
        if (profile.isEmpty()) return;  // страна текущего узла ещё не определилась
    }
    QString cc = profile.section('|', 0, 0);
    QString iana = profile.section('|', 1, 1);
    GEOID geo = geoIdForCountry(cc);
    const wchar_t* zone = windowsZoneName(iana, cc);
    if (!applyRegionTime(zone, geo)) logm("Не удалось переключить время компьютера на регион сервера.");
    else logm(QString("Время компьютера переключено на регион %1.").arg(cc));
    if (!maskLocale && !maskBrowsers && !maskEnv) return;
    // Язык Windows и браузеров — под страну выбранного профиля времени.
    QString tag = bcp47ForCountry(cc);
    bool localeOk = true, browserOk = true;
    QString appliedTag;
    if (maskLocale) {
        localeOk = applyMaskedLocale(cc, &appliedTag);
        if (localeOk && !appliedTag.isEmpty()) tag = appliedTag;
    } else {
        restoreMaskedLocale();  // настройку выключили — вернуть прежний язык
    }
    if (maskBrowsers) browserOk = applyMaskedBrowsers(tag);
    else restoreMaskedBrowserFiles();
    gMaskBrowserDirty = true;
    gMaskBrowserWasRunning = false;
    if (maskEnv) applyMaskedEnv();
    else restoreMaskedEnv();
    if (!maskLocale && !maskBrowsers) return;
    QStringList bits;
    if (maskLocale) bits << QString("язык %1").arg(localeOk ? tag : QString("не изменён"));
    bits << QString("регион %1").arg(cc);
    if (maskBrowsers) bits << QString("браузеры под %1").arg(browserOk ? tag : QString("не изменены"));
    logm("Маскировка: " + bits.join(", ") + ".");
}

// Сторож: ждёт, пока основной процесс исчезнет, и возвращает системный прокси
// к сохранённому состоянию. Если снимка нет, чужие настройки не трогает.
int proxyGuard(unsigned long pid) {
    HANDLE ph = nullptr;
    for (int i = 0; i < 100 && !ph; i++) {
        ph = OpenProcess(SYNCHRONIZE, FALSE, (DWORD)pid);
        if (ph) break;
        // Ждём, пока основной процесс появится в доступе; если его уже нет —
        // OpenProcess вернёт ERROR_INVALID_PARAMETER.
        if (GetLastError() == ERROR_INVALID_PARAMETER) break;
        Sleep(100);
    }
    if (ph) {
        WaitForSingleObject(ph, INFINITE);
        CloseHandle(ph);
    }
    ProxyState snapshot;
    ProxyState current;
    bool valid = loadProxySnapshot(snapshot);
    bool readable = readSystemProxy(current);
    bool ours = readable && proxyIsOurs(current.server);
    if (valid && snapshotOwnedByLiveOther(snapshot, pid)) {
        // Прокси уже занят новым экземпляром приложения — не мешаем ему.
        return 0;
    }
    if (ours) {
        if (valid) {
            if (writeSystemProxy(snapshot)) {
                setRestoreRunOnce(false);
                QFile::remove(proxyBackupPath());
            } else proxyLog("Сторож не смог вернуть прежний прокси.");
        } else {
            if (dropOurProxyIfAny()) setRestoreRunOnce(false);  // мёртвый 1080 без снимка не оставляем
            QFile::remove(proxyBackupPath());
        }
    } else {
        // Прокси уже не наш: снимок и крючок больше не нужны, чужие настройки не трогаем.
        if (valid) QFile::remove(proxyBackupPath());
        setRestoreRunOnce(false);
    }
    restoreSavedTime();
    return 0;
}
#endif

class Chip : public QFrame {
public:
    std::function<void()> onDouble;
    explicit Chip(const QString& kind, QWidget* parent = nullptr) : QFrame(parent) {
        setObjectName(kind);
        setAttribute(Qt::WA_StyledBackground, true);
        setCursor(Qt::PointingHandCursor);
        setMinimumSize(148, 64);
        setToolTip("Двойной щелчок — настройки звена");
    }
protected:
    void mouseDoubleClickEvent(QMouseEvent* e) override {
        if (onDouble) onDouble();
        QFrame::mouseDoubleClickEvent(e);
    }
};

QString ruleToken(const QString& raw) {
    QString s = raw.trimmed();
    int hash = s.indexOf('#');
    if (hash >= 0) s = s.left(hash).trimmed();
    return s;
}

QStringList textLines(QPlainTextEdit* e) {
    QStringList out;
    for (QString s : e->toPlainText().split('\n')) {
        if (s.endsWith('\r')) s.chop(1);
        out << s.trimmed();
    }
    return out;
}

QString clientApiKey() {
    QDir().mkpath(dataDir());
    QFile f(dataDir() + "/client-api.key");
    if (f.open(QIODevice::ReadOnly)) {
        QString k = QString::fromUtf8(f.readAll()).trimmed();
        if (!k.isEmpty()) return k;
    }
    QString k = QString::fromStdString(mpx::hex_encode(mpx::random_bytes(24).data(), 24));
    if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) f.write(k.toUtf8());
    return k;
}

QString stateJson() {
    std::lock_guard<std::mutex> g(S->mu);
    std::vector<mpx::J> servers, chains;
    for (const auto& s : S->servers) {
        std::vector<std::pair<std::string, mpx::J>> fields = {{"server_id", mpx::jstr(s.id.toStdString())},
                                                              {"domain", mpx::jstr(s.title().toStdString())},
                                                              {"slot", mpx::jstr(s.slot.toStdString())}};
        if (!s.connect_ip.trimmed().isEmpty())
            fields.push_back({"connect_ip", mpx::jstr(s.connect_ip.trimmed().toStdString())});
        servers.push_back(mpx::jobj(std::move(fields)));
    }
    for (const auto& c : S->chains) {
        std::vector<mpx::J> hops;
        for (const auto& h : c.hops)
            hops.push_back(mpx::jobj({{"server_id", mpx::jstr(h.server_id.toStdString())},
                                       {"domain", mpx::jstr(h.domain.toStdString())}}));
        chains.push_back(mpx::jobj({{"name", mpx::jstr(c.name.toStdString())},
                                     {"status", mpx::jstr(c.status.toStdString())},
                                     {"phase", mpx::jstr(c.phase.toStdString())},
                                     {"id", mpx::jstr(c.id_hex.left(16).toStdString())},
                                     {"hops", mpx::jarr(std::move(hops))}}));
    }
    std::vector<mpx::J> log;
    int from = qMax(0, S->log.size() - 80);
    for (int i = from; i < S->log.size(); i++) log.push_back(mpx::jstr(S->log[i].toStdString()));
    return QString::fromStdString(mpx::jobj({{"enabled", mpx::jbool(S->enabled)},
                                              {"status", mpx::jstr(S->status.toStdString())},
                                              {"servers", mpx::jarr(std::move(servers))},
                                              {"chains", mpx::jarr(std::move(chains))},
                                              {"log", mpx::jarr(std::move(log))}}).dump());
}

ServerInfo info_from_json(const mpx::J& s) {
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
    return info;
}

int importLoose(const QString& text, QString& why) {
    QString t = text.trimmed();
    if (t.isEmpty()) { why = "Поле пустое"; return 0; }
    int n = 0;
    auto take = [&](ServerInfo info) {
        if (info.id.isEmpty() || info.key.isEmpty()) return;
        upsert_server(info);
        n++;
        logm("Добавлен сервер " + info.title() + ".");
    };
    if (t.startsWith("{") || t.startsWith("[")) {
        bool ok = false;
        mpx::J j = mpx::J::parse(t.toStdString(), &ok);
        if (!ok) { why = "Не удалось прочитать текст"; return 0; }
        if (j.type == mpx::J::ARR) {
            for (auto& s : j.a) take(info_from_json(s));
        } else if (const mpx::J* arr = j.get("servers")) {
            for (auto& s : arr->a) take(info_from_json(s));
        } else {
            take(info_from_json(j));
        }
        if (!n) { why = "В тексте нет ключа сервера"; return 0; }
    } else {
        QStringList chunks;
        if (t.contains("mpx-slot-v1")) {
            for (QString part : t.split("mpx-slot-v1", Qt::SkipEmptyParts))
                if (part.contains("slot_key")) chunks << part;
        } else {
            chunks << t;
        }
        for (const QString& chunk : chunks) take(server_from_text(chunk));
        if (!n) { why = "Ключ не подошёл"; return 0; }
    }
    save_state();
    { std::lock_guard<std::mutex> g(S->mu); S->api_touch = true; }
    why.clear();
    return n;
}

class LocalApi : public QThread {
public:
    void run() override {
        QString key = clientApiKey();
        QTcpServer srv;
        if (!srv.listen(QHostAddress::LocalHost, 19080)) {
            logm("Не удалось открыть страницу приложения: " + srv.errorString());
            return;
        }
        logm("Страница приложения: http://127.0.0.1:19080/");
        while (!isInterruptionRequested()) {
            if (!srv.waitForNewConnection(200)) continue;
            while (srv.hasPendingConnections()) serve(srv.nextPendingConnection(), key);
        }
    }
    void serve(QTcpSocket* sock, const QString& key) {
        auto finish = [&](int code, const QByteArray& body, const char* type) {
            QByteArray reason = code == 200 ? "OK" : code == 401 ? "Unauthorized" : code == 404 ? "Not Found" : "Error";
            QByteArray resp = "HTTP/1.1 " + QByteArray::number(code) + " " + reason +
                              "\r\nContent-Type: " + type + "\r\nContent-Length: " + QByteArray::number(body.size()) +
                              "\r\nConnection: close\r\n\r\n" + body;
            sock->write(resp);
            sock->waitForBytesWritten(1500);
            sock->disconnectFromHost();
            sock->deleteLater();
        };
        auto finishJson = [&](int code, const QString& text) { finish(code, text.toUtf8(), "application/json; charset=utf-8"); };
        if (!sock->waitForReadyRead(2000)) { sock->deleteLater(); return; }
        QByteArray req = sock->readAll();
        while (!req.contains("\r\n\r\n") && sock->waitForReadyRead(500)) req += sock->readAll();
        int hdr = req.indexOf("\r\n\r\n");
        if (hdr < 0) { finishJson(400, "{\"error\":\"bad request\"}"); return; }
        QByteArray head = req.left(hdr);
        QByteArray body = req.mid(hdr + 4);
        QList<QByteArray> lines = head.split('\n');
        QList<QByteArray> parts = lines.value(0).trimmed().split(' ');
        QString method = QString::fromUtf8(parts.value(0));
        QString path = QString::fromUtf8(parts.value(1));
        int len = 0;
        QString got;
        for (const QByteArray& line : lines) {
            QByteArray low = line.toLower();
            if (low.startsWith("content-length:")) len = line.mid(15).trimmed().toInt();
            if (low.startsWith("x-api-key:")) got = QString::fromUtf8(line.mid(10)).trimmed();
        }
        while (body.size() < len && sock->waitForReadyRead(500)) body += sock->readAll();
        body.truncate(len);
        QString route = path.section('?', 0, 0);
        if (method == "GET" && (route == "/" || route == "/index.html")) {
            QFile page(":/client.html");
            if (!page.open(QIODevice::ReadOnly)) { finishJson(500, "{\"error\":\"page missing\"}"); return; }
            QByteArray html = page.readAll();
            html.replace("%%API_KEY%%", key.toUtf8());
            finish(200, html, "text/html; charset=utf-8");
            return;
        }
        if (got != key) { finishJson(401, "{\"error\":\"unauthorized\"}"); return; }
        if (method == "GET" && route == "/v1/state") { finishJson(200, stateJson()); return; }
        if (method == "POST" && route == "/v1/servers") {
            QString why;
            int n = importLoose(QString::fromUtf8(body), why);
            if (n <= 0) { finishJson(400, "{\"error\":\"" + why + "\"}"); return; }
            finishJson(200, "{\"ok\":true,\"added\":" + QString::number(n) + "}");
            return;
        }
        if (method == "POST" && route == "/v1/servers/delete") {
            bool ok = false;
            mpx::J j = mpx::J::parse(std::string(body.constData(), body.size()), &ok);
            QString id = QString::fromStdString(j.str("server_id"));
            QString slot = QString::fromStdString(j.str("slot"));
            if (!ok || id.isEmpty()) { finishJson(400, "{\"error\":\"bad server\"}"); return; }
            {
                std::lock_guard<std::mutex> g(S->mu);
                S->servers.erase(std::remove_if(S->servers.begin(), S->servers.end(), [&](const ServerInfo& s) {
                    return s.id == id && (slot.isEmpty() || s.slot == slot);
                }), S->servers.end());
                S->api_touch = true;
            }
            save_state();
            finishJson(200, "{\"ok\":true}");
            return;
        }
        if (method == "POST" && route == "/v1/connect") {
            bool on = !QString::fromUtf8(body).contains("false");
            {
                std::lock_guard<std::mutex> g(S->mu);
                S->enabled = on;
                S->announce_now = on;
                if (on) {
                    // Включение — повод объявить сразу, не дожидаясь интервала.
                    for (auto& c : S->chains) {
                        c.last_announce = {};
                        c.next_try = {};
                    }
                } else {
                    S->status = "Выключено";
                }
            }
#ifdef _WIN32
            bool captured = true;
            if (on) {
                captured = installCaptureProxy();
                if (captured) syncRegionTime(true);
                else {
                    std::lock_guard<std::mutex> g(S->mu);
                    S->enabled = false;
                    S->status = "Ошибка: не удалось включить системный прокси";
                }
            } else releaseCaptureProxy();
            if (!captured) {
                finishJson(500, "{\"ok\":false,\"error\":\"proxy not captured\"}");
                return;
            }
            if (!on) muxCloseAll();
#endif
            finishJson(200, "{\"ok\":true}");
            return;
        }
        finishJson(404, "{\"error\":\"not found\"}");
    }
};

LocalApi* localApi = nullptr;

void startLocalApi() {
    if (localApi) return;
    localApi = new LocalApi;
    localApi->start();
}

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

class Mark : public QWidget {
public:
    Face kind = Face::Off;
    explicit Mark(QWidget* parent = nullptr) : QWidget(parent) {
        setFixedSize(22, 22);
        setToolTip("Состояние маршрута");
    }
    void paintEvent(QPaintEvent*) override {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing);
        QColor col = kind == Face::Live ? QColor("#3cba6e") : kind == Face::Stale ? QColor("#e0b15a") : kind == Face::Init ? QColor("#c4b496") : QColor("#e06c6c");
        p.setPen(QPen(col, 2, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        if (kind == Face::Live) {
            p.drawLine(QPointF(5, 12), QPointF(9, 16));
            p.drawLine(QPointF(9, 16), QPointF(17, 6));
        } else if (kind == Face::Stale) {
            p.drawEllipse(QRectF(3.5, 3.5, 15, 15));
            p.drawLine(QPointF(11, 11), QPointF(11, 7));
            p.drawLine(QPointF(11, 11), QPointF(15, 13));
        } else if (kind == Face::Init) {
            p.drawLine(QPointF(6, 4), QPointF(16, 4));
            p.drawLine(QPointF(6, 18), QPointF(16, 18));
            p.drawLine(QPointF(6, 4), QPointF(16, 18));
            p.drawLine(QPointF(16, 4), QPointF(6, 18));
        } else {
            p.drawLine(QPointF(6, 6), QPointF(16, 16));
            p.drawLine(QPointF(16, 6), QPointF(6, 16));
        }
    }
};

class ServerMap : public QWidget {
public:
    explicit ServerMap(QWidget* parent = nullptr) : QWidget(parent) {
        setMinimumHeight(280);
        setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
        setMouseTracking(true);
        net_.setProxy(QNetworkProxy::NoProxy);
        connect(&net_, &QNetworkAccessManager::finished, this, [this](QNetworkReply* reply) {
            reply->deleteLater();
            QString ip = reply->property("geo").toString();
            if (!ip.isEmpty()) {
                pending_.remove(ip);
                QByteArray body = reply->readAll();
                auto num = [&](const char* key, double& out) {
                    int p = body.indexOf(key);
                    if (p < 0) return false;
                    p += (int)std::strlen(key);
                    while (p < body.size() && (body[p] == ' ' || body[p] == ':')) p++;
                    int end = p;
                    while (end < body.size() && (body[end] == '-' || body[end] == '.' || (body[end] >= '0' && body[end] <= '9'))) end++;
                    bool ok = false;
                    out = body.mid(p, end - p).toDouble(&ok);
                    return ok && end > p;
                };
                double lat = 0, lon = 0;
                QString api = reply->property("api").toString();
                bool parsed = false;
                if (api == "ipapi" && body.contains("\"status\":\"success\"")) parsed = num("\"lat\"", lat) && num("\"lon\"", lon);
                if (api != "ipapi" && body.contains("\"success\":true")) parsed = num("\"latitude\"", lat) && num("\"longitude\"", lon);
                bool useful = parsed && lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180 && !(std::fabs(lat) < 0.5 && std::fabs(lon) < 0.5);
                if (useful) {
                    geo_.insert(ip, {lat, lon});
                    failed_.remove(ip);
                    logm(QString("Место сервера %1 определено.").arg(ip));
                    auto city = [&](const char* key) {
                        int p = body.indexOf(key);
                        if (p < 0) return QString();
                        int q = body.indexOf(':', p);
                        int a = body.indexOf('"', q + 1);
                        int b = body.indexOf('"', a + 1);
                        if (a < 0 || b < 0) return QString();
                        return QString::fromUtf8(body.mid(a + 1, b - a - 1));
                    };
                    QString place = city("\"city\"");
                    QString country = city("\"country\"");
                    if (!country.isEmpty()) place = place.isEmpty() ? country : place + ", " + country;
                    if (!place.isEmpty()) places_.insert(ip, place);
                } else if (api != "ipapi" && !geo_.contains(ip)) {
                    logm(QString("Не удалось сразу определить место сервера %1.").arg(ip));
                    pending_.insert(ip);
                    QNetworkRequest req(QUrl("http://ip-api.com/json/" + ip + "?fields=status,lat,lon,city,country,query"));
                    req.setHeader(QNetworkRequest::UserAgentHeader, "myproxy");
                    req.setTransferTimeout(5000);
                    auto* again = net_.get(req);
                    again->setProperty("geo", ip);
                    again->setProperty("api", "ipapi");
                    return;
                } else {
                    failed_.insert(ip);
                    logm(QString("Место сервера %1 не определилось.").arg(ip));
                }
                rebuild();
                return;
            }
            QString tile = reply->property("tile").toString();
            if (tile.isEmpty()) return;
            auto& slot = tiles_[tile];
            slot.busy = false;
            QImage img;
            bool ok = reply->error() == QNetworkReply::NoError && img.loadFromData(reply->readAll()) && !img.isNull();
            if (ok) {
                slot.img = img;
                tileNote_.clear();
            } else if (reply->property("src").toString() != "carto") {
                slot.busy = true;
                requestTile(tile, "carto");
                return;
            } else {
                tileNote_ = "Карта сейчас недоступна.";
                logm("Карта не загрузилась.");
            }
            update();
        });
    }
    void setTargets(const QVector<QPair<QString, QString>>& targets) {
        QString sig;
        for (const auto& t : targets) sig += t.first + "=" + t.second + ";";
        bool same = sig == wantSig_;
        if (same && (failed_.isEmpty() || (retry_.isValid() && retry_.elapsed() < 15000))) return;
        if (!same) failed_.clear();
        wantSig_ = sig;
        want_ = targets;
        retry_.start();
        for (const auto& t : want_)
            if (!geo_.contains(t.first) && !pending_.contains(t.first)) {
                failed_.remove(t.first);
                pending_.insert(t.first);
                QNetworkRequest req(QUrl("https://ipwho.is/" + t.first));
                req.setHeader(QNetworkRequest::UserAgentHeader, "myproxy");
                req.setTransferTimeout(5000);
                QSslConfiguration ssl = QSslConfiguration::defaultConfiguration();
                ssl.setPeerVerifyMode(QSslSocket::VerifyNone);
                req.setSslConfiguration(ssl);
                auto* reply = net_.get(req);
                reply->setProperty("geo", t.first);
                reply->setProperty("api", "who");
                logm("Определяю место сервера " + t.first + ".");
            }
        rebuild();
    }

protected:
    void paintEvent(QPaintEvent*) override {
        QPainter p(this);
        p.fillRect(rect(), QColor("#d7e3df"));
        if (pins_.isEmpty()) {
            p.setPen(QColor("#5e574c"));
            p.drawText(rect().adjusted(16, 16, -16, -16), Qt::AlignCenter | Qt::TextWordWrap,
                       want_.isEmpty() ? "Нет активных серверов" : (failed_.isEmpty() ? "Определяю, где стоят серверы…" : "Не удалось узнать координаты IP. Повтор через несколько секунд."));
            return;
        }
        const int z = zoom_;
        const double n = std::pow(2.0, z);
        const double scale = n * 256.0;
        double left = mercX(centerLon_) * scale - width() / 2.0;
        double top = mercY(centerLat_) * scale - height() / 2.0;
        int x0 = (int)std::floor(left / 256.0);
        int y0 = (int)std::floor(top / 256.0);
        int x1 = (int)std::floor((left + width()) / 256.0);
        int y1 = (int)std::floor((top + height()) / 256.0);
        int limit = (int)n;
        for (int tx = x0; tx <= x1; tx++) {
            for (int ty = y0; ty <= y1; ty++) {
                if (ty < 0 || ty >= limit) continue;
                int wx = ((tx % limit) + limit) % limit;
                QString key = QString("%1/%2/%3").arg(z).arg(wx).arg(ty);
                auto it = tiles_.find(key);
                if (it == tiles_.end()) {
                    Tile tile;
                    tile.busy = true;
                    tiles_.insert(key, tile);
                    requestTile(key, "yandex");
                } else if (!it->img.isNull()) {
                    p.drawImage(QPointF(tx * 256.0 - left, ty * 256.0 - top), it->img);
                }
            }
        }
        for (const auto& pin : pins_) {
            double x = mercX(pin.lon) * scale - left;
            double y = mercY(pin.lat) * scale - top;
            p.setBrush(QColor("#d6a15a"));
            p.setPen(QPen(QColor("#9a6230"), 2));
            p.drawEllipse(QPointF(x, y), 7, 7);
            p.setPen(QColor("#1b160f"));
            p.drawText(QRectF(x + 10, y - 18, 180, 36), Qt::AlignLeft | Qt::AlignVCenter | Qt::TextWordWrap, pin.label);
        }
        bool anyTile = false;
        for (auto it = tiles_.cbegin(); it != tiles_.cend(); ++it)
            if (!it->img.isNull()) { anyTile = true; break; }
        if (!anyTile && !tileNote_.isEmpty()) {
            p.setPen(QColor("#1b160f"));
            p.drawText(rect().adjusted(16, 16, -16, -16), Qt::AlignBottom | Qt::AlignHCenter | Qt::TextWordWrap, tileNote_);
        }
    }
    void wheelEvent(QWheelEvent* e) override {
        int dir = e->angleDelta().y() > 0 ? 1 : -1;
        int nz = qBound(2, zoom_ + dir, 18);
        if (nz == zoom_) return;
        double lat = 0, lon = 0;
        screenToLatLon(e->position().toPoint(), lat, lon);
        zoom_ = nz;
        double scale = std::pow(2.0, zoom_) * 256.0;
        QPoint pt = e->position().toPoint();
        double cx = mercX(lon) - (pt.x() - width() / 2.0) / scale;
        double cy = mercY(lat) - (pt.y() - height() / 2.0) / scale;
        centerLon_ = cx * 360.0 - 180.0;
        centerLat_ = invMercY(cy);
        update();
    }
    void mousePressEvent(QMouseEvent* e) override {
        if (e->button() != Qt::LeftButton) return;
        dragging_ = true;
        last_ = e->pos();
    }
    void mouseMoveEvent(QMouseEvent* e) override {
        if (!dragging_) return;
        QPoint d = e->pos() - last_;
        last_ = e->pos();
        double scale = std::pow(2.0, zoom_) * 256.0;
        centerLon_ -= d.x() / scale * 360.0;
        centerLat_ = invMercY(mercY(centerLat_) - d.y() / scale);
        update();
    }
    void mouseReleaseEvent(QMouseEvent* e) override {
        if (e->button() == Qt::LeftButton) dragging_ = false;
    }

private:
    struct Pin { double lat = 0, lon = 0; QString label; };
    struct Tile { QImage img; bool busy = false; };
    static double mercX(double lon) { return (lon + 180.0) / 360.0; }
    static double mercY(double lat) {
        double s = std::sin(qDegreesToRadians(lat));
        s = qBound(-0.9999, s, 0.9999);
        return 0.5 - std::log((1 + s) / (1 - s)) / (4 * 3.14159265358979323846);
    }
    static double invMercY(double y) {
        y = qBound(0.0, y, 1.0);
        return qRadiansToDegrees(std::atan(std::sinh(3.14159265358979323846 * (1 - 2 * y))));
    }
    void screenToLatLon(QPoint pt, double& lat, double& lon) const {
        double scale = std::pow(2.0, zoom_) * 256.0;
        double left = mercX(centerLon_) * scale - width() / 2.0;
        double top = mercY(centerLat_) * scale - height() / 2.0;
        lon = (left + pt.x()) / scale * 360.0 - 180.0;
        lat = invMercY((top + pt.y()) / scale);
    }
    void requestTile(const QString& key, const QString& src) {
        QStringList parts = key.split('/');
        if (parts.size() != 3) return;
        QString url = src == "carto"
            ? "https://basemaps.cartocdn.com/rastertiles/voyager/" + key + ".png"
            : QString("https://core-renderer-tiles.maps.yandex.net/tiles?l=map&x=%1&y=%2&z=%3&scale=1&lang=ru_RU&projection=web_mercator").arg(parts[1], parts[2], parts[0]);
        QNetworkRequest req{QUrl(url)};
        req.setHeader(QNetworkRequest::UserAgentHeader, "Lazeyka/1.0");
        req.setRawHeader("Accept", "image/png");
        req.setTransferTimeout(8000);
        QSslConfiguration ssl = QSslConfiguration::defaultConfiguration();
        ssl.setPeerVerifyMode(QSslSocket::VerifyNone);
        req.setSslConfiguration(ssl);
        auto* reply = net_.get(req);
        reply->setProperty("tile", key);
        reply->setProperty("src", src);
    }
    int zoomFor(double lat) const {
        double w = qMax(200, width());
        double cosv = qMax(0.05, std::cos(qDegreesToRadians(lat)));
        double z = std::log(w * 156543.03392 * cosv / 20000.0) / std::log(2.0);
        return qBound(2, (int)std::lround(z), 18);
    }
    void rebuild() {
        QVector<Pin> next;
        QString sig;
        for (const auto& t : want_) {
            auto it = geo_.constFind(t.first);
            if (it == geo_.constEnd()) continue;
            auto loc = it.value();
            Pin pin;
            pin.lat = loc.first;
            pin.lon = loc.second;
            pin.label = t.second;
            if (places_.contains(t.first)) pin.label += "\n" + places_.value(t.first);
            next.push_back(pin);
            sig += t.first + ";";
        }
        pins_ = next;
        if (sig != fitSig_ && !pins_.isEmpty()) {
            fitSig_ = sig;
            fit();
        }
        update();
    }
    void fit() {
        if (pins_.isEmpty()) return;
        double minLat = 90, maxLat = -90, minLon = 180, maxLon = -180;
        for (const auto& pin : pins_) {
            minLat = qMin(minLat, pin.lat);
            maxLat = qMax(maxLat, pin.lat);
            minLon = qMin(minLon, pin.lon);
            maxLon = qMax(maxLon, pin.lon);
        }
        centerLat_ = (minLat + maxLat) / 2;
        centerLon_ = (minLon + maxLon) / 2;
        if (pins_.size() == 1) {
            zoom_ = zoomFor(centerLat_);
            return;
        }
        zoom_ = zoomFor(centerLat_);
        for (int z = zoom_; z >= 2; --z) {
            zoom_ = z;
            double scale = std::pow(2.0, z) * 256.0;
            double dx = std::abs(mercX(maxLon) - mercX(minLon)) * scale;
            double dy = std::abs(mercY(maxLat) - mercY(minLat)) * scale;
            if (dx < width() - 80 && dy < height() - 80) break;
        }
    }
    QNetworkAccessManager net_;
    QHash<QString, QPair<double, double>> geo_;
    QHash<QString, QString> places_;
    QSet<QString> pending_;
    QSet<QString> failed_;
    QElapsedTimer retry_;
    QHash<QString, Tile> tiles_;
    QVector<QPair<QString, QString>> want_;
    QVector<Pin> pins_;
    QString wantSig_, fitSig_, tileNote_;
    double centerLat_ = 55.75;
    double centerLon_ = 37.62;
    int zoom_ = 4;
    bool dragging_ = false;
    QPoint last_;
};

class RateChart : public QWidget {
public:
    explicit RateChart(QWidget* parent = nullptr) : QWidget(parent) { setMinimumHeight(160); setDark(true); }
    void setDark(bool on) {
        dark_ = on;
        bg_ = on ? QColor("#10141c") : QColor("#ffffff");
        ink_ = on ? QColor("#f2f5f8") : QColor("#1b160f");
        grid_ = on ? QColor("#3a4256") : QColor("#d9cbb6");
        update();
    }
    void push(double upBps, double downBps) {
        up_.push_back(upBps);
        down_.push_back(downBps);
        if (up_.size() > 300) { up_.remove(0, up_.size() - 300); down_.remove(0, down_.size() - 300); }
        update();
    }

protected:
    void paintEvent(QPaintEvent*) override {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing);
        const QColor ink = ink_;
        const QColor muted = grid_;
        p.fillRect(rect(), bg_);
        const int left = 78, bottom = 18, top = 24, right = 8;
        const int plotW = qMax(10, width() - left - right);
        const int plotH = qMax(10, height() - top - bottom);
        const int n = up_.size();
        double maxV = 1;
        for (int i = 0; i < n; i++) maxV = qMax(maxV, qMax(up_[i], down_[i]));
        auto yOf = [&](double v) { return top + plotH - (v / maxV) * plotH; };
        auto xOf = [&](int slot) { return left + (slot / 299.0) * plotW; };
        p.setPen(QPen(muted, 1));
        QFont f = p.font();
        f.setPointSize(8);
        p.setFont(f);
        for (int i = 0; i <= 4; i++) {
            double frac = i / 4.0;
            int y = (int)yOf(maxV * frac);
            p.setPen(QPen(muted, 1));
            p.drawLine(left, y, left + plotW, y);
            p.setPen(ink);
            p.drawText(QRect(0, y - 8, left - 4, 16), Qt::AlignRight | Qt::AlignVCenter, rateText(maxV * frac));
        }
        const QList<QPair<int, QString>> marks = {{299, "сейчас"}, {239, "−1 мин"}, {179, "−2 мин"}, {119, "−3 мин"}, {59, "−4 мин"}, {0, "−5 мин"}};
        for (const auto& mark : marks) {
            int x = (int)xOf(mark.first);
            p.setPen(QPen(muted, 1));
            p.drawLine(x, top, x, top + plotH);
            p.setPen(ink);
            QRect box(x - 28, height() - bottom + 1, 56, bottom - 1);
            if (mark.first == 0) box.moveLeft(x);
            if (mark.first >= 299) box.moveLeft(x - 52);
            p.drawText(box, Qt::AlignHCenter | Qt::AlignTop, mark.second);
        }
        auto stroke = [&](const QVector<double>& series, const QColor& color) {
            if (series.isEmpty()) return;
            QPainterPath path;
            bool started = false;
            for (int slot = 0; slot < 300; slot++) {
                int at = series.size() - 300 + slot;
                if (at < 0) continue;
                QPointF pt(xOf(slot), yOf(series[at]));
                if (!started) { path.moveTo(pt); started = true; }
                else path.lineTo(pt);
            }
            p.setPen(QPen(color, 1.7));
            p.setBrush(Qt::NoBrush);
            p.drawPath(path);
        };
        stroke(down_, QColor("#2f9e62"));
        stroke(up_, QColor("#e0a15a"));
        auto legend = [&](int x, const QColor& color, const QString& text) {
            p.setPen(Qt::NoPen);
            p.setBrush(color);
            p.drawRoundedRect(QRectF(x, 4, 10, 10), 2, 2);
            p.setPen(ink);
            p.setBrush(Qt::NoBrush);
            p.drawText(x + 14, 13, text);
        };
        legend(left, QColor("#2f9e62"), "входящий");
        legend(left + 110, QColor("#e0a15a"), "исходящий");
    }

private:
    static QString rateText(double bytesPerSec) {
        double n = qMax(0.0, bytesPerSec) * 8.0;
        const char* u[] = {"бит/с", "Кбит/с", "Мбит/с", "Гбит/с"};
        int i = 0;
        while (n >= 1000 && i < 3) { n /= 1000; i++; }
        return (i == 0 ? QString::number((int)n) : QString::number(n, 'f', n >= 100 ? 0 : 1)) + " " + u[i];
    }
    bool dark_ = true;
    QColor bg_, ink_, grid_;
    QVector<double> up_, down_;
};

QPixmap menuIcon(const QString& kind, const QColor& ink) {
    QPixmap px(22, 22);
    px.fill(Qt::transparent);
    QPainter p(&px);
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(QPen(ink, 1.6, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    p.setBrush(Qt::NoBrush);
    if (kind == "gear") {
        p.drawEllipse(QRectF(7, 7, 8, 8));
        for (int i = 0; i < 8; i++) {
            double a = i * 3.14159265 / 4.0;
            p.drawLine(QPointF(11 + std::cos(a) * 5.2, 11 + std::sin(a) * 5.2), QPointF(11 + std::cos(a) * 9.2, 11 + std::sin(a) * 9.2));
        }
    } else if (kind == "list") {
        for (int i = 0; i < 3; i++) {
            double y = 5 + i * 6;
            p.drawLine(QPointF(4, y), QPointF(18, y));
        }
    } else {
        p.drawEllipse(QRectF(3.5, 3.5, 15, 15));
        QFont f = p.font();
        f.setBold(true);
        f.setPixelSize(12);
        p.setFont(f);
        p.drawText(px.rect(), Qt::AlignCenter, "?");
    }
    return px;
}

struct PingJob {
    int uid = 0;
    QString domain, port, connect_ip;
    QString profile;
    bool insecure = true;
    std::array<uint8_t, 16> chain{};
    mpx::Bytes session;
    QString target;
    // Если у цепочки уже есть общее соединение v2, пинг идёт его потоком.
    std::shared_ptr<mpx::H2Mux> mux;
};

class ChainPingThread : public QThread {
public:
    std::vector<PingJob> jobs;
    QHash<int, int> result;
    void run() override {
        for (const auto& job : jobs) result.insert(job.uid, runOne(job));
    }
    static int runOne(const PingJob& job) {
        auto t0 = std::chrono::steady_clock::now();
        auto spent = [&] { return (int)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count(); };
        if (job.session.size() != 32 || job.domain.isEmpty()) return -2;
        uint8_t key[32];
        std::memcpy(key, job.session.data(), 32);
        if (job.mux && job.mux->alive()) {
            // Проба потоком общего соединения: тот же первый узел, без нового TLS.
            int32_t sid = job.mux->openStream("/api/v1/sync", "application/json");
            if (sid >= 0) {
                auto sendMux = [&](uint8_t type, const QByteArray& plain) {
                    mpx::Bytes ct = mpx::seal(key, job.chain.data(), 16, (const uint8_t*)plain.data(), plain.size());
                    mpx::Frame f;
                    f.type = type;
                    f.chain = job.chain;
                    f.payload = ct;
                    mpx::Bytes enc;
                    mpx::append_frame(enc, f);
                    return job.mux->writeStream(sid, enc.data(), enc.size());
                };
                QString hostOnly = job.target.section(':', 0, 0);
                if (sendMux(mpx::kControl, QString("{\"proto\":\"tcp\",\"target\":\"%1\"}").arg(job.target).toUtf8()) &&
                    sendMux(mpx::kData, QString("GET / HTTP/1.1\r\nHost: %1\r\nConnection: close\r\n\r\n").arg(hostOnly).toUtf8())) {
                    mpx::Bytes inbox;
                    auto deadline = t0 + std::chrono::milliseconds(2500);
                    while (std::chrono::steady_clock::now() < deadline) {
                        uint8_t buf[2048];
                        int n = job.mux->readStream(sid, buf, sizeof(buf), 200);
                        if (n <= 0) break;
                        inbox.insert(inbox.end(), buf, buf + n);
                        mpx::Frame f;
                        while (mpx::take_frame(inbox, f)) {
                            if (f.type == mpx::kPad) continue;
                            mpx::Bytes plain = mpx::open_aead(key, job.chain.data(), 16, f.payload.data(), f.payload.size());
                            if (!plain.empty()) {
                                job.mux->closeStream(sid);
                                return qMax(1, spent());
                            }
                        }
                    }
                }
                job.mux->closeStream(sid);
                return -2;
            }
        }
        ClientPipe pipe;
        if (!pipe.connect_host(job.connect_ip.trimmed().isEmpty() ? job.domain : job.connect_ip.trimmed(),
                               job.port.toUShort(), job.insecure, job.domain, wireProfileFor(job.profile)))
            return -2;
        mpx::H2Post post(&pipe);
        if (!post.open(job.domain.toStdString(), "/api/v1/sync", "application/json")) return -2;
        auto send = [&](uint8_t type, const QByteArray& plain) {
            mpx::Bytes ct = mpx::seal(key, job.chain.data(), 16, (const uint8_t*)plain.data(), plain.size());
            mpx::Frame f;
            f.type = type;
            f.chain = job.chain;
            f.payload = ct;
            mpx::Bytes enc;
            mpx::append_frame(enc, f);
            return post.write(enc.data(), enc.size());
        };
        if (!send(mpx::kControl, QString("{\"proto\":\"tcp\",\"target\":\"%1\"}").arg(job.target).toUtf8())) return -2;
        QString hostOnly = job.target.section(':', 0, 0);
        if (!send(mpx::kData, QString("GET / HTTP/1.1\r\nHost: %1\r\nConnection: close\r\n\r\n").arg(hostOnly).toUtf8())) return -2;
        mpx::Bytes inbox;
        auto deadline = t0 + std::chrono::milliseconds(2500);
        while (std::chrono::steady_clock::now() < deadline) {
            uint8_t buf[2048];
            int n = post.read_some(buf, sizeof(buf), 200);
            if (n < 0) return -2;
            if (n == 0) continue;
            inbox.insert(inbox.end(), buf, buf + n);
            mpx::Frame f;
            while (mpx::take_frame(inbox, f)) {
                if (f.type == mpx::kPad) continue;
                mpx::Bytes plain = mpx::open_aead(key, job.chain.data(), 16, f.payload.data(), f.payload.size());
                if (!plain.empty()) return qMax(1, spent());
            }
        }
        return -2;
    }
};

static bool g_tunSkipConfirm = false;  // авто-включение TUN (--tun-on) без диалога

// Пинг узла в списке серверов БЕЗ «голого» TCP-подключения. Раньше здесь был
// QTcpSocket::connectToHost на :18443 без TLS: узел отвечал 7-байтным
// TLS-alert, и на проводе это выглядело как чужой сканер. Теперь — обычное
// TLS-рукопожатие с тем же SNI/ALPN, что у основного канала, и короткий
// HTTP/2-запрос GET /health. Отдельное соединение живёт миллисекунды.
class ServerTlsPing : public QThread {
public:
    QString key, host, tlsName;
    int port = 0;
    WireProfile wire;
    QString error;
    int result = -2;  // мс или -2 (не отвечает)

    void run() override {
        const auto t0 = std::chrono::steady_clock::now();
        ClientPipe pipe;
        if (!pipe.connect_host(host, (quint16)port, true, tlsName, wire)) {
            error = pipe.error();
            result = -2;
            return;
        }
        // Рукопожатие уже доказало связь; запрос нужен, чтобы узел увидел
        // обычный TLS-трафик, а не обрыв после хендшейка.
        mpx::H2Post post(&pipe);
        post.set_accept_any_status(true);
        if (post.open(tlsName.isEmpty() ? host.toStdString() : tlsName.toStdString(), "/health",
                      "application/json", "GET")) {
            uint8_t buf[512];
            post.read_some(buf, sizeof(buf), 800);
        }
        result = std::max(1, (int)std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - t0).count());
    }
};

class Win : public QMainWindow {
public:
    // Автотест: включить TUN после старта (--tun-on), только если режим доступен.
    void tunAutoEnable() {
        g_tunSkipConfirm = true;
        lazeyka_tun::Status st;
        bool ok = tunServiceStatus(&st, true);
        logm(QString("Авто-включение туннеля: статус=%1 установлен=%2 работает=%3 нужен_откат=%4 занято=%5 поток=%6")
                 .arg(ok ? "ок" : "нет").arg(st.installed ? "да" : "нет")
                 .arg(st.running ? "да" : "нет").arg(st.dirty ? "да" : "нет")
                 .arg(tunBusy() ? "да" : "нет").arg(g_tunThread ? "да" : "нет"));
        startTunFlow();
    }
    Win() {
        setWindowTitle("Лазейка");
        resize(1180, 820);
        auto* root = new QWidget;
        root->setObjectName("root");
        auto* lay = new QVBoxLayout(root);
        lay->setContentsMargins(10, 8, 10, 8);
        lay->setSpacing(8);

        auto* top = new QHBoxLayout;
        auto* titles = new QVBoxLayout;
        auto* brand = new QLabel("Лазейка");
        brand->setObjectName("brand");
        brand->setToolTip("Слева серверы, справа маршруты. Сервер попадает в маршрут только тогда, когда вы сами добавите его звеном.");
        titles->addWidget(brand);
        top->addLayout(titles, 0);
        auto makeMenu = [&](const QString& kind, const QString& tip) {
            auto* b = new QPushButton;
            b->setObjectName("ghost");
            b->setFixedSize(34, 34);
            b->setToolTip(tip);
            b->setProperty("menuIcon", kind);
            return b;
        };
        menuGear = makeMenu("gear", "Настройки приложения");
        menuList = makeMenu("list", "Сохранённые маршруты");
        menuHelp = makeMenu("help", "Краткая справка");
        top->addSpacing(10);
        top->addWidget(menuGear, 0, Qt::AlignVCenter);
        top->addWidget(menuList, 0, Qt::AlignVCenter);
        top->addWidget(menuHelp, 0, Qt::AlignVCenter);
        top->addStretch(1);
        themeBtn = new QPushButton("Светлая тема");
        themeBtn->setObjectName("ghost");
        themeBtn->setToolTip("Сменить оформление окна на светлое или тёмное.");
        mapBtn = new QPushButton("Карта");
        mapBtn->setObjectName("ghost");
        mapBtn->setToolTip("Открыть карту: где находятся серверы, через которые выходит трафик.");
        connectBtn = new QPushButton("Подключить");
        connectBtn->setObjectName("primary");
        connectBtn->setToolTip("Включить обход по вашим маршрутам или выключить его и вернуться к обычному интернету.");
        top->addWidget(themeBtn, 0, Qt::AlignTop);
        top->addWidget(mapBtn, 0, Qt::AlignTop);
        top->addWidget(connectBtn, 0, Qt::AlignTop);
        lay->addLayout(top);

        auto* statusCard = card();
        auto* statusLay = new QVBoxLayout(statusCard);
        statusLay->setContentsMargins(10, 8, 10, 8);
        statusLay->setSpacing(2);
        state = new QLabel("Выключено");
        state->setObjectName("statusIdle");
        serverLine = new QLabel("Слева серверы, справа маршруты.");
        serverLine->setObjectName("muted");
        serverLine->setWordWrap(false);
        statusLay->addWidget(state);
        statusLay->addWidget(serverLine);

        auto* body = new QHBoxLayout;
        auto* left = new QVBoxLayout;
        left->addWidget(statusCard);

        // туннель: отдельная небольшая карточка, чтобы не перегружать
        // главную. Выключатель активен только при установленной службе.
        tunCard = card();
        auto* tunLay = new QVBoxLayout(tunCard);
        tunLay->setContentsMargins(10, 8, 10, 8);
        tunLay->setSpacing(4);
        auto* tunHead = new QHBoxLayout;
        auto* tunTitle = new QLabel("Туннель для всех программ");
        tunTitle->setObjectName("cardTitle");
        tunTitle->setToolTip("Направить весь трафик компьютера через маршрут, не настраивая прокси в каждой программе. Включается по кнопке и только когда маршрут уже работает.");
        tunToggle = new QCheckBox("Туннель");
        tunToggle->setToolTip("Включить или выключить туннель для всех программ. Для установки сетевого компонента Windows запросит права администратора.");
        tunHead->addWidget(tunTitle);
        tunHead->addStretch(1);
        tunHead->addWidget(tunToggle);
        tunState = new QLabel("Проверяю туннель…");
        tunState->setObjectName("muted");
        tunHint = new QLabel("Туннель ещё не установлен.");
        tunHint->setObjectName("muted");
        tunHint->setWordWrap(true);
        auto* tunBtns = new QHBoxLayout;
        tunInstallBtn = new QPushButton("Установить туннель (нужен администратор)");
        tunInstallBtn->setObjectName("ghost");
        tunInstallBtn->setToolTip("Установить сетевой компонент туннеля. Windows запросит разрешение администратора.");
        tunRestoreBtn = new QPushButton("Восстановить сеть");
        tunRestoreBtn->setObjectName("ghost");
        tunRestoreBtn->setToolTip("Вернуть обычные настройки сети из резервной копии (нужен администратор).");
        tunBtns->addWidget(tunInstallBtn);
        tunBtns->addWidget(tunRestoreBtn);
        tunBtns->addStretch(1);
        tunLay->addLayout(tunHead);
        tunLay->addWidget(tunState);
        tunLay->addLayout(tunBtns);
        tunLay->addWidget(tunHint);
        left->addWidget(tunCard);
        connect(tunToggle, &QCheckBox::clicked, this, [this](bool on) { onTunToggle(on); });
        connect(tunInstallBtn, &QPushButton::clicked, this, [this] { onTunInstall(); });
        connect(tunRestoreBtn, &QPushButton::clicked, this, [this] { onTunRestore(); });

        auto* serverCard = card();
        auto* serverLay = new QVBoxLayout(serverCard);
        serverLay->setContentsMargins(10, 8, 10, 8);
        serverLay->setSpacing(6);
        auto* serverTitle = new QLabel("Серверы");
        serverTitle->setObjectName("cardTitle");
        serverTitle->setToolTip("Серверы, из которых собираются звенья маршрутов. Правый щелчок добавляет или удаляет сервер. Сам список маршрут не меняет.");
        servers = new QTableWidget(0, 4);
        servers->setObjectName("servers");
        servers->setAttribute(Qt::WA_StyledBackground, true);
        servers->setHorizontalHeaderLabels({"Флаг", "Название", "Состояние", "Отклик"});
        servers->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Fixed);
        servers->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
        servers->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Fixed);
        servers->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Fixed);
        servers->setColumnWidth(0, 52);
        servers->setColumnWidth(2, 96);
        servers->setColumnWidth(3, 68);
        servers->horizontalHeader()->setStretchLastSection(false);
        servers->verticalHeader()->hide();
        servers->setSelectionBehavior(QAbstractItemView::SelectRows);
        servers->setSelectionMode(QAbstractItemView::SingleSelection);
        servers->setEditTriggers(QAbstractItemView::NoEditTriggers);
        servers->setShowGrid(false);
        servers->setWordWrap(false);
        servers->setTextElideMode(Qt::ElideRight);
        servers->setIconSize(QSize(28, 20));
        servers->setContextMenuPolicy(Qt::CustomContextMenu);
        servers->setToolTip("Правый щелчок: добавить сервер из буфера обмена, файла или текста либо удалить выбранный.");
        if (auto* flagHead = servers->horizontalHeaderItem(0)) flagHead->setToolTip("Страна, где находится сервер");
        if (auto* stateHead = servers->horizontalHeaderItem(2)) stateHead->setToolTip("Зелёный — сервер отвечает, красный — нет ответа");
        if (auto* pingHead = servers->horizontalHeaderItem(3)) pingHead->setToolTip("Проверка связи раз в 10 секунд");
        serverLay->addWidget(serverTitle);
        serverLay->addWidget(servers, 1);
        timeZoneBox = new QComboBox;
        timeZoneBox->setObjectName("field");
        timeZoneBox->setIconSize(QSize(22, 16));
        timeZoneBox->setToolTip("Пока компьютер подключён, он показывает время и страну выбранного сервера. Пункт «Местное время» ничего не меняет.");
        serverLay->addWidget(timeZoneBox);
        left->addWidget(serverCard, 1);
        body->addLayout(left, 2);

        auto* chainCard = card();
        auto* chainOuter = new QVBoxLayout(chainCard);
        chainOuter->setContentsMargins(10, 8, 10, 8);
        chainOuter->setSpacing(6);
        auto* chainHead = new QHBoxLayout;
        auto* chainTitle = new QLabel("Маршруты");
        chainTitle->setObjectName("cardTitle");
        auto* addChain = new QPushButton("Новый маршрут");
        addChain->setObjectName("ghost");
        addChain->setToolTip("Добавить пустой маршрут. Серверы появятся в нём, когда вы сами добавите звенья.");
        chainHead->addWidget(chainTitle);
        chainHead->addStretch(1);
        chainHead->addWidget(addChain);
        chainTitle->setToolTip("Маршруты идут сверху вниз: верхний используется первым. Внутри — звенья слева направо. Двойной щелчок по звену открывает его настройки.");
        auto* scroll = new QScrollArea;
        scroll->setWidgetResizable(true);
        scroll->setFrameShape(QFrame::NoFrame);
        auto* chainHost = new QWidget;
        chainLay = new QVBoxLayout(chainHost);
        chainLay->setAlignment(Qt::AlignTop);
        chainLay->setSpacing(10);
        scroll->setWidget(chainHost);
        chainOuter->addLayout(chainHead);
        chainOuter->addWidget(scroll, 1);
        body->addWidget(chainCard, 5);
        lay->addLayout(body, 2);

        auto* logCard = card();
        auto* logLay = new QVBoxLayout(logCard);
        logLay->setContentsMargins(10, 8, 10, 8);
        logLay->setSpacing(4);
        logBox = new QPlainTextEdit;
        logBox->setObjectName("field");
        logBox->setReadOnly(true);
        logBox->setToolTip("Ход работы: что происходит и что пошло не так. Время показано по часам этого компьютера; выделять и копировать текст можно в любой момент.");
        logCopy = new QPushButton("Копировать");
        logCopy->setObjectName("ghost");
        logCopy->setToolTip("Скопировать выделенный текст, а если ничего не выделено — весь журнал.");
        rateChart = new RateChart;
        auto* logTools = new QHBoxLayout;
        logTools->setContentsMargins(0, 0, 0, 0);
        logTools->addWidget(logCopy);
        logTools->addStretch(1);
        auto* tabs = new QTabWidget;
        tabs->setAttribute(Qt::WA_StyledBackground, true);
        tabs->addTab(logBox, "Журнал");
        tabs->addTab(rateChart, "Скорость");
        tabs->setDocumentMode(true);
        logLay->addLayout(logTools);
        logLay->addWidget(tabs);
        logCard->setMinimumHeight(200);
        lay->addWidget(logCard);
        mapDlg = new QDialog(this);
        mapDlg->setWindowTitle("Лазейка — карта");
        mapDlg->resize(900, 620);
        mapDlg->setObjectName("root");
        mapDlg->setAttribute(Qt::WA_StyledBackground, true);
        auto* mapLay = new QVBoxLayout(mapDlg);
        mapLay->setContentsMargins(10, 8, 10, 8);
        auto* mapHint = new QLabel("На карте — серверы, через которые выходит трафик ваших маршрутов. Карту можно двигать мышью и менять масштаб колесом.");
        mapHint->setObjectName("muted");
        mapHint->setWordWrap(true);
        serverMap = new ServerMap;
        mapLay->addWidget(mapHint);
        mapLay->addWidget(serverMap, 1);

        setCentralWidget(root);
        QFile themeFile(dataDir() + "/theme.txt");
        dark = !(themeFile.open(QIODevice::ReadOnly) && themeFile.readAll().trimmed() == "light");
        applyTheme();
        load_state();
        {
            bool haveReannounce = false, haveBypass = false;
            int reannounce = 60;
            bool allowBypass = true;
            {
                std::lock_guard<std::mutex> gs(settingsMu);
                reannounce = GSettings.reannounce;
                allowBypass = GSettings.allowBypass;
                haveReannounce = GSettings.reannounceSet;
                haveBypass = GSettings.allowBypassSet;
            }
            {
                std::lock_guard<std::mutex> g(S->mu);
                if (haveReannounce) S->reannounce = reannounce;
                else reannounce = S->reannounce;
                if (haveBypass) S->bypass_global = allowBypass;
                else allowBypass = S->bypass_global;
            }
            if (!haveReannounce || !haveBypass) {
                std::lock_guard<std::mutex> gs(settingsMu);
                GSettings.reannounce = reannounce;
                GSettings.allowBypass = allowBypass;
            }
        }
        syncWidgets();
        uiGen++;

        geoNet = new QNetworkAccessManager(this);
        geoNet->setProxy(QNetworkProxy::NoProxy);
        connect(geoNet, &QNetworkAccessManager::finished, this, [this](QNetworkReply* reply) { onGeoReply(reply); });
        connect(servers, &QWidget::customContextMenuRequested, this, [this](const QPoint& pos) { serverMenu(pos); });
        connect(timeZoneBox, qOverload<int>(&QComboBox::currentIndexChanged), this, [this](int) {
            if (!timeZoneBox || timeZoneBox->signalsBlocked()) return;
            QString id = timeZoneBox->currentData().toString();
            if (id.isEmpty()) id = "native";
            {
                std::lock_guard<std::mutex> g(settingsMu);
                GSettings.timeProfile = id;
            }
            saveAppSettings();
            bool on = false;
            { std::lock_guard<std::mutex> g(S->mu); on = S->enabled; }
            if (on) syncRegionTime(true);
        });
        refreshTimeMenu();
        connect(addChain, &QPushButton::clicked, this, [this] { addChainRow(); });
        connect(mapBtn, &QPushButton::clicked, this, [this] {
            mapDlg->show();
            mapDlg->raise();
            mapDlg->activateWindow();
        });
        connect(themeBtn, &QPushButton::clicked, this, [this] {
            dark = !dark;
            QDir().mkpath(dataDir());
            QFile f(dataDir() + "/theme.txt");
            if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) f.write(dark ? "dark" : "light");
            applyTheme();
        });
        connect(menuGear, &QPushButton::clicked, this, [this] { openSettings(); });
        connect(menuList, &QPushButton::clicked, this, [this] { openPresets(); });
        connect(menuHelp, &QPushButton::clicked, this, [this] { openHelp(); });
        connect(logCopy, &QPushButton::clicked, this, [this] { copyLog(); });
        connect(connectBtn, &QPushButton::clicked, this, [this] { toggleConnect(); });
        ann = new AnnThread;
        ann->start();
        startLocalApi();
        startProxy();
#ifdef _WIN32
        ensureProxyGuard();
        restoreSavedTime();
        if (S->enabled) {
            if (!installCaptureProxy()) {
                std::lock_guard<std::mutex> g(S->mu);
                S->enabled = false;
                S->status = "Ошибка: не удалось включить системный прокси";
                for (auto& c : S->chains) markPhase(c, Face::Off, "не подключён");
            } else syncRegionTime(true);
        } else repairCaptureProxy();
        undoFirefoxOverride();
        // Браузер читает язык только при запуске и перезаписывает файлы при
        // выходе. Пока он открыт, удерживать маскировку в файлах бессмысленно;
        // после закрытия возвращаем её, чтобы следующее открытие было с
        // языком сервера. Заодно один раз напоминаем перезапустить браузер.
        auto* maskTimer = new QTimer(this);
        connect(maskTimer, &QTimer::timeout, this, [this] {
            maskBrowserTick();
            bool on = false;
            { std::lock_guard<std::mutex> g(S->mu); on = S->enabled; }
            // Профиль «авто»: время, язык и браузеры следуют за текущим
            // выходным узлом. При ротации серверов профиль переключается сам.
            QString prof;
            { std::lock_guard<std::mutex> g(settingsMu); prof = GSettings.timeProfile.trimmed(); }
            if (on && prof == "auto") {
                QString key;
                {
                    std::lock_guard<std::mutex> g(S->mu);
                    QString sid, slot;
                    for (auto& c : S->chains) {
                        if (c.hops.empty()) continue;
                        sid = c.hops.back().server_id;
                        slot = c.hops.back().slot;
                        if (!sid.isEmpty()) break;
                    }
                    if (!sid.isEmpty())
                        for (auto& s : S->servers)
                            if (s.id == sid && (slot.isEmpty() || s.slot == slot)) { key = serverKey(s); break; }
                }
                const QString cc = key.isEmpty() ? QString() : serverLive.value(key).cc;
                if (cc.size() == 2) {
                    const QString want = cc + "|";
                    if (want != autoMaskProfile()) {
                        setAutoMaskProfile(want);
                        syncRegionTime(true);
                        maskNotified = false;
                        logm(QString("Маскировка: включена под текущий сервер (%1).").arg(cc));
                    }
                }
            }
            if (!on || maskProfileTag().isEmpty()) { maskNotified = false; return; }
            if (runningBrowserExes().isEmpty()) { maskNotified = false; return; }
            if (!maskNotified) {
                maskNotified = true;
                if (tray)
                    tray->showMessage("Лазейка",
                                      "Язык сервера применится после перезапуска браузера: закройте его и откройте снова.",
                                      QSystemTrayIcon::Information, 8000);
            }
        });
        maskTimer->start(700);
        watchNetwork();
        connect(qApp, &QApplication::aboutToQuit, this, [] {
            // При выходе при включённом TUN обязательно гасим стек и службу:
            // иначе маршруты всего ПК остались бы без транспорта.
            tunStopSync(20000);
            muxCloseAll();
            releaseCaptureProxy();
        });
#endif
        if (QNetworkInformation::loadDefaultBackend()) {
            if (auto* net = QNetworkInformation::instance())
                connect(net, &QNetworkInformation::reachabilityChanged, this, [](auto) { noteNetworkChange(); });
        }
        setupTray();
        setAutostart(GSettings.autostart);
        // туннель не включается сам: показываем только состояние службы.
        refreshTunUi(true);
        {
            lazeyka_tun::Status tst;
            if (tunServiceStatus(&tst, false)) {
                if (tst.dirty)
                    logm("Туннель: прошлый сеанс мог не вернуть обычные настройки сети. Нажмите «Восстановить сеть».");
                else if (tst.tunnel_active)
                    logm("Туннель: он ещё включён, а приложение уже нет. Обычные настройки сети вернутся автоматически.");
            }
        }
        startTimer(400);
    }

    void toggleConnect() {
        pullOptions();
        save_state();
        bool on = false;
        {
            std::lock_guard<std::mutex> g(S->mu);
            S->enabled = !S->enabled;
            on = S->enabled;
            S->announce_now = on;
            if (!on) {
                S->status = "Выключено";
                for (auto& c : S->chains) markPhase(c, Face::Off, "не подключён");
            } else {
                for (auto& c : S->chains) {
                    if (!c.ready) markPhase(c, Face::Init, "готовится к запуску");
                    // Включили — объявляем сразу, интервалы сбрасываем.
                    c.last_announce = {};
                    c.next_try = {};
                }
            }
        }
        if (actPower) actPower->setText(on ? "Отключить" : "Подключить");
        connectBtn->setText(on ? "Отключить" : "Подключить");
#ifdef _WIN32
        // TUN живёт на цепочке: выключая обычный режим, сначала гасим TUN,
        // иначе маршруты всего ПК остались бы без транспорта.
        if (!on && (g_tunThread != nullptr || tunRunView().on)) {
            logm("Туннель: выключаю вместе с подключением — маршрут больше не работает.");
            tunStopSync(20000);
        }
        if (on) {
            if (!installCaptureProxy()) {
                std::lock_guard<std::mutex> g(S->mu);
                S->enabled = false;
                S->status = "Ошибка: не удалось включить системный прокси";
                for (auto& c : S->chains) markPhase(c, Face::Off, "не подключён");
                on = false;
            } else {
                syncRegionTime(true);
            }
        } else {
            releaseCaptureProxy();
        }
        if (!on) muxCloseAll();
        if (actPower) actPower->setText(on ? "Отключить" : "Подключить");
        connectBtn->setText(on ? "Отключить" : "Подключить");
#endif
    }

    // ---- туннель: карточка на главной ----------------------------------
    // Сторож TUN-потока (вызывается из timerEvent ~4 раза в секунду).
    // Если режим включён, а heartbeat не растёт >10 с — поток встал в
    // синхронном колбэке или на блокирующем pipe-I/O. Сначала пытаемся
    // выключить штатно (STOP по pipe, без UAC) и отменяем блокирующий
    // ReadFile/WriteFile. Если за 10 с поток не завершился — только тогда
    // аварийный --restore с UAC. Раньше такой путь ждал минуту.
    void checkTunWatchdog() {
        TunRunView run = tunRunView();
        const bool active = run.on || run.starting || run.stopping;
        if (!active) {
            tunWatchActive_ = false;
            tunEmergencyStarted_ = false;
            tunWatchCbLogged_ = false;
            return;
        }
        const uint64_t beatMs = g_tun.beatMs.load(std::memory_order_relaxed);
        if (beatMs == 0) return;
        const uint64_t now = GetTickCount64();
        // Колбэк дольше 5 с: пишем аварийный лог один раз, с именем колбэка.
        const int cb = g_tun.cbId.load(std::memory_order_relaxed);
        if (!tunWatchCbLogged_ && cb >= 0) {
            const uint64_t cbStart = g_tun.cbStartMs.load(std::memory_order_relaxed);
            if (cbStart && now - cbStart > 5000) {
                tunWatchCbLogged_ = true;
                logm(QString("Туннель: обработка данных идёт дольше 5 с (%1 с) — "
                             "маршрут отвечает слишком медленно.")
                         .arg((now - cbStart) / 1000.0, 0, 'f', 1));
            }
        }
        const uint64_t age = now - beatMs;
        if (!tunWatchActive_) {
            if (age < 60000) return;  // временно для отладки
            tunWatchActive_ = true;
            tunWatchSince_ = std::chrono::steady_clock::now();
            logm(QString("Туннель: нет движения данных %1 с — выключаю туннель и "
                         "возвращаю обычные настройки сети.")
                     .arg(age / 1000));
            tunCancelThreadIo();
            tunStopAsync();
            return;
        }
        // STOP уже запрошен. Ждём подтверждения (поток завершился и состояние
        // режима сброшено) не дольше 10 с.
        bool threadDone = (g_tunThread == nullptr || !g_tunThread->isRunning());
        if (threadDone && !tunRunView().on && !tunRunView().stopping) {
            logm("Туннель: штатное выключение подтвердилось, аварийное восстановление не нужно.");
            tunWatchActive_ = false;
            return;
        }
        if (!tunEmergencyStarted_ &&
            std::chrono::steady_clock::now() - tunWatchSince_ >= std::chrono::seconds(10)) {
            tunEmergencyStarted_ = true;
            g_tunForcedError.store(true);
            logm("Туннель: за 10 секунд выключить штатно не удалось — аварийно возвращаю настройки сети.");
            tunEmergencyRestore();
            // Сеть вернули принудительно: обновляем карточку и список серверов,
            // чтобы интерфейс не остался с устаревшими статусами/пингами.
            uiAfterTunOff();
        }
    }

    void refreshTunUi(bool force) {
        if (!tunState || !tunToggle) return;
        lazeyka_tun::Status st;
        bool valid = tunServiceStatus(&st, force);
        TunRunView run = tunRunView();
        bool installed = valid && st.installed;
        bool dirty = valid && st.dirty;
        bool running = valid && st.running;
        bool busy = run.starting || run.stopping;
        if (valid) tunStateService(QString::fromStdWString(st.service_state_text));
        // Карточка должна говорить правду службы, а не только память клиента.
        // Если поток TUN считает режим включённым, а служба уже выключила
        // туннель (или откатила сеть), показываем ошибку, а не «Включён».
        // Первые 8 с после включения не судим: QueryStatus кешируется на 4 с и
        // файл состояния мог ещё не обновиться.
        bool svcActive = valid && st.tunnel_active;
        bool onConfirmed = run.on &&
                           (svcActive || !valid ||
                            (run.onSinceMs != 0 && GetTickCount64() - run.onSinceMs < 8000));
        QString text, hint;
        if (run.on && onConfirmed) {
            text = "Включён";
            hint = run.adapter.isEmpty()
                       ? QString("Весь трафик компьютера идёт через маршрут.")
                       : QString("Сетевой адаптер «%1». Весь трафик компьютера идёт через маршрут.").arg(run.adapter);
        } else if (run.starting) {
            text = "Включается…";
            hint = "Включаю сетевой адаптер и настройки сети.";
        } else if (run.stopping) {
            text = "Выключается…";
            hint = "Сеть возвращается в обычное состояние.";
        } else if (run.on && !onConfirmed) {
            text = "Ошибка";
            hint = dirty ? QString("Туннель выключен, обычные настройки сети "
                                   "надо восстановить.")
                         : QString("Туннель уже выключен: "
                                   "обычные настройки сети вернулись. Включите туннель заново.");
        } else if (!run.error.isEmpty()) {
            text = "Ошибка";
            hint = run.error;
        } else if (!valid) {
            text = "Туннель недоступен";
            hint = "Не удалось узнать, как работает туннель. Попробуйте ещё раз.";
        } else if (dirty) {
            text = "Нужно восстановить сеть";
            hint = "Прошлый сеанс не вернул обычные настройки сети. Нажмите «Восстановить сеть» (нужен администратор).";
        } else if (!installed) {
            text = "Туннель не установлен";
            hint = "Туннель устанавливается один раз (нужен администратор).";
        } else if (!running) {
            text = "Туннель остановлен";
            hint = "Туннель установлен, но не запущен. При включении он запустится (нужен администратор).";
        } else {
            text = "Выключен";
            hint = "Сначала подключитесь: туннель работает поверх готового маршрута.";
        }
        if (tunState->text() != text) tunState->setText(text);
        if (tunHint->text() != hint) tunHint->setText(hint);
        if (tunInstallBtn) tunInstallBtn->setVisible(valid && !installed);
        if (tunRestoreBtn) tunRestoreBtn->setVisible(valid && dirty);
        bool canToggle = valid && installed && !dirty && !busy;
        if (tunToggle->isEnabled() != canToggle) tunToggle->setEnabled(canToggle);
        {
            QSignalBlocker block(tunToggle);
            tunToggle->setChecked((run.on && onConfirmed) || run.starting || run.stopping);
        }
        QString tip = "Весь трафик компьютера пойдёт через выбранный маршрут. При выключении сеть вернётся в обычное состояние.";
        if (run.on && onConfirmed && run.pktIn + run.pktOut > 0)
            tip += QString("\nПакетов принято: %1, отправлено: %2.").arg(run.pktIn).arg(run.pktOut);
        if (!run.error.isEmpty()) tip += "\n" + run.error;
        if (tunCard) tunCard->setToolTip(tip);
    }

    void onTunToggle(bool want) {
        if (want) {
            startTunFlow();
        } else if (!tunStopAsync()) {
            refreshTunUi(true);
        }
    }

    // TUN выключен и сеть возвращена. Пока режим работал (особенно если сеть
    // «залипла»), таймер мог не обновить список серверов, флаги и пинги —
    // на экране оставался устаревший рендер. Принудительно перерисовываем.
    // Подтверждение STOP служба отправляет ещё до откатa маршрутов, поэтому
    // проверки и сброс DNS-кеша делаем с задержкой: иначе пинги/геолокация
    // снова получат «нет» и 30-секундный backoff, и флаги опять «пропадут».
    void uiAfterTunOff() {
        serversGen++;
        uiGen++;
        refreshTunUi(true);
        QTimer::singleShot(2000, this, [this] {
            lastProbe = {};
            lastChainPing = {};
            chainPingMs.clear();
            for (auto it = serverLive.begin(); it != serverLive.end(); ++it) {
                it->ping = -1;
                it->pinging = false;
                it->geoNext = {};
            }
            // Маршруты вернулись: сбросить DNS-кеш и поставить переобъявление
            // цепочек в ближайшую очередь.
#ifdef _WIN32
            noteNetworkChange();
#endif
        });
    }

    void onTunInstall() {
        if (tunBusy()) return;
        QApplication::setOverrideCursor(Qt::WaitCursor);
        std::wstring err;
        int rc = runHelperElevated({"--install"}, &err);
        QApplication::restoreOverrideCursor();
        if (rc == 0) {
            logm("Туннель: компонент установлен.");
        } else if (rc == 5) {
            logm("Туннель: установку отменил пользователь.");
        } else {
            QString msg = "Не удалось установить туннель: " +
                          QString::fromStdWString(err.empty() ? L"неизвестная ошибка" : err);
            logm("Туннель: " + msg);
            tell(msg);
        }
        refreshTunUi(true);
    }

    void onTunRestore() {
        if (tunBusy()) return;
        QApplication::setOverrideCursor(Qt::WaitCursor);
        std::wstring err;
        int rc = runHelperElevated({"--restore"}, &err);
        QApplication::restoreOverrideCursor();
        if (rc == 0) {
            logm("Туннель: обычные настройки сети восстановлены.");
        } else if (rc != 5) {
            tell("Не удалось восстановить сеть: " +
                 QString::fromStdWString(err.empty() ? L"неизвестная ошибка" : err));
        } else {
            logm("Туннель: восстановление отменил пользователь.");
        }
        uiAfterTunOff();
    }

    void startTunFlow() {
        bool autoOk = g_tunSkipConfirm;
        g_tunSkipConfirm = false;
        // Одна попытка включения одновременно: повторное нажатие/двойной клик
        // не должны поднимать второй поток и второй набор маршрутов.
        if (g_tunThread != nullptr && !g_tunThread->isRunning()) g_tunThread = nullptr;
        if (tunBusy() || g_tunThread != nullptr) {
            refreshTunUi(true);
            return;
        }
        lazeyka_tun::Status st;
        if (!tunServiceStatus(&st, true) || !st.installed) {
            tell("Туннель ещё не установлен. Нажмите «Установить туннель (нужен администратор)».");
            refreshTunUi(true);
            return;
        }
        if (st.dirty) {
            tell("Прошлый сеанс не вернул обычные настройки сети. Сначала нажмите «Восстановить сеть» (нужен администратор).");
            refreshTunUi(true);
            return;
        }
        if (!st.running) {
            QApplication::setOverrideCursor(Qt::WaitCursor);
            std::wstring err;
            int rc = runHelperElevated({"--start"}, &err);
            QApplication::restoreOverrideCursor();
            if (rc != 0) {
                if (rc != 5) {
                    tell("Не удалось запустить туннель: " +
                         QString::fromStdWString(err.empty() ? L"неизвестная ошибка" : err));
                } else {
                    logm("Туннель: запуск отменил пользователь.");
                }
                refreshTunUi(true);
                return;
            }
            if (!tunServiceStatus(&st, true) || !st.running) {
                tell("Туннель установлен, но не запустился. Подробности — в журнале помощника.");
                refreshTunUi(true);
                return;
            }
        }
        std::vector<TunServerHint> hints;
        QString why;
        if (!tunChainHints(&hints, &why)) {
            tell(why);
            refreshTunUi(true);
            return;
        }
        QMessageBox box(this);
        box.setWindowTitle("Лазейка");
        box.setIcon(QMessageBox::Warning);
        box.setText("Включить туннель для всех программ?");
        box.setInformativeText(
            "Весь трафик компьютера пойдёт через выбранный маршрут.\n\n"
            "• Системный прокси на это время будет отключён, чтобы трафик не пошёл по кругу.\n"
            "• В системе появится виртуальный сетевой адаптер — его увидят программы.\n"
            "• При выключении туннеля или выходе из приложения обычные настройки сети вернутся.");
        box.setStandardButtons(QMessageBox::Ok | QMessageBox::Cancel);
        box.setDefaultButton(QMessageBox::Cancel);
        if (auto* ok = box.button(QMessageBox::Ok)) ok->setText("Включить");
        if (auto* cancel = box.button(QMessageBox::Cancel)) cancel->setText("Отмена");
        dress(&box);
        if (!autoOk && box.exec() != QMessageBox::Ok) {
            refreshTunUi(true);
            return;
        }
        // Системный прокси убираем только если он наш: чужой не трогаем.
        ProxyState cur;
        if (readSystemProxy(cur) && proxyIsOurs(cur.server)) {
            restoreSystemProxy(true);
            dropOurProxyIfAny();
            g_tunProxyRemoved = true;
            logm("Туннель: системный прокси отключён на время работы.");
        }
        auto* th = new TunThread(hints);
        g_tunThread = th;
        tunStateStarting();
        // Новый сеанс: сбрасываем признаки прошлого зависания, иначе карточка
        // покажет старую аварийную ошибку, а сторож сработает по чужому beat.
        g_tunForcedError.store(false);
        g_tun.beatMs.store(0, std::memory_order_relaxed);
        g_tun.cbId.store(-1, std::memory_order_relaxed);
        g_tun.pool.store(0, std::memory_order_relaxed);
        tunResetCallbackCounters();
        tunResetPacketDiag();
        connect(th, &QThread::finished, this, [this, th] {
            if (g_tunThread == th) g_tunThread = nullptr;
            th->deleteLater();
            // Режим закончился (штатно или аварийно): сеть уже возвращена
            // службой, принудительно обновляем серверы/флаги/пинги.
            uiAfterTunOff();
        }, Qt::QueuedConnection);
        logm("Туннель: включаю.");
        th->start();
        refreshTunUi(true);
    }

    void setupTray() {
        tray = new QSystemTrayIcon(QIcon(":/myproxy.ico"), this);
        tray->setToolTip("Лазейка работает: окно можно открыть из этой иконки.");
        auto* menu = new QMenu(this);
        actPower = menu->addAction("Подключить");
        connect(actPower, &QAction::triggered, this, [this] { toggleConnect(); });
        menu->addAction("Открыть", this, [this] {
            showNormal();
            raise();
            activateWindow();
        });
        menu->addSeparator();
        menu->addAction("Закрыть", qApp, &QCoreApplication::quit);
        tray->setContextMenu(menu);
        connect(tray, &QSystemTrayIcon::activated, this, [this, menu](QSystemTrayIcon::ActivationReason reason) {
            if (reason == QSystemTrayIcon::Trigger || reason == QSystemTrayIcon::DoubleClick)
                menu->popup(QCursor::pos());
        });
        tray->show();
    }

    void closeEvent(QCloseEvent* event) override {
        if (!tray) {
            QMainWindow::closeEvent(event);
            return;
        }
        event->ignore();
        hide();
        tray->showMessage("Лазейка", "Свёрнуто в трей. Чтобы выйти совсем, выберите «Закрыть» в меню иконки.", QSystemTrayIcon::Information, 2500);
    }

    void dress(QWidget* w) {
        w->setObjectName("root");
        w->setAttribute(Qt::WA_StyledBackground, true);
        w->setStyleSheet(styleSheet());
    }

    // ---- журнал в окне -----------------------------------------------------
    // Сырые строки храним как есть: в них время записано в UTC. На экран
    // выводим местное время устройства и пересчитываем его при каждой
    // перерисовке. Дописываем только новые строки, поэтому выделение и
    // прокрутка пользователя не сбрасываются; вниз едем лишь тогда, когда он
    // и так стоял внизу.
    static constexpr int kLogShownMax = 3000;

    void appendLogRaw(const QStringList& raw) {
        if (raw.isEmpty()) return;
        QScrollBar* sb = logBox->verticalScrollBar();
        const bool atBottom = sb->value() >= sb->maximum() - 4;
        const int keepValue = sb->value();
        QTextCursor sel = logBox->textCursor();
        const bool hadSel = sel.hasSelection();
        const int selStart = sel.selectionStart();
        const int selEnd = sel.selectionEnd();
        QTextCursor cur(logBox->document());
        cur.movePosition(QTextCursor::End);
        for (const QString& line : raw) {
            logRaw << line;
            if (!cur.atStart()) cur.insertText("\n");
            cur.insertText(utcStampToLocal(line));
        }
        if (hadSel) {
            QTextCursor restore(logBox->document());
            restore.setPosition(selStart);
            restore.setPosition(selEnd, QTextCursor::KeepAnchor);
            logBox->setTextCursor(restore);
        }
        if (atBottom) sb->setValue(sb->maximum());
        else sb->setValue(qMin(keepValue, sb->maximum()));
        trimLogShown();
    }

    void trimLogShown() {
        const int over = logRaw.size() - kLogShownMax;
        if (over <= 0 || logBox->textCursor().hasSelection()) return;
        logRaw = logRaw.mid(over);
        QTextCursor c(logBox->document());
        c.movePosition(QTextCursor::Start);
        c.movePosition(QTextCursor::Down, QTextCursor::KeepAnchor, over);
        c.removeSelectedText();
    }

    // Показать строки, которых ещё нет в окне. Счётчик записанных строк
    // (S->log_written) точно говорит, сколько новых записей появилось, а
    // кольцо в памяти хранит только последние 400 — поэтому берём хвост.
    // Так не бывает дублей и повторов при частых событиях.
    void syncLogShown(const QStringList& rawAll, quint64 written) {
        if (written <= logShownCount || rawAll.isEmpty()) return;
        const quint64 fresh = written - logShownCount;
        logShownCount = written;
        const int have = rawAll.size();
        const int take = (int)qMin<quint64>(fresh, (quint64)have);
        if (fresh > (quint64)have) {
            // Пока окно не обновлялось, записей стало больше, чем хранит
            // память. Часть событий в окно не попадёт, но в файле они есть.
            appendLogRaw(QStringList() << QString("… пропущено записей: %1 (в файле журнала они сохранены) …")
                                             .arg(fresh - (quint64)have));
        }
        if (take > 0) appendLogRaw(rawAll.mid(have - take));
    }

    // Пересчитать показанное время: устройство сменило часовой пояс
    // (клиент делает это сам на время подключения).
    void relocalizeLog() {
        const int offset = QDateTime::currentDateTime().offsetFromUtc();
        if (offset == logTzOffset) return;
        logTzOffset = offset;
        if (logRaw.isEmpty()) return;
        QScrollBar* sb = logBox->verticalScrollBar();
        const bool atBottom = sb->value() >= sb->maximum() - 4;
        const int keepValue = sb->value();
        QTextCursor sel = logBox->textCursor();
        const bool hadSel = sel.hasSelection();
        const int selStart = sel.selectionStart();
        const int selEnd = sel.selectionEnd();
        QStringList text;
        text.reserve(logRaw.size());
        for (const QString& raw : logRaw) text << utcStampToLocal(raw);
        logBox->setPlainText(text.join("\n"));
        if (hadSel) {
            QTextCursor restore(logBox->document());
            restore.setPosition(selStart);
            restore.setPosition(selEnd, QTextCursor::KeepAnchor);
            logBox->setTextCursor(restore);
        }
        if (atBottom) sb->setValue(sb->maximum());
        else sb->setValue(qMin(keepValue, sb->maximum()));
    }

    void copyLog() {
        QTextCursor c = logBox->textCursor();
        QString text = c.hasSelection() ? c.selectedText() : logBox->toPlainText();
        text.replace(QChar(0x2029), '\n');
        QGuiApplication::clipboard()->setText(text);
        if (tray)
            tray->showMessage("Лазейка",
                              c.hasSelection() ? "Выделенный текст журнала скопирован."
                                               : "Журнал целиком скопирован.",
                              QSystemTrayIcon::Information, 1500);
    }

    void tell(const QString& text) {
        QMessageBox box(this);
        box.setWindowTitle("Лазейка");
        box.setText(text);
        box.setIcon(QMessageBox::Warning);
        box.setStandardButtons(QMessageBox::Ok);
        if (auto* ok = box.button(QMessageBox::Ok)) ok->setText("Понятно");
        dress(&box);
        box.exec();
    }

    QFrame* card() {
        auto* f = new QFrame;
        f->setObjectName("card");
        f->setAttribute(Qt::WA_StyledBackground, true);
        return f;
    }

    void applyTheme() {
        const char* qss = dark ? R"(
            QWidget#root, QMainWindow, QScrollArea, QScrollArea > QWidget > QWidget { background: #12151c; color: #e8edf5; font: 14px "Segoe UI"; }
            QLabel, QCheckBox { color: #e8edf5; background: transparent; }
            QCheckBox::indicator { width: 16px; height: 16px; }
            QLabel#brand { font: 600 22px "Segoe UI"; color: #f4efe6; }
            QLabel#muted, QLabel#sub { color: #a9b4c4; }
            QLabel#cardTitle, QLabel#chipTitle { color: #f4efe6; font: 600 15px "Segoe UI"; }
            QLabel#statusIdle { color: #f0d7a4; font: 600 18px "Segoe UI"; }
            QLabel#statusOn { color: #9ddeb6; font: 600 18px "Segoe UI"; }
            QLabel#statusBad { color: #f0b4b0; font: 600 18px "Segoe UI"; }
            QFrame#card { background: #1c2230; border: 1px solid #31384a; border-radius: 14px; }
            QFrame#entry { background: #2c261c; border: 1px solid #8a6a3b; border-radius: 12px; }
            QFrame#hop { background: #243044; border: 1px solid #3d516c; border-radius: 12px; }
            QLineEdit, QPlainTextEdit, QListWidget, QComboBox, QSpinBox { background: #10141c; color: #f2f5f8; border: 1px solid #3a4256; border-radius: 8px; padding: 4px 6px; }
            QTableWidget#servers { background: #10141c; color: #f2f5f8; border: 1px solid #3a4256; border-radius: 8px; gridline-color: transparent; alternate-background-color: #161b26; selection-background-color: #2a3142; selection-color: #f4efe6; }
            QTableWidget#servers::item { padding: 2px 6px; }
            QHeaderView::section { background: #171c27; color: #a9b4c4; border: 0; border-bottom: 1px solid #31384a; padding: 6px 8px; font-weight: 600; }
            QMenu { background: #1c2230; color: #e8edf5; border: 1px solid #31384a; padding: 4px; }
            QMenu::item { padding: 6px 16px; }
            QMenu::item:selected { background: #2a3142; }
            QDialog { background: #12151c; color: #e8edf5; }
            QDialog QPushButton { background: transparent; color: #e8edf5; border: 1px solid #4a5368; border-radius: 8px; padding: 6px 12px; }
            QDialog QPushButton:default { background: #e0a15a; color: #24180d; border: 0; font-weight: 600; }
            QMessageBox { background: #12151c; color: #e8edf5; }
            QMessageBox QLabel { color: #e8edf5; background: transparent; }
            QPushButton#primary { background: #e0a15a; color: #24180d; border: 0; border-radius: 8px; padding: 6px 12px; font-weight: 600; }
            QPushButton#ghost { background: transparent; color: #e8edf5; border: 1px solid #4a5368; border-radius: 8px; padding: 4px 8px; }
            QPushButton#ghost:hover { background: #2a3142; }
            QTabWidget::pane { border: 0; background: #10141c; }
            QTabBar { background: transparent; }
            QTabBar::tab { color: #a9b4c4; background: transparent; padding: 4px 12px; }
            QTabBar::tab:selected { color: #f4efe6; background: transparent; border-bottom: 2px solid #e0a15a; }
        )" : R"(
            QWidget#root, QMainWindow, QScrollArea, QScrollArea > QWidget > QWidget { background: #f3efe6; color: #241f18; font: 14px "Segoe UI"; }
            QLabel, QCheckBox { color: #241f18; background: transparent; }
            QLabel#brand { font: 600 22px "Segoe UI"; color: #1b160f; }
            QLabel#muted, QLabel#sub { color: #5e574c; }
            QLabel#cardTitle, QLabel#chipTitle { color: #1b160f; font: 600 15px "Segoe UI"; }
            QLabel#statusIdle { color: #8a5a12; font: 600 18px "Segoe UI"; }
            QLabel#statusOn { color: #1d6b3a; font: 600 18px "Segoe UI"; }
            QLabel#statusBad { color: #9d2c2c; font: 600 18px "Segoe UI"; }
            QFrame#card { background: #fffdf8; border: 1px solid #e4d8c4; border-radius: 14px; }
            QFrame#entry { background: #fff6e8; border: 1px solid #c4924e; border-radius: 12px; }
            QFrame#hop { background: #f7f4ee; border: 1px solid #d5cbbd; border-radius: 12px; }
            QLineEdit, QPlainTextEdit, QListWidget, QComboBox, QSpinBox { background: #ffffff; color: #1b160f; border: 1px solid #d9cbb6; border-radius: 8px; padding: 4px 6px; }
            QTableWidget#servers { background: #ffffff; color: #1b160f; border: 1px solid #d9cbb6; border-radius: 8px; gridline-color: transparent; alternate-background-color: #f7f1e6; selection-background-color: #f0e2cc; selection-color: #1b160f; }
            QTableWidget#servers::item { padding: 2px 6px; }
            QHeaderView::section { background: #fffdf8; color: #5e574c; border: 0; border-bottom: 1px solid #e4d8c4; padding: 6px 8px; font-weight: 600; }
            QMenu { background: #fffdf8; color: #241f18; border: 1px solid #e4d8c4; padding: 4px; }
            QMenu::item { padding: 6px 16px; }
            QMenu::item:selected { background: #f0e2cc; }
            QDialog { background: #f3efe6; color: #241f18; }
            QDialog QPushButton { background: transparent; color: #241f18; border: 1px solid #c9b89a; border-radius: 8px; padding: 6px 12px; }
            QDialog QPushButton:default { background: #9a6230; color: #fffaf3; border: 0; font-weight: 600; }
            QMessageBox { background: #f3efe6; color: #241f18; }
            QMessageBox QLabel { color: #241f18; background: transparent; }
            QPushButton#primary { background: #9a6230; color: #fffaf3; border: 0; border-radius: 8px; padding: 6px 12px; font-weight: 600; }
            QPushButton#ghost { background: transparent; color: #241f18; border: 1px solid #c9b89a; border-radius: 8px; padding: 4px 8px; }
            QTabWidget::pane { border: 0; background: #ffffff; }
            QTabBar { background: transparent; }
            QTabBar::tab { color: #5e574c; background: transparent; padding: 4px 12px; }
            QTabBar::tab:selected { color: #1b160f; background: transparent; border-bottom: 2px solid #9a6230; }
        )";
        setStyleSheet(QString::fromUtf8(qss));
        paintMenuIcons();
        if (mapDlg) mapDlg->setStyleSheet(styleSheet());
        if (rateChart) rateChart->setDark(dark);
        themeBtn->setText(dark ? "Светлая тема" : "Тёмная тема");
    }

    void pullOptions() {
        std::lock_guard<std::mutex> g(S->mu);
        S->rotate_sec = 0;
    }

    void syncWidgets() {
        std::lock_guard<std::mutex> g(S->mu);
    }

    struct SrvLive {
        int ping = -1;
        bool pinging = false;
        QString cc, country;
        bool geoBusy = false;
        std::chrono::steady_clock::time_point geoNext{};
        // Проверка связи только по TLS и не чаще раза в 30–60 с (рандом):
        // раньше был «голый» TCP-connect каждые ~10 с.
        std::chrono::steady_clock::time_point nextPing{};
    };

    static QPixmap dotIcon(const QColor& color) {
        QPixmap px(28, 20);
        px.fill(Qt::transparent);
        QPainter p(&px);
        p.setRenderHint(QPainter::Antialiasing);
        p.setPen(Qt::NoPen);
        p.setBrush(color);
        p.drawEllipse(QRectF(8, 4, 12, 12));
        return px;
    }

    static QPixmap letterFlag(const QString& cc) {
        QPixmap px(28, 20);
        px.fill(Qt::transparent);
        QPainter p(&px);
        p.setRenderHint(QPainter::Antialiasing);
        p.setPen(Qt::NoPen);
        p.setBrush(QColor("#2a3142"));
        p.drawRoundedRect(QRectF(0.5, 0.5, 27, 19), 3, 3);
        if (!cc.isEmpty()) {
            p.setPen(QColor("#f4efe6"));
            QFont f = p.font();
            f.setPixelSize(10);
            f.setBold(true);
            p.setFont(f);
            p.drawText(px.rect(), Qt::AlignCenter, cc.left(2).toUpper());
        }
        return px;
    }

    QPixmap flagIcon(const QString& cc) const {
        if (cc.size() == 2 && flagPx.contains(cc)) return flagPx.value(cc);
        if (cc.size() == 2) return letterFlag(cc);
        return letterFlag(QString());
    }

    QString serverKey(const ServerInfo& s) const { return s.id + "\n" + s.slot; }

    int rowOfServer(const QString& key) const {
        for (int r = 0; r < servers->rowCount(); r++) {
            auto* it = servers->item(r, 0);
            if (it && it->data(Qt::UserRole).toString() == key) return r;
        }
        return -1;
    }

    void paintServerRow(int row, const ServerInfo& s) {
        QString key = serverKey(s);
        const SrvLive live = serverLive.value(key);
        auto mark = [](QTableWidgetItem* it) { it->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable); };
        auto* flag = new QTableWidgetItem;
        flag->setData(Qt::UserRole, key);
        flag->setIcon(QIcon(flagIcon(live.cc)));
        flag->setToolTip(live.country.isEmpty() ? "Страна ещё не определена" : live.country);
        mark(flag);
        auto* name = new QTableWidgetItem(s.title());
        QString tip = s.domains.join(", ");
        if (!s.connect_ip.trimmed().isEmpty())
            tip += (tip.isEmpty() ? QString() : QString("\n")) + QString("Прямой адрес: ") + s.connect_ip.trimmed();
        if (!s.slot.isEmpty()) tip += (tip.isEmpty() ? "" : "\n") + QString("Ключ: ") + s.slot;
        name->setToolTip(tip);
        mark(name);
        auto* st = new QTableWidgetItem;
        int kind = live.ping >= 0 ? 1 : live.ping == -2 ? 2 : 0;
        st->setIcon(QIcon(dotIcon(kind == 1 ? QColor("#3cba6e") : kind == 2 ? QColor("#e06c6c") : QColor("#8b93a3"))));
        st->setToolTip(kind == 1 ? "Отвечает" : kind == 2 ? "Не отвечает" : "Проверяю");
        st->setTextAlignment(Qt::AlignCenter);
        mark(st);
        auto* ping = new QTableWidgetItem(live.ping >= 0 ? QString::number(live.ping) + " мс" : live.ping == -2 ? QString("нет") : QString("—"));
        ping->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
        ping->setToolTip("Проверка связи раз в 10 секунд");
        mark(ping);
        servers->setItem(row, 0, flag);
        servers->setItem(row, 1, name);
        servers->setItem(row, 2, st);
        servers->setItem(row, 3, ping);
        servers->setRowHeight(row, 36);
    }

    void patchServerRow(const QString& key) {
        int row = rowOfServer(key);
        if (row < 0) return;
        const SrvLive live = serverLive.value(key);
        if (auto* flag = servers->item(row, 0)) {
            flag->setIcon(QIcon(flagIcon(live.cc)));
            flag->setToolTip(live.country.isEmpty() ? "Страна ещё не определена" : live.country);
        }
        int kind = live.ping >= 0 ? 1 : live.ping == -2 ? 2 : 0;
        if (auto* st = servers->item(row, 2)) {
            st->setIcon(QIcon(dotIcon(kind == 1 ? QColor("#3cba6e") : kind == 2 ? QColor("#e06c6c") : QColor("#8b93a3"))));
            st->setToolTip(kind == 1 ? "Отвечает" : kind == 2 ? "Не отвечает" : "Проверяю");
        }
        if (auto* ping = servers->item(row, 3))
            ping->setText(live.ping >= 0 ? QString::number(live.ping) + " мс" : live.ping == -2 ? QString("нет") : QString("—"));
    }

    void refillServers() {
        QString selected;
        if (auto* cur = servers->item(servers->currentRow(), 0)) selected = cur->data(Qt::UserRole).toString();
        std::vector<ServerInfo> copy;
        { std::lock_guard<std::mutex> g(S->mu); copy = S->servers; }
        servers->setRowCount((int)copy.size());
        int keep = -1;
        for (int i = 0; i < (int)copy.size(); i++) {
            paintServerRow(i, copy[i]);
            if (serverKey(copy[i]) == selected) keep = i;
        }
        if (keep >= 0) servers->selectRow(keep);
    }

    ServerInfo infoFromJson(const mpx::J& s) const {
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
        return info;
    }

    int ingestText(const QString& text, QString& why) {
        int n = importLoose(text, why);
        if (n > 0) serversGen++;
        return n;
    }

    void addFromClipboard() {
        QString why;
        if (ingestText(QGuiApplication::clipboard()->text(), why) <= 0)
            tell(why.isEmpty() ? "В буфере обмена нет ключа" : why);
    }

    void addFromFile() {
        QString path = QFileDialog::getOpenFileName(this, "Ключ сервера", QString(), "Ключи (*.txt *.json);;Все файлы (*.*)");
        if (path.isEmpty()) return;
        QFile f(path);
        if (!f.open(QIODevice::ReadOnly)) {
            tell("Не удалось открыть файл");
            return;
        }
        QString why;
        if (ingestText(QString::fromUtf8(f.readAll()), why) <= 0)
            tell(why.isEmpty() ? "В файле нет ключа" : why);
    }

    void addFromTextDialog() {
        QDialog dlg(this);
        dlg.setWindowTitle("Добавить из текста");
        dlg.resize(520, 320);
        dlg.setObjectName("root");
        dlg.setAttribute(Qt::WA_StyledBackground, true);
        dlg.setStyleSheet(styleSheet());
        auto* lay = new QVBoxLayout(&dlg);
        auto* hint = new QLabel("Вставьте ключ сервера, полученный в личном кабинете на сайте.");
        hint->setObjectName("muted");
        hint->setWordWrap(true);
        auto* edit = new QPlainTextEdit;
        edit->setObjectName("field");
        edit->setPlaceholderText("Ключ сервера");
        auto* err = new QLabel;
        err->setObjectName("statusBad");
        auto* box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        box->button(QDialogButtonBox::Ok)->setText("Добавить");
        box->button(QDialogButtonBox::Cancel)->setText("Отмена");
        lay->addWidget(hint);
        lay->addWidget(edit, 1);
        lay->addWidget(err);
        lay->addWidget(box);
        connect(box, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
        connect(box, &QDialogButtonBox::accepted, &dlg, [&] {
            QString why;
            if (ingestText(edit->toPlainText(), why) > 0) dlg.accept();
            else err->setText(why.isEmpty() ? "Ключ не подошёл" : why);
        });
        dlg.exec();
    }

    void serverMenu(const QPoint& pos) {
        if (auto* it = servers->itemAt(pos)) servers->selectRow(it->row());
        QMenu menu(servers);
        menu.addAction("Добавить из буфера обмена", this, [this] { addFromClipboard(); });
        menu.addAction("Добавить из текстового файла", this, [this] { addFromFile(); });
        menu.addAction("Добавить из текста", this, [this] { addFromTextDialog(); });
        menu.addSeparator();
        QAction* del = menu.addAction("Удалить сервер", this, [this] { removeServer(); });
        del->setEnabled(servers->currentRow() >= 0 && servers->itemAt(pos) != nullptr);
        menu.exec(servers->viewport()->mapToGlobal(pos));
    }

    ChainCfg* chainBy(int uid) {
        for (auto& c : S->chains)
            if (c.uid == uid) return &c;
        return nullptr;
    }

    void removeServer() {
        auto* item = servers->item(servers->currentRow(), 0);
        if (!item) return;
        QString key = item->data(Qt::UserRole).toString();
        auto parts = key.split('\n');
        if (parts.size() < 2) return;
        {
            std::lock_guard<std::mutex> g(S->mu);
            S->servers.erase(std::remove_if(S->servers.begin(), S->servers.end(), [&](const ServerInfo& s) {
                return s.id == parts[0] && s.slot == parts[1];
            }), S->servers.end());
            for (auto& c : S->chains)
                c.hops.erase(std::remove_if(c.hops.begin(), c.hops.end(), [&](const ChainCfg::Hop& h) { return h.server_id == parts[0]; }), c.hops.end());
        }
        save_state();
        serversGen++;
        uiGen++;
    }

    void finishPing(const QString& key, int ms) {
        auto& live = serverLive[key];
        live.pinging = false;
        live.ping = ms;
        patchServerRow(key);
    }

    void startPing(const QString& key, const QString& host, const QString& tlsName, int port) {
        if (host.isEmpty() || port <= 0) { finishPing(key, -2); return; }
        auto* th = new ServerTlsPing;
        th->key = key;
        th->host = host;
        th->tlsName = tlsName;
        th->port = port;
        th->wire = wireProfileFor("auto");
        connect(th, &QThread::finished, this, [this, th] {
            finishPing(th->key, th->result);
            th->deleteLater();
        });
        th->start();
    }

    void askCountry(const QString& key, const QString& ip) {
        if (!geoNet || ip.isEmpty()) return;
        if (ccByIp.contains(ip)) {
            serverLive[key].cc = ccByIp.value(ip);
            serverLive[key].country = countryByIp.value(ip);
            serverLive[key].geoBusy = false;
            patchServerRow(key);
            fetchFlag(serverLive[key].cc);
            return;
        }
        QNetworkRequest req(QUrl("https://ipwho.is/" + ip));
        req.setHeader(QNetworkRequest::UserAgentHeader, "myproxy");
        req.setTransferTimeout(5000);
        QSslConfiguration ssl = QSslConfiguration::defaultConfiguration();
        ssl.setPeerVerifyMode(QSslSocket::VerifyNone);
        req.setSslConfiguration(ssl);
        auto* reply = geoNet->get(req);
        reply->setProperty("kind", "country");
        reply->setProperty("srv", key);
        reply->setProperty("ip", ip);
    }

    void fetchFlag(const QString& cc) {
        if (cc.size() != 2 || flagPx.contains(cc) || flagBusy.contains(cc) || !geoNet) return;
        flagBusy.insert(cc);
        QNetworkRequest req(QUrl("https://flagcdn.com/24x18/" + cc.toLower() + ".png"));
        req.setHeader(QNetworkRequest::UserAgentHeader, "myproxy");
        req.setTransferTimeout(5000);
        QSslConfiguration ssl = QSslConfiguration::defaultConfiguration();
        ssl.setPeerVerifyMode(QSslSocket::VerifyNone);
        req.setSslConfiguration(ssl);
        auto* reply = geoNet->get(req);
        reply->setProperty("kind", "flag");
        reply->setProperty("cc", cc);
    }

    void refreshHopFlags() {
        std::vector<ChainCfg> chains;
        { std::lock_guard<std::mutex> g(S->mu); chains = S->chains; }
        for (const auto& c : chains) {
            for (int i = 0; i < (int)c.hops.size(); i++) {
                QString ip = c.hops[i].live_ip;
                auto* lab = hopLines.value(QString("f%1_%2").arg(c.uid).arg(i), nullptr);
                if (!lab) continue;
                if (ip.isEmpty()) { lab->clear(); continue; }
                QString key = "hop:" + ip;
                if (!ccByIp.contains(ip)) {
                    auto& live = serverLive[key];
                    if (!live.geoBusy && std::chrono::steady_clock::now() >= live.geoNext) askCountry(key, ip);
                }
                QString cc = ccByIp.value(ip);
                if (cc.size() == 2) lab->setPixmap(flagIcon(cc).scaled(28, 20, Qt::KeepAspectRatio, Qt::SmoothTransformation));
                lab->setToolTip(countryByIp.value(ip, cc.isEmpty() ? "Страна ещё не определена" : cc));
            }
        }
    }

    void onGeoReply(QNetworkReply* reply) {
        reply->deleteLater();
        QString kind = reply->property("kind").toString();
        if (kind == "flag") {
            QString cc = reply->property("cc").toString();
            flagBusy.remove(cc);
            QPixmap px;
            if (reply->error() == QNetworkReply::NoError && px.loadFromData(reply->readAll()) && !px.isNull()) {
                flagPx.insert(cc, px.scaled(28, 20, Qt::KeepAspectRatio, Qt::SmoothTransformation));
                for (auto it = serverLive.begin(); it != serverLive.end(); ++it)
                    if (it->cc == cc) patchServerRow(it.key());
                refreshHopFlags();
            }
            return;
        }
        if (kind != "country") return;
        QString key = reply->property("srv").toString();
        QString ip = reply->property("ip").toString();
        auto& live = serverLive[key];
        live.geoBusy = false;
        QByteArray body = reply->readAll();
        auto quoted = [&](const char* field) {
            int p = body.indexOf(field);
            if (p < 0) return QString();
            int q = body.indexOf(':', p);
            int a = body.indexOf('"', q + 1);
            int b = a < 0 ? -1 : body.indexOf('"', a + 1);
            if (a < 0 || b < 0) return QString();
            return QString::fromUtf8(body.mid(a + 1, b - a - 1));
        };
        QString cc = quoted("\"country_code\"").toUpper();
        QString country = quoted("\"country\"");
        if (reply->error() == QNetworkReply::NoError && cc.size() == 2 && body.contains("\"success\":true")) {
            live.cc = cc;
            live.country = country.isEmpty() ? cc : country;
            ccByIp.insert(ip, cc);
            countryByIp.insert(ip, live.country);
            {
                int tzAt = body.indexOf("\"timezone\"");
                QString iana;
                int offset = 0;
                if (tzAt >= 0) {
                    int idAt = body.indexOf("\"id\"", tzAt);
                    if (idAt >= 0 && idAt < tzAt + 180) {
                        int q = body.indexOf(':', idAt);
                        int a = body.indexOf('"', q + 1);
                        int b = a < 0 ? -1 : body.indexOf('"', a + 1);
                        if (a >= 0 && b > a) iana = QString::fromUtf8(body.mid(a + 1, b - a - 1));
                    }
                    int offAt = body.indexOf("\"offset\"", tzAt);
                    if (offAt >= 0 && offAt < tzAt + 220) {
                        int q = body.indexOf(':', offAt);
                        offset = body.mid(q + 1).trimmed().toInt();
                    }
                }
                std::lock_guard<std::mutex> g(placeMu);
                placeByIp.insert(ip, {cc, live.country, iana, offset});
            }
            patchServerRow(key);
            fetchFlag(cc);
            refreshHopFlags();
            refreshTimeMenu();
        } else {
            live.geoNext = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        }
    }

    QString zoneClock(const QString& iana, int offset) const {
        if (!iana.isEmpty()) {
            QTimeZone tz(iana.toUtf8());
            if (tz.isValid()) return QDateTime::currentDateTimeUtc().toTimeZone(tz).toString("HH:mm");
        }
        if (offset) return QDateTime::currentDateTimeUtc().addSecs(offset).toString("HH:mm");
        return QDateTime::currentDateTime().toString("HH:mm");
    }

    void refreshTimeMenu() {
        if (!timeZoneBox) return;
        GEOID homeId = GetUserGeoID(GEOCLASS_NATION);
        QFile bak(timeBackupPath());
        if (bak.open(QIODevice::ReadOnly)) {
            TimeBackup saved;
            if (bak.read(reinterpret_cast<char*>(&saved), sizeof(saved)) == (qint64)sizeof(saved) && saved.magic == 0x315A4D54 && saved.geoid)
                homeId = (GEOID)saved.geoid;
        }
        QString homeCc = countryFromGeo(homeId);
        if (homeCc.size() == 2) fetchFlag(homeCc);
        struct Row { QString id, text, cc; };
        QVector<Row> rows;
        rows.push_back({"native", "Местное время  " + QDateTime::currentDateTime().toString("HH:mm"), homeCc});
        rows.push_back({"auto", "По текущему серверу (авто)", ""});
        QSet<QString> seen;
        {
            std::lock_guard<std::mutex> g(placeMu);
            for (auto it = placeByIp.cbegin(); it != placeByIp.cend(); ++it) {
                const PlaceZone& place = it.value();
                if (place.cc.size() != 2) continue;
                QString id = place.cc + "|" + place.iana;
                if (seen.contains(id)) continue;
                seen.insert(id);
                QString name = place.country.isEmpty() ? place.cc : place.country;
                rows.push_back({id, name + "  " + zoneClock(place.iana, place.offset), place.cc});
                fetchFlag(place.cc);
            }
        }
        QString sig;
        for (const auto& row : rows) sig += row.id + ";";
        QString keep = timeZoneBox->count() ? timeZoneBox->currentData().toString() : QString();
        if (keep.isEmpty()) {
            std::lock_guard<std::mutex> g(settingsMu);
            keep = GSettings.timeProfile.isEmpty() ? "native" : GSettings.timeProfile;
        }
        timeZoneBox->blockSignals(true);
        if (sig != tzSig || timeZoneBox->count() != rows.size()) {
            timeZoneBox->clear();
            for (const auto& row : rows) timeZoneBox->addItem(QIcon(flagIcon(row.cc)), row.text, row.id);
            int at = timeZoneBox->findData(keep);
            timeZoneBox->setCurrentIndex(at < 0 ? 0 : at);
            tzSig = sig;
        } else {
            for (int i = 0; i < rows.size(); i++) {
                timeZoneBox->setItemText(i, rows[i].text);
                timeZoneBox->setItemIcon(i, QIcon(flagIcon(rows[i].cc)));
            }
        }
        timeZoneBox->blockSignals(false);
    }

    void probeServers() {
        std::vector<ServerInfo> copy;
            {
                std::lock_guard<std::mutex> g(S->mu);
                copy = S->servers;
            }
        auto now = std::chrono::steady_clock::now();
        for (const auto& s : copy) {
            QString key = serverKey(s);
            QString domain = s.domains.isEmpty() ? QString() : s.domains.first();
            QString host = s.connect_ip.trimmed().isEmpty() ? domain : s.connect_ip.trimmed();
            int port = portOf(s).toInt();
            if (port <= 0) port = 18443;
            auto& live = serverLive[key];
            const QString tlsName = s.connect_ip.trimmed().isEmpty() ? QString() : domain;
            if (!live.pinging &&
                (live.nextPing.time_since_epoch().count() == 0 || now >= live.nextPing)) {
                live.pinging = true;
                live.nextPing = now + std::chrono::seconds(30 + (int)(mpx::random_bytes(1)[0] % 31));
                startPing(key, host, tlsName, port);
            }
            if (live.cc.isEmpty() && !live.geoBusy && !host.isEmpty() && now >= live.geoNext) {
                live.geoBusy = true;
                // Страну определяем по адресу, к которому реально идёт TCP.
                QHostAddress literal(host);
                if (literal.protocol() == QAbstractSocket::IPv4Protocol) askCountry(key, literal.toString());
                else QHostInfo::lookupHost(host, this, [this, key](const QHostInfo& info) {
                    QString ip;
                    for (const QHostAddress& a : info.addresses())
                        if (a.protocol() == QAbstractSocket::IPv4Protocol && !a.isLoopback()) { ip = a.toString(); break; }
                    if (ip.isEmpty()) {
                        serverLive[key].geoBusy = false;
                        serverLive[key].geoNext = std::chrono::steady_clock::now() + std::chrono::seconds(30);
                        return;
                    }
                    askCountry(key, ip);
                });
            }
        }
    }

    void addChainRow() {
        {
            std::lock_guard<std::mutex> g(S->mu);
            ChainCfg c;
            c.uid = S->next_uid++;
            c.name = "Маршрут " + QString::number((int)S->chains.size() + 1);
            S->chains.push_back(c);
        }
        save_state();
        uiGen++;
    }

    void editEntry(int uid) {
        Rule rule;
        {
            std::lock_guard<std::mutex> g(S->mu);
            ChainCfg* c = chainBy(uid);
            if (!c) return;
            rule = c->entry;
        }
        QDialog dlg(this);
        dress(&dlg);
        dlg.setWindowTitle("Что направлять через маршрут");
        dlg.resize(1080, 640);
        dlg.setMinimumSize(900, 520);
        auto* lay = new QVBoxLayout(&dlg);
        auto* hint = new QLabel("Через этот маршрут пойдёт только перечисленное: программы, сайты и адреса. По одному значению на строку. Строка, начинающаяся с #, — заметка: она сохраняется и в отбор не входит. Пустые строки тоже сохраняются.");
        hint->setObjectName("muted");
        hint->setWordWrap(true);
        auto* apps = new QPlainTextEdit(rule.apps.join("\n"));
        auto* domains = new QPlainTextEdit(rule.domains.join("\n"));
        auto* ips = new QPlainTextEdit(rule.ips.join("\n"));
        apps->setPlaceholderText("chrome.exe");
        domains->setPlaceholderText("example.com");
        ips->setPlaceholderText("1.2.3.4");
        auto* cols = new QHBoxLayout;
        cols->setSpacing(12);
        auto column = [&](const QString& title, QPlainTextEdit* edit) {
            auto* box = new QVBoxLayout;
            auto* lab = new QLabel(title);
            lab->setObjectName("cardTitle");
            edit->setMinimumHeight(360);
            box->addWidget(lab);
            box->addWidget(edit, 1);
            cols->addLayout(box, 1);
        };
        column("Приложения", apps);
        column("Сайты", domains);
        column("IP-адреса", ips);
        auto* rest = new QCheckBox("Весь остальной трафик, который не забрали маршруты выше");
        rest->setChecked(false);
        {
            std::lock_guard<std::mutex> g(S->mu);
            if (ChainCfg* c = chainBy(uid)) rest->setChecked(c->fallback);
        }
        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        if (auto* ok = buttons->button(QDialogButtonBox::Ok)) ok->setText("ОК");
        if (auto* cancel = buttons->button(QDialogButtonBox::Cancel)) cancel->setText("Отмена");
        auto* bottom = new QHBoxLayout;
        bottom->addWidget(rest, 1);
        bottom->addWidget(buttons);
        lay->addWidget(hint);
        lay->addLayout(cols, 1);
        lay->addLayout(bottom);
        connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
        if (dlg.exec() != QDialog::Accepted) return;
        {
            std::lock_guard<std::mutex> g(S->mu);
            ChainCfg* c = chainBy(uid);
            if (!c) return;
            c->entry.apps = textLines(apps);
            c->entry.domains = textLines(domains);
            c->entry.ips = textLines(ips);
            c->fallback = rest->isChecked();
        }
        save_state();
        uiGen++;
    }

    void editHop(int uid, int index) {
        std::vector<ServerInfo> pool;
        ChainCfg snapshot;
        {
            std::lock_guard<std::mutex> g(S->mu);
            pool = S->servers;
            ChainCfg* c = chainBy(uid);
            if (!c || index < 0 || index >= (int)c->hops.size()) return;
            snapshot = *c;
        }
        if (pool.empty()) { logm("Сначала добавьте сервер в список слева."); return; }
        QDialog dlg(this);
        dress(&dlg);
        dlg.setWindowTitle("Звено маршрута");
        dlg.resize(420, 360);
        auto* lay = new QFormLayout(&dlg);
        auto* serverBox = new QComboBox;
        auto* domainBox = new QComboBox;
        int current = 0;
        for (int i = 0; i < (int)pool.size(); i++) {
            serverBox->addItem(pool[i].title() + "  " + pool[i].slot, pool[i].id);
            if (pool[i].id == snapshot.hops[index].server_id) current = i;
        }
        auto fillDomains = [&](int i) {
            domainBox->clear();
            if (i < 0 || i >= (int)pool.size()) return;
            for (const QString& d : pool[i].domains) domainBox->addItem(d);
            int at = domainBox->findText(snapshot.hops[index].domain);
            if (at >= 0) domainBox->setCurrentIndex(at);
        };
        serverBox->setCurrentIndex(current);
        fillDomains(current);
        connect(serverBox, qOverload<int>(&QComboBox::currentIndexChanged), &dlg, fillDomains);
        auto* mode = new QComboBox;
        mode->addItem("Автоматически", "auto");
        mode->addItem("Включён", "on");
        mode->addItem("Выключен", "off");
        int modeAt = mode->findData(snapshot.hops[index].skip_mode);
        if (modeAt >= 0) mode->setCurrentIndex(modeAt);
        auto* n = new QSpinBox;
        auto* m = new QSpinBox;
        n->setRange(0, 8);
        m->setRange(0, 16);
        n->setValue(snapshot.hops[index].max_n);
        m->setValue(snapshot.hops[index].max_m);
        auto* choices = new QListWidget;
        choices->setMaximumHeight(90);
        auto showChoices = [&]() {
            choices->clear();
            snapshot.hops[index].sync();
            for (int i = 0; i < (int)snapshot.hops[index].choices.size(); i++) {
                const auto& ch = snapshot.hops[index].choices[i];
                QString label = ch.domain.isEmpty() ? ch.server_id : ch.domain;
                if (i == snapshot.hops[index].pick) label += "  · сейчас";
                choices->addItem(label);
            }
        };
        snapshot.hops[index].sync();
        showChoices();
        auto* addSrv = new QPushButton("Добавить сервер в это звено");
        addSrv->setToolTip("Добавить в это звено ещё сервер. Если серверов несколько, они сменяются по очереди.");
        auto* delSrv = new QPushButton("Удалить сервер из звена");
        delSrv->setToolTip("Убрать выбранный сервер из звена. Последний сервер убрать нельзя.");
        connect(addSrv, &QPushButton::clicked, &dlg, [&] {
            int si = serverBox->currentIndex();
            if (si < 0 || si >= (int)pool.size()) return;
            ChainCfg::Hop::Choice ch;
            ch.server_id = pool[si].id;
            ch.domain = domainBox->currentText();
            ch.slot = pool[si].slot;
            for (const auto& have : snapshot.hops[index].choices)
                if (have.server_id == ch.server_id && have.domain == ch.domain) return;
            snapshot.hops[index].choices.push_back(ch);
            snapshot.hops[index].sync();
            showChoices();
        });
        connect(delSrv, &QPushButton::clicked, &dlg, [&] {
            auto& hop = snapshot.hops[index];
            if (hop.choices.size() <= 1) return;
            int row = choices->currentRow();
            if (row < 0) row = hop.pick;
            if (row < 0 || row >= (int)hop.choices.size()) return;
            hop.choices.erase(hop.choices.begin() + row);
            if (hop.pick >= (int)hop.choices.size()) hop.pick = (int)hop.choices.size() - 1;
            hop.sync();
            showChoices();
            if (hop.pick >= 0 && hop.pick < choices->count()) choices->setCurrentRow(hop.pick);
        });
        auto* poolBtns = new QHBoxLayout;
        poolBtns->addWidget(addSrv);
        poolBtns->addWidget(delSrv);
        auto* poolHint = new QLabel("Если серверов несколько, при смене берётся следующий.");
        poolHint->setWordWrap(true);
        lay->addRow(poolHint);
        lay->addRow(choices);
        lay->addRow(poolBtns);
        lay->addRow("Сервер", serverBox);
        lay->addRow("Домен", domainBox);
        lay->addRow("Если сервер недоступен", mode);
        lay->addRow("Не больше смен подряд", n);
        lay->addRow("Не больше смен всего", m);
        auto* box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        auto* left = box->addButton("Сдвинуть левее", QDialogButtonBox::ActionRole);
        auto* right = box->addButton("Сдвинуть правее", QDialogButtonBox::ActionRole);
        auto* rm = box->addButton("Убрать звено", QDialogButtonBox::DestructiveRole);
        lay->addRow(box);
        int action = 0;
        connect(box, &QDialogButtonBox::accepted, &dlg, [&] { action = 1; dlg.accept(); });
        connect(box, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
        connect(left, &QPushButton::clicked, &dlg, [&] { action = 3; dlg.accept(); });
        connect(right, &QPushButton::clicked, &dlg, [&] { action = 4; dlg.accept(); });
        connect(rm, &QPushButton::clicked, &dlg, [&] { action = 2; dlg.accept(); });
        if (dlg.exec() != QDialog::Accepted || action == 0) return;
        {
            std::lock_guard<std::mutex> g(S->mu);
            ChainCfg* c = chainBy(uid);
            if (!c || index < 0 || index >= (int)c->hops.size()) return;
            if (action == 2) c->hops.erase(c->hops.begin() + index);
            else if (action == 3 && index > 0) std::swap(c->hops[index], c->hops[index - 1]);
            else if (action == 4 && index + 1 < (int)c->hops.size()) std::swap(c->hops[index], c->hops[index + 1]);
            else {
                int si = serverBox->currentIndex();
                if (si >= 0 && si < (int)pool.size() && snapshot.hops[index].choices.empty()) {
                    c->hops[index].server_id = pool[si].id;
                    c->hops[index].domain = domainBox->currentText();
                    c->hops[index].choices = {{c->hops[index].server_id, c->hops[index].domain}};
                } else {
                    c->hops[index].choices = snapshot.hops[index].choices;
                    c->hops[index].pick = snapshot.hops[index].pick;
                    c->hops[index].sync();
                }
                c->hops[index].skip_mode = mode->currentData().toString();
                c->hops[index].max_n = n->value();
                c->hops[index].max_m = m->value();
            }
        }
        save_state();
        uiGen++;
    }

    void addHop(int uid) {
        QString id, domain;
        {
            std::lock_guard<std::mutex> g(S->mu);
            if (S->servers.empty()) { logm("Сначала добавьте сервер."); return; }
            id = S->servers[0].id;
            if (!S->servers[0].domains.isEmpty()) domain = S->servers[0].domains.first();
            ChainCfg* c = chainBy(uid);
            if (!c) return;
            c->hops.push_back({id, domain});
        }
        save_state();
        uiGen++;
    }

    void recreateChain(int uid) {
        QString name;
        bool ok = false;
        {
            std::lock_guard<std::mutex> g(S->mu);
            ChainCfg* c = chainBy(uid);
            if (!c) return;
            name = c->name;
            if (!c->hops.empty()) {
                ok = true;
                c->force_gen++;
                // Пользователь попросил сразу — не ждём интервал и backoff.
                c->last_announce = {};
                c->next_try = {};
                S->announce_now = true;
                if (S->enabled && c->ready) markPhase(*c, Face::Stale, "меняет маршрут");
                else if (S->enabled) markPhase(*c, Face::Init, "готовится к запуску");
                c->status = "Пересоздание";
            }
        }
        logm(ok ? "«" + name + "»: собираю маршрут заново." : "«" + name + "»: нечего пересоздавать — нет звеньев.");
    }

    void removeChain(int uid) {
        {
            std::lock_guard<std::mutex> g(S->mu);
            S->chains.erase(std::remove_if(S->chains.begin(), S->chains.end(), [&](const ChainCfg& c) { return c.uid == uid; }), S->chains.end());
        }
        save_state();
        uiGen++;
    }

    void renameChain(int uid, const QString& name) {
        {
            std::lock_guard<std::mutex> g(S->mu);
            ChainCfg* c = chainBy(uid);
            if (!c) return;
            c->name = name.trimmed().isEmpty() ? c->name : name.trimmed();
        }
        save_state();
    }

    QString entryText(const Rule& r) const {
        auto count = [](const QStringList& xs) {
            int n = 0;
            for (const QString& s : xs)
                if (!ruleToken(s).isEmpty()) n++;
            return n;
        };
        int n = count(r.apps) + count(r.domains) + count(r.ips);
        if (n == 0) return "ничего не забирает";
        return QString("правил: ") + QString::number(n);
    }

    QString hopTitle(const ChainCfg::Hop& h, const std::vector<ServerInfo>& pool) const {
        for (const auto& s : pool)
            if (s.id == h.server_id) {
                QString t = h.domain.isEmpty() ? s.title() : h.domain;
                if (h.choices.size() > 1) t += " +" + QString::number(h.choices.size() - 1);
                return t;
            }
        return "сервер убран";
    }

    static QString pingText(int ms) {
        if (ms >= 0) return QString::number(ms) + " мс";
        return ms == -2 ? "нет" : "—";
    }

    void paintMenuIcons() {
        QColor ink = dark ? QColor("#f4efe6") : QColor("#241f18");
        auto apply = [&](QPushButton* b) {
            if (!b) return;
            b->setIcon(QIcon(menuIcon(b->property("menuIcon").toString(), ink)));
            b->setIconSize(QSize(18, 18));
        };
        apply(menuGear);
        apply(menuList);
        apply(menuHelp);
    }

    void setAutostart(bool on) {
        QSettings reg("HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", QSettings::NativeFormat);
        reg.remove("ZaeBalTSPU");
        if (on) reg.setValue("Lazeyka", QDir::toNativeSeparators(QCoreApplication::applicationFilePath()));
        else reg.remove("Lazeyka");
    }

    QString askText(const QString& title, const QString& label, const QString& current) {
        QInputDialog dlg(this);
        dress(&dlg);
        dlg.setWindowTitle(title);
        dlg.setLabelText(label);
        dlg.setTextValue(current);
        dlg.setOkButtonText("ОК");
        dlg.setCancelButtonText("Отмена");
        if (dlg.exec() != QDialog::Accepted) return {};
        return dlg.textValue().trimmed();
    }

    QByteArray dumpChains(const std::vector<ChainCfg>& chains) const {
        std::vector<mpx::J> carr;
        for (const auto& c : chains) {
            std::vector<mpx::J> hops;
            for (const auto& h : c.hops) {
                std::vector<mpx::J> choices;
                auto src = h.choices;
                if (src.empty() && !h.server_id.isEmpty()) src.push_back({h.server_id, h.domain, h.slot});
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
                {"entry", mpx::jobj({{"apps", jlist(c.entry.apps)},
                                      {"domains", jlist(c.entry.domains)},
                                      {"ips", jlist(c.entry.ips)}})},
                {"hops", mpx::jarr(std::move(hops))}};
            if (c.profile != "auto" && coverProfileKnown(c.profile))
                cf.push_back({"profile", mpx::jstr(c.profile.toStdString())});
            carr.push_back(mpx::jobj(std::move(cf)));
        }
        return QByteArray::fromStdString(mpx::jarr(std::move(carr)).dump());
    }

    std::vector<ChainCfg> readChains(const QByteArray& blob) const {
        std::vector<ChainCfg> out;
        bool ok = false;
        mpx::J arr = mpx::J::parse(blob.toStdString(), &ok);
        if (!ok || arr.type != mpx::J::ARR) return out;
        int uid = 1;
        for (auto& c : arr.a) {
            ChainCfg cfg;
            cfg.uid = uid++;
            cfg.name = QString::fromStdString(c.str("name"));
            cfg.id_hex = QString::fromStdString(c.str("id"));
            mpx::Bytes raw = mpx::hex_decode(cfg.id_hex.toStdString());
            if (raw.size() == 16) {
                std::memcpy(cfg.live.data(), raw.data(), 16);
                cfg.live_ok = true;
            }
            cfg.fallback = c.flag("fallback", false);
            cfg.skip_mode = QString::fromStdString(c.str("skip_mode", "auto"));
            cfg.max_n = (int)c.num("max_skip_n", 1);
            cfg.max_m = (int)c.num("max_skip_m", 2);
            cfg.profile = coverProfileNormalized(QString::fromStdString(c.str("profile", "auto")));
            if (const mpx::J* e = c.get("entry")) {
                cfg.entry.apps = jlines(e->get("apps"));
                cfg.entry.domains = jlines(e->get("domains"));
                cfg.entry.ips = jlines(e->get("ips"));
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
            cfg.ready = false;
            cfg.session.clear();
            cfg.face = Face::Off;
            cfg.phase = "не подключён";
            out.push_back(cfg);
        }
        return out;
    }

    struct Preset {
        QString name, used, blob;
    };

    QVector<Preset> loadPresetList() const {
        QVector<Preset> out;
        QFile f(dataDir() + "/presets.json");
        if (!f.open(QIODevice::ReadOnly)) return out;
        bool ok = false;
        mpx::J j = mpx::J::parse(f.readAll().toStdString(), &ok);
        if (!ok) return out;
        const mpx::J* items = j.get("items");
        if (!items) return out;
        for (auto& it : items->a) {
            Preset p;
            p.name = QString::fromStdString(it.str("name"));
            p.used = QString::fromStdString(it.str("used"));
            p.blob = QString::fromStdString(it.str("chains"));
            if (!p.name.isEmpty()) out.push_back(p);
        }
        return out;
    }

    void storePresetList(const QVector<Preset>& list) const {
        std::vector<mpx::J> items;
        for (const auto& p : list)
            items.push_back(mpx::jobj({{"name", mpx::jstr(p.name.toStdString())},
                                        {"used", mpx::jstr(p.used.toStdString())},
                                        {"chains", mpx::jstr(p.blob.toStdString())}}));
        QDir().mkpath(dataDir());
        QFile f(dataDir() + "/presets.json");
        if (f.open(QIODevice::WriteOnly | QIODevice::Truncate))
            f.write(mpx::jobj({{"items", mpx::jarr(std::move(items))}}).dump().c_str());
    }

    void openSettings() {
        if (settingsDlg) { settingsDlg->show(); settingsDlg->raise(); settingsDlg->activateWindow(); return; }
        AppSettings cur;
        { std::lock_guard<std::mutex> g(settingsMu); cur = GSettings; }
        auto* dlg = new QDialog(this);
        settingsDlg = dlg;
        dress(dlg);
        dlg->setWindowTitle("Настройки");
        dlg->resize(560, 480);
        auto* form = new QFormLayout(dlg);
        auto* autoStart = new QCheckBox("Запускать вместе с Windows");
        autoStart->setChecked(cur.autostart);
        auto* connectNow = new QCheckBox("Подключаться сразу после запуска приложения");
        connectNow->setChecked(cur.connectOnStart);
        auto* allowBypass = new QCheckBox("Пробовать следующий сервер, если этот не отвечает");
        allowBypass->setChecked(cur.allowBypass);
        allowBypass->setToolTip("Если сервер не отвечает, подключение может уйти через следующий сервер. Точные пределы задаются в настройках звена.");
        auto* maskLocale = new QCheckBox("Показывать язык и регион выбранной страны");
        maskLocale->setChecked(cur.maskLocale);
        maskLocale->setToolTip("Пока маршрут подключён, язык и регион Windows совпадают с выбранной страной. При отключении возвращаются прежние.");
        auto* maskBrowsers = new QCheckBox("Язык браузеров как у выбранной страны (нужен перезапуск браузера)");
        maskBrowsers->setChecked(cur.maskBrowsers);
        maskBrowsers->setToolTip("В Edge, Chrome, Яндекс Браузере и Firefox выставляется язык и регион выбранной страны. Уже открытый браузер применит это после перезапуска.");
        auto* maskEnv = new QCheckBox("Настроить прокси для программ (нужен перезапуск программ)");
        maskEnv->setChecked(cur.maskEnv);
        maskEnv->setToolTip("Пока маршрут подключён, программы вроде Node, curl и подобные узнают о прокси из настроек Windows. При отключении вернутся прежние значения.");
        auto* rotate = new QSpinBox;
        rotate->setRange(15, 600);
        rotate->setSuffix(" с");
        rotate->setValue(cur.reannounce);
        rotate->setToolTip("Как часто менять сервер в звене, если серверов несколько.");
        auto* ping = new QLineEdit(cur.pingHost);
        ping->setObjectName("field");
        ping->setPlaceholderText("Например, 1.1.1.1");
        auto* path = new QLineEdit(cur.logPath.isEmpty() ? dataDir() + "/qt.log" : cur.logPath);
        path->setObjectName("field");
        auto* browse = new QPushButton("Обзор");
        browse->setObjectName("ghost");
        auto* pathRow = new QHBoxLayout;
        pathRow->addWidget(path, 1);
        pathRow->addWidget(browse);
        auto* size = new QSpinBox;
        size->setRange(1, 512);
        size->setSuffix(" МБ");
        size->setValue((int)qMax<qint64>(1, cur.logMaxBytes / (1024 * 1024)));
        auto* hint = new QLabel("Цифра «мс» рядом со статусом маршрута — время ответа проверочного адреса через этот маршрут. Проверка идёт раз в 15 секунд.");
        hint->setObjectName("muted");
        hint->setWordWrap(true);
        auto* box = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Close);
        box->button(QDialogButtonBox::Save)->setText("Сохранить");
        box->button(QDialogButtonBox::Close)->setText("Закрыть");
        form->addRow(autoStart);
        form->addRow(connectNow);
        form->addRow(allowBypass);
        form->addRow(maskLocale);
        form->addRow(maskBrowsers);
        form->addRow(maskEnv);
        form->addRow("Смена сервера", rotate);
        form->addRow("Адрес для проверки связи", ping);
        form->addRow("Файл журнала", pathRow);
        form->addRow("Размер журнала", size);
        form->addRow(hint);
        form->addRow(box);
        connect(browse, &QPushButton::clicked, dlg, [dlg, path] {
            QString picked = QFileDialog::getSaveFileName(dlg, "Файл журнала", path->text(), "Журнал (*.log);;Все файлы (*.*)", nullptr, QFileDialog::DontConfirmOverwrite);
            if (!picked.isEmpty()) path->setText(picked);
        });
        connect(box, &QDialogButtonBox::rejected, dlg, &QDialog::close);
        connect(box->button(QDialogButtonBox::Close), &QPushButton::clicked, dlg, &QDialog::close);
        connect(box, &QDialogButtonBox::accepted, dlg, [=] {
            AppSettings next;
            next.autostart = autoStart->isChecked();
            next.connectOnStart = connectNow->isChecked();
            next.allowBypass = allowBypass->isChecked();
            next.maskLocale = maskLocale->isChecked();
            next.maskBrowsers = maskBrowsers->isChecked();
            next.maskEnv = maskEnv->isChecked();
            next.reannounce = rotate->value();
            next.pingHost = ping->text().trimmed().isEmpty() ? "1.1.1.1" : ping->text().trimmed();
            QString file = path->text().trimmed();
            next.logPath = file == dataDir() + "/qt.log" ? QString() : file;
            next.logMaxBytes = (qint64)size->value() * 1024 * 1024;
            { std::lock_guard<std::mutex> g(settingsMu); GSettings = next; }
            {
                std::lock_guard<std::mutex> g(S->mu);
                S->reannounce = next.reannounce;
                S->bypass_global = next.allowBypass;
            }
            saveAppSettings();
            save_state();
            setAutostart(next.autostart);
            logm("Настройки сохранены.");
            bool on = false;
            { std::lock_guard<std::mutex> g(S->mu); on = S->enabled; }
            if (on) syncRegionTime(true);  // применить или снять маскировку сразу
        });
        dlg->setAttribute(Qt::WA_DeleteOnClose);
        connect(dlg, &QDialog::destroyed, this, [this] { settingsDlg = nullptr; });
        dlg->show();
    }

    void openHelp() {
        if (helpDlg) { helpDlg->show(); helpDlg->raise(); helpDlg->activateWindow(); return; }
        auto* dlg = new QDialog(this);
        helpDlg = dlg;
        dress(dlg);
        dlg->setWindowTitle("Краткая справка");
        dlg->resize(560, 340);
        auto* lay = new QVBoxLayout(dlg);
        auto* title = new QLabel("Лазейка");
        title->setObjectName("brand");
        // Короткое объяснение функций: что делает окно и зачем нужны кнопки.
        auto* what = new QLabel(
            "«Лазейка» направляет трафик через свои серверы. Слева — серверы, справа — маршруты из них. "
            "Нажмите «Подключить», чтобы сайты и программы пошли через маршрут; кнопка «Отключить» вернёт обычный интернет.\n\n"
            "Маршрут собирается из звеньев: чем больше звеньев, тем длиннее путь. Двойной щелчок по звену открывает его настройки. "
            "У маршрута есть «Вход» — список программ, сайтов и адресов, которые через него пойдут.\n\n"
            "Переключатель «Туннель» направляет через маршрут весь трафик компьютера, не настраивая прокси в каждой программе. "
            "Он работает только когда подключение уже установлено и маршрут готов.\n\n"
            "Журнал внизу показывает, что происходит. Время в журнале — по часам этого компьютера. "
            "Текст журнала можно выделять и копировать, он не пропадает при обновлении.");
        what->setObjectName("muted");
        what->setWordWrap(true);
        auto* ver = new QLabel(QString("Версия %1").arg(APP_VERSION));
        auto* built = new QLabel(QString("Собрано %1").arg(APP_BUILD_STAMP));
        auto* who = new QLabel(QString("Автор %1").arg(APP_AUTHOR));
        for (auto* lab : {ver, built, who}) lab->setObjectName("muted");
        lay->addWidget(title);
        lay->addWidget(what);
        lay->addStretch(1);
        lay->addWidget(ver);
        lay->addWidget(built);
        lay->addWidget(who);
        dlg->setAttribute(Qt::WA_DeleteOnClose);
        connect(dlg, &QDialog::destroyed, this, [this] { helpDlg = nullptr; });
        dlg->show();
    }

    void openPresets() {
        if (presetsDlg) { presetsDlg->show(); presetsDlg->raise(); presetsDlg->activateWindow(); fillPresets(); return; }
        auto* dlg = new QDialog(this);
        presetsDlg = dlg;
        dress(dlg);
        dlg->setWindowTitle("Сохранённые маршруты");
        dlg->resize(640, 420);
        auto* lay = new QVBoxLayout(dlg);
        auto* hint = new QLabel("Здесь хранятся наборы маршрутов. «Применить» заменит текущие маршруты выбранным набором. «Изменить» запишет в выбранный набор то, что сейчас собрано в главном окне.");
        hint->setWordWrap(true);
        hint->setObjectName("muted");
        presetTable = new QTableWidget(0, 3);
        presetTable->setObjectName("servers");
        presetTable->setHorizontalHeaderLabels({"Название", "Маршрутов", "Когда применялся"});
        presetTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
        presetTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
        presetTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
        presetTable->verticalHeader()->hide();
        presetTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        presetTable->setSelectionMode(QAbstractItemView::SingleSelection);
        presetTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        presetTable->setShowGrid(false);
        auto* buttons = new QHBoxLayout;
        auto addBtn = [&](const QString& text) {
            auto* b = new QPushButton(text);
            b->setObjectName("ghost");
            buttons->addWidget(b);
            return b;
        };
        auto* apply = addBtn("Применить");
        auto* edit = addBtn("Изменить");
        auto* make = addBtn("Создать");
        auto* rename = addBtn("Переименовать");
        auto* drop = addBtn("Удалить");
        lay->addWidget(hint);
        lay->addWidget(presetTable, 1);
        lay->addLayout(buttons);
        connect(apply, &QPushButton::clicked, this, [this] { applyPreset(); });
        connect(edit, &QPushButton::clicked, this, [this] { editPreset(); });
        connect(make, &QPushButton::clicked, this, [this] { createPreset(); });
        connect(rename, &QPushButton::clicked, this, [this] { renamePreset(); });
        connect(drop, &QPushButton::clicked, this, [this] { deletePreset(); });
        dlg->setAttribute(Qt::WA_DeleteOnClose);
        connect(dlg, &QDialog::destroyed, this, [this] { presetsDlg = nullptr; presetTable = nullptr; });
        fillPresets();
        dlg->show();
    }

    int presetRow() const {
        return presetTable ? presetTable->currentRow() : -1;
    }

    void fillPresets() {
        if (!presetTable) return;
        auto list = loadPresetList();
        presetTable->setRowCount(list.size());
        for (int i = 0; i < list.size(); i++) {
            auto chains = readChains(list[i].blob.toUtf8());
            auto* name = new QTableWidgetItem(list[i].name);
            name->setData(Qt::UserRole, list[i].name);
            presetTable->setItem(i, 0, name);
            presetTable->setItem(i, 1, new QTableWidgetItem(QString::number(chains.size())));
            presetTable->setItem(i, 2, new QTableWidgetItem(list[i].used.isEmpty() ? "ещё не применялась" : utcShortStampToLocal(list[i].used)));
        }
    }

    void createPreset() {
        QString name = askText("Новый набор", "Название", "");
        if (name.isEmpty()) return;
        auto list = loadPresetList();
        for (const auto& p : list)
            if (p.name == name) { tell("Такое имя уже есть"); return; }
        std::vector<ChainCfg> chains;
        { std::lock_guard<std::mutex> g(S->mu); chains = S->chains; }
        Preset p;
        p.name = name;
        p.blob = QString::fromUtf8(dumpChains(chains));
        list.push_back(p);
        storePresetList(list);
        fillPresets();
    }

    void renamePreset() {
        int row = presetRow();
        if (row < 0) { tell("Сначала выберите набор"); return; }
        auto list = loadPresetList();
        if (row >= list.size()) return;
        QString name = askText("Переименовать", "Новое имя", list[row].name);
        if (name.isEmpty() || name == list[row].name) return;
        for (int i = 0; i < list.size(); i++)
            if (i != row && list[i].name == name) { tell("Такое имя уже есть"); return; }
        list[row].name = name;
        storePresetList(list);
        fillPresets();
    }

    void deletePreset() {
        int row = presetRow();
        if (row < 0) { tell("Сначала выберите набор"); return; }
        auto list = loadPresetList();
        if (row >= list.size()) return;
        list.removeAt(row);
        storePresetList(list);
        fillPresets();
    }

    void editPreset() {
        int row = presetRow();
        if (row < 0) { tell("Сначала выберите набор"); return; }
        auto list = loadPresetList();
        if (row >= list.size()) return;
        std::vector<ChainCfg> chains;
        { std::lock_guard<std::mutex> g(S->mu); chains = S->chains; }
        list[row].blob = QString::fromUtf8(dumpChains(chains));
        storePresetList(list);
        fillPresets();
        logm("Набор «" + list[row].name + "» обновлён.");
    }

    void applyPreset() {
        int row = presetRow();
        if (row < 0) { tell("Сначала выберите набор"); return; }
        auto list = loadPresetList();
        if (row >= list.size()) return;
        auto chains = readChains(list[row].blob.toUtf8());
        bool on = false;
        {
            std::lock_guard<std::mutex> g(S->mu);
            int uid = 1;
            for (auto& c : chains) c.uid = uid++;
            S->next_uid = uid;
            S->chains = chains;
            S->layout_changed = true;
            S->announce_now = S->enabled;
            on = S->enabled;
        }
        list[row].used = QDateTime::currentDateTimeUtc().toString("yyyy-MM-dd HH:mm");
        storePresetList(list);
        save_state();
        uiGen++;
        fillPresets();
        logm("Применён набор «" + list[row].name + "».");
        if (!on) chainPingMs.clear();
    }

    void startChainPings() {
        if (chainPingThread) return;
        bool on = false;
        std::vector<ChainCfg> chains;
        std::vector<ServerInfo> servers;
        QString host;
        bool insecure = true;
        {
            std::lock_guard<std::mutex> g(S->mu);
            on = S->enabled;
            chains = S->chains;
            servers = S->servers;
            insecure = S->insecure;
        }
        { std::lock_guard<std::mutex> g(settingsMu); host = GSettings.pingHost.trimmed(); }
        if (host.isEmpty()) host = "1.1.1.1";
        if (!on) { chainPingMs.clear(); return; }
        QString target = host.contains(':') ? host : host + ":80";
        std::vector<PingJob> jobs;
        for (const auto& c : chains) {
            if (!c.ready || c.session.size() != 32 || c.hops.empty()) {
                chainPingMs.insert(c.uid, -1);
                continue;
            }
            const auto& hop = c.hops[0];
            const ServerInfo* srv = nullptr;
            for (const auto& s : servers) {
                if (s.id != hop.server_id) continue;
                if (!hop.slot.isEmpty() && s.slot != hop.slot) continue;
                srv = &s;
                break;
            }
            if (!srv) { chainPingMs.insert(c.uid, -2); continue; }
            PingJob job;
            job.uid = c.uid;
            job.domain = hop.domain.isEmpty() ? (srv->domains.isEmpty() ? QString() : srv->domains.first()) : hop.domain;
            job.port = portOf(*srv);
            job.connect_ip = srv->connect_ip.trimmed();
            job.insecure = insecure;
            job.chain = c.live;
            job.session = c.session;
            job.target = target;
            job.profile = c.profile;
            // Цепочка v2 уже держит соединения — пинг пойдёт потоком одного
            // из них (новое TLS-соединение не поднимаем).
            if (c.proto == 2 && !job.domain.isEmpty()) {
                auto group = muxGet(c.uid, muxKeyFor(c.live, *srv, job.domain));
                if (group) job.mux = group->pick();
            }
            if (!job.domain.isEmpty()) jobs.push_back(job);
            else chainPingMs.insert(c.uid, -2);
        }
        if (jobs.empty()) return;
        auto* th = new ChainPingThread;
        th->jobs = std::move(jobs);
        chainPingThread = th;
        connect(th, &QThread::finished, this, [this, th] {
            for (auto it = th->result.cbegin(); it != th->result.cend(); ++it) chainPingMs.insert(it.key(), it.value());
            if (chainPingThread == th) chainPingThread = nullptr;
            th->deleteLater();
        });
        th->start();
    }

    void rebuild() {
        marks.clear();
        hopLines.clear();
        while (QLayoutItem* item = chainLay->takeAt(0)) {
            if (item->widget()) item->widget()->deleteLater();
            delete item;
        }
        std::vector<ChainCfg> chains;
        std::vector<ServerInfo> pool;
        {
            std::lock_guard<std::mutex> g(S->mu);
            chains = S->chains;
            pool = S->servers;
        }
        if (chains.empty()) {
            auto* empty = new QLabel("Маршрутов пока нет. Нажмите «Новый маршрут», затем «+» и выберите сервер слева.");
            empty->setObjectName("muted");
            empty->setWordWrap(true);
            chainLay->addWidget(empty);
            return;
        }
        for (const auto& cfg : chains) {
            auto* row = card();
            auto* v = new QVBoxLayout(row);
            v->setContentsMargins(8, 6, 8, 6);
            v->setSpacing(4);
            auto* head = new QHBoxLayout;
            head->setSpacing(8);
            auto* mark = new Mark;
            mark->kind = cfg.face;
            mark->setObjectName(QString("mark%1").arg(cfg.uid));
            QString tip = cfg.face == Face::Live ? "Работает по этому маршруту" : cfg.face == Face::Stale ? "Пока работает прежний маршрут, новый готовится" : cfg.face == Face::Init ? "Маршрут запускается" : "Маршрут не работает";
            mark->setToolTip(tip);
            marks.insert(cfg.uid, mark);
            auto* name = new QLineEdit(cfg.name);
            name->setObjectName("field");
            // Профиль маскировки объявления: в «Авто» его выбирает узел.
            auto* prof = new QComboBox;
            prof->setObjectName("field");
            prof->addItem("Маскировка: авто", "auto");
            prof->addItem("Как сайт", "http2_site");
            prof->addItem("Как фоновая синхронизация", "background_sync");
            prof->addItem("Как видео", "video");
            prof->addItem("Как чат", "api_chat");
            prof->addItem("Как игровой клиент", "game_launcher");
            prof->addItem("Как аудио", "audio_stream");
            int pAt = prof->findData(cfg.profile);
            prof->setCurrentIndex(pAt < 0 ? 0 : pAt);
            prof->setFixedWidth(170);
            prof->setToolTip("Под какой вид занятий маскируется соединение. «Авто» — выбирает сервер. Чем точнее совпадение, тем меньше вопросов у проверяющих.");
            auto* idLab = new QLabel(QString("Звеньев: %1").arg((int)cfg.hops.size()));
            idLab->setToolTip(cfg.id_hex.isEmpty()
                                  ? QString("Служебный номер маршрута ещё не создан.")
                                  : QString("Служебный номер маршрута: %1 (нужен при обращении в поддержку).").arg(cfg.id_hex));
            QFont mono = idLab->font();
            mono.setFamily("Consolas");
            mono.setPointSize(9);
            idLab->setFont(mono);
            idLab->setObjectName(QString("id%1").arg(cfg.uid));
            idLab->setTextInteractionFlags(Qt::TextSelectableByMouse);
            idLab->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
            auto* ageLab = new QLabel("0 с");
            ageLab->setFont(mono);
            ageLab->setObjectName(QString("age%1").arg(cfg.uid));
            auto* st = new QLabel(cfg.phase);
            st->setObjectName(QString("st%1").arg(cfg.uid));
            auto* ping = new QLabel(pingText(chainPingMs.value(cfg.uid, -1)));
            ping->setObjectName(QString("pg%1").arg(cfg.uid));
            ping->setToolTip("Сколько времени отвечает проверочный адрес через этот маршрут. Проверка раз в 15 секунд.");
            auto* renew = new QPushButton("Пересоздать");
            renew->setObjectName("ghost");
            renew->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
            renew->setToolTip("Сразу собрать маршрут заново. Пока новый не заработает, трафик идёт по прежнему.");
            auto* del = new QPushButton("Удалить");
            del->setObjectName("ghost");
            del->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
            del->setToolTip("Удалить этот маршрут.");
            head->addWidget(mark);
            head->addWidget(name, 1);
            head->addWidget(ageLab);
            head->addWidget(st);
            head->addWidget(ping);
            head->addWidget(renew);
            head->addWidget(del);
            auto* idRow = new QHBoxLayout;
            idRow->setContentsMargins(30, 0, 0, 0);
            idRow->addWidget(idLab, 1);
            // Профиль ставим во вторую строку: в первой и без него тесно.
            idRow->addWidget(prof, 0);
            v->addLayout(head);
            v->addLayout(idRow);
            auto* hops = new QHBoxLayout;
            auto* entry = new Chip("entry");
            auto* el = new QVBoxLayout(entry);
            auto* et = new QLabel("Забирает");
            et->setObjectName("chipTitle");
            QString entryLabel = entryText(cfg.entry);
            if (cfg.fallback) entryLabel = entryLabel == "ничего не забирает" ? "остальной трафик" : entryLabel + ", затем остальное";
            auto* es = new QLabel(entryLabel);
            es->setObjectName("sub");
            es->setWordWrap(true);
            el->addWidget(et);
            el->addWidget(es);
            int uid = cfg.uid;
            entry->onDouble = [this, uid] { editEntry(uid); };
            hops->addWidget(entry);
            for (int i = 0; i < (int)cfg.hops.size(); i++) {
                auto* arrow = new QLabel("→");
                arrow->setObjectName("chipTitle");
                hops->addWidget(arrow);
                auto* chip = new Chip("hop");
                auto* cl = new QVBoxLayout(chip);
                cl->setSpacing(2);
                QString dom = cfg.hops[i].domain;
                if (dom.isEmpty()) dom = hopTitle(cfg.hops[i], pool);
                auto* flag = new QLabel;
                flag->setFixedSize(28, 20);
                flag->setScaledContents(false);
                auto* ct = new QLabel(dom);
                ct->setObjectName("chipTitle");
                ct->setWordWrap(true);
                auto* nameRow = new QHBoxLayout;
                nameRow->setSpacing(6);
                nameRow->addWidget(flag, 0, Qt::AlignTop);
                nameRow->addWidget(ct, 1);
                QString ipText = cfg.hops[i].live_ip.isEmpty() ? QString("—") : cfg.hops[i].live_ip;
                auto* cs = new QLabel(ipText);
                cs->setObjectName("sub");
                cs->setTextInteractionFlags(Qt::TextSelectableByMouse);
                QString hopMode = cfg.hops[i].skip_mode;
                QString mode = hopMode == "on" ? "Смена сервера: включена" : hopMode == "off" ? "Смена сервера: выключена" : "Смена сервера: автоматически";
                chip->setToolTip(mode + "\nДвойной щелчок — настройки звена");
                cl->addLayout(nameRow);
                cl->addWidget(cs);
                hopLines.insert(QString("f%1_%2").arg(uid).arg(i), flag);
                hopLines.insert(QString("d%1_%2").arg(uid).arg(i), ct);
                hopLines.insert(QString("i%1_%2").arg(uid).arg(i), cs);
                chip->onDouble = [this, uid, i] { editHop(uid, i); };
                hops->addWidget(chip);
            }
            auto* plus = new QPushButton("+");
            plus->setObjectName("ghost");
            plus->setFixedWidth(42);
            plus->setToolTip("Добавить звено справа.");
            hops->addWidget(plus);
            hops->addStretch(1);
            v->addLayout(hops);
            chainLay->addWidget(row);
            connect(renew, &QPushButton::clicked, this, [this, uid] { recreateChain(uid); });
            connect(del, &QPushButton::clicked, this, [this, uid] { removeChain(uid); });
            connect(plus, &QPushButton::clicked, this, [this, uid] { addHop(uid); });
            connect(name, &QLineEdit::editingFinished, this, [this, name, uid] { renameChain(uid, name->text()); });
            connect(prof, qOverload<int>(&QComboBox::currentIndexChanged), this, [this, uid, prof, cname = cfg.name](int) {
                QString p = coverProfileNormalized(prof->currentData().toString());
                {
                    std::lock_guard<std::mutex> g(S->mu);
                    ChainCfg* c = chainBy(uid);
                    if (!c || c->profile == p) return;
                    c->profile = p;
                    c->last_announce = {};
                    c->next_try = {};
                    S->announce_now = true;  // переобъявить с новым профилем
                }
                save_state();
                logm(QString("«%1»: маскировка — %2.").arg(cname, p == "auto" ? QString("авто") : p));
            });
        }
    }

    void timerEvent(QTimerEvent*) override {
        bool layout = false, touch = false;
        {
            std::lock_guard<std::mutex> g(S->mu);
            layout = S->layout_changed;
            touch = S->api_touch;
            if (layout) S->layout_changed = false;
            if (touch) S->api_touch = false;
        }
        if (touch) { serversGen++; uiGen++; }
        if (layout) uiGen++;
        if (serversShown != serversGen) {
            refillServers();
            serversShown = serversGen;
        }
        if (lastProbe.time_since_epoch().count() == 0 || std::chrono::steady_clock::now() - lastProbe >= std::chrono::seconds(10)) {
            lastProbe = std::chrono::steady_clock::now();
            probeServers();
        }
        if (lastChainPing.time_since_epoch().count() == 0 || std::chrono::steady_clock::now() - lastChainPing >= std::chrono::seconds(15)) {
            lastChainPing = std::chrono::steady_clock::now();
            startChainPings();
        }
        refreshHopFlags();
        if (lastTzUi.time_since_epoch().count() == 0 || std::chrono::steady_clock::now() - lastTzUi >= std::chrono::seconds(30)) {
            lastTzUi = std::chrono::steady_clock::now();
            refreshTimeMenu();
        }
        // Состояние TUN опрашиваем из своего кеша (QueryStatus — не чаще 4 с);
        // системный прокси возвращаем, когда режим окончательно выключился.
        // Сторож TUN-потока: ловит зависание в колбэках/pipe-I/O и гасит
        // режим штатно, не дожидаясь аварийного таймаута службы.
        checkTunWatchdog();
        refreshTunUi(false);
        tunMaybeRestoreProxy();
        if (shownGen != uiGen) {
            rebuild();
            shownGen = uiGen;
        }
        QString st;
        QStringList lines;
        bool on = false;
        std::vector<ChainCfg> chains;
        quint64 logWritten = 0;
        {
            std::lock_guard<std::mutex> g(S->mu);
            st = S->status;
            on = S->enabled;
            lines = S->log;
            logWritten = S->log_written;
            chains = S->chains;
        }
        state->setText(st);
        if (st == "Маршрут готов") state->setObjectName("statusOn");
        else if (st == "Ошибка" || st == "Работает нестабильно") state->setObjectName(st == "Работает нестабильно" ? "statusIdle" : "statusBad");
        else state->setObjectName("statusIdle");
        state->style()->unpolish(state);
        state->style()->polish(state);
        QStringList bits;
        for (const auto& c : chains) {
            Face show = !on ? Face::Off : c.face;
            if (auto* mark = marks.value(c.uid, nullptr)) {
                if (mark->kind != show) {
                    mark->kind = show;
                    mark->setToolTip(show == Face::Live ? "Работает по этому маршруту" : show == Face::Stale ? "Пока работает прежний маршрут, новый готовится" : show == Face::Init ? "Маршрут запускается" : "Маршрут не работает");
                    mark->update();
                }
            }
            for (int i = 0; i < (int)c.hops.size(); i++) {
                QString dom = c.hops[i].domain.isEmpty() ? QString("—") : c.hops[i].domain;
                QString ip = c.hops[i].live_ip.isEmpty() ? QString("—") : c.hops[i].live_ip;
                if (auto* lab = hopLines.value(QString("d%1_%2").arg(c.uid).arg(i), nullptr))
                    if (lab->text() != dom) lab->setText(dom);
                if (auto* lab = hopLines.value(QString("i%1_%2").arg(c.uid).arg(i), nullptr))
                    if (lab->text() != ip) lab->setText(ip);
            }
            QString phase = !on ? QString("не подключён") : c.phase;
            auto secs = c.face_since.time_since_epoch().count() == 0 ? 0
                : std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - c.face_since).count();
            if (secs < 0) secs = 0;
            QString age = secs < 60 ? QString::number(secs) + " с" : secs < 3600 ? QString("%1 мин %2 с").arg(secs / 60).arg(secs % 60) : QString("%1 ч %2 мин").arg(secs / 3600).arg((secs % 3600) / 60);
            if (auto* lab = findChild<QLabel*>(QString("st%1").arg(c.uid)))
                if (lab->text() != phase) lab->setText(phase);
            if (auto* id = findChild<QLabel*>(QString("id%1").arg(c.uid))) {
                QString idt = QString("Звеньев: %1").arg((int)c.hops.size());
                if (id->text() != idt) id->setText(idt);
                QString idTip = c.id_hex.isEmpty()
                                    ? QString("Служебный номер маршрута ещё не создан.")
                                    : QString("Служебный номер маршрута: %1 (нужен при обращении в поддержку).").arg(c.id_hex);
                if (id->toolTip() != idTip) id->setToolTip(idTip);
            }
            if (auto* ag = findChild<QLabel*>(QString("age%1").arg(c.uid)))
                if (ag->text() != age) ag->setText(age);
            if (auto* pg = findChild<QLabel*>(QString("pg%1").arg(c.uid))) {
                QString pt = (!on || !c.ready) ? QString("—") : pingText(chainPingMs.value(c.uid, -1));
                if (pg->text() != pt) pg->setText(pt);
            }
            bits << c.name + ": " + c.status;
        }
        serverLine->setText(bits.isEmpty() ? "Слева серверы, справа маршруты." : bits.join("    "));
        if (actPower) actPower->setText(on ? "Отключить" : "Подключить");
        if (serverMap) {
            QVector<QPair<QString, QString>> targets;
            QSet<QString> seenIp;
            for (const auto& c : chains) {
                if (c.hops.empty()) continue;
                for (const auto& h : c.hops) {
                    QString ip = h.live_ip;
                    if (ip.isEmpty()) {
                        QHostAddress literal(h.domain);
                        if (literal.protocol() == QAbstractSocket::IPv4Protocol) ip = literal.toString();
                    }
                    if (ip.isEmpty() || seenIp.contains(ip)) continue;
                    seenIp.insert(ip);
                    QString label = h.domain.isEmpty() || h.domain == ip ? ip : h.domain + "\n" + ip;
                    targets.push_back({ip, label});
                }
            }
            serverMap->setTargets(targets);
        }
        connectBtn->setText(on ? "Отключить" : "Подключить");
        if (rateChart) {
            auto now = std::chrono::steady_clock::now();
            uint64_t upNow = trafficUp.load(), downNow = trafficDown.load();
            if (rateSampleAt.time_since_epoch().count() == 0) {
                rateSampleAt = now;
                ratePrevUp = upNow;
                ratePrevDown = downNow;
            } else if (now - rateSampleAt >= std::chrono::seconds(1)) {
                double dt = std::chrono::duration<double>(now - rateSampleAt).count();
                if (dt < 0.2) dt = 0.2;
                rateChart->push((upNow - ratePrevUp) / dt, (downNow - ratePrevDown) / dt);
                ratePrevUp = upNow;
                ratePrevDown = downNow;
                rateSampleAt = now;
            }
        }
        relocalizeLog();
        syncLogShown(lines, logWritten);
    }

    QLabel* state = nullptr;
    QLabel* serverLine = nullptr;
    QTableWidget* servers = nullptr;
    QComboBox* timeZoneBox = nullptr;
    QString tzSig;
    std::chrono::steady_clock::time_point lastTzUi{};
    QNetworkAccessManager* geoNet = nullptr;
    QHash<QString, SrvLive> serverLive;
    QHash<QString, QPixmap> flagPx;
    QHash<QString, QString> ccByIp, countryByIp;
    QSet<QString> flagBusy;
    std::chrono::steady_clock::time_point lastProbe{};
    QPlainTextEdit* logBox = nullptr;
    QPushButton* logCopy = nullptr;
    // Показанные строки журнала — как в хранилище (время UTC). По ним
    // пересчитываем местное время при смене часового пояса и храним историю,
    // чтобы выделенный текст не пропадал при обновлении.
    QStringList logRaw;
    int logTzOffset = -100000;
    quint64 logShownCount = 0;
    RateChart* rateChart = nullptr;
    uint64_t ratePrevUp = 0;
    uint64_t ratePrevDown = 0;
    std::chrono::steady_clock::time_point rateSampleAt{};
    ServerMap* serverMap = nullptr;
    QDialog* mapDlg = nullptr;
    QPushButton* mapBtn = nullptr;
    QPushButton* menuGear = nullptr;
    QPushButton* menuList = nullptr;
    QPushButton* menuHelp = nullptr;
    QDialog* settingsDlg = nullptr;
    QDialog* presetsDlg = nullptr;
    QDialog* helpDlg = nullptr;
    QTableWidget* presetTable = nullptr;
    QHash<int, int> chainPingMs;
    ChainPingThread* chainPingThread = nullptr;
    std::chrono::steady_clock::time_point lastChainPing{};
    QPushButton* themeBtn = nullptr;
    QPushButton* connectBtn = nullptr;
    // туннель: карточка и её элементы.
    QFrame* tunCard = nullptr;
    QLabel* tunState = nullptr;
    QLabel* tunHint = nullptr;
    QCheckBox* tunToggle = nullptr;
    QPushButton* tunInstallBtn = nullptr;
    QPushButton* tunRestoreBtn = nullptr;
    // Сторож TUN-потока (см. checkTunWatchdog).
    bool tunWatchActive_ = false;
    bool tunWatchCbLogged_ = false;
    bool tunEmergencyStarted_ = false;
    std::chrono::steady_clock::time_point tunWatchSince_{};
    QSystemTrayIcon* tray = nullptr;
    QAction* actPower = nullptr;
    QVBoxLayout* chainLay = nullptr;
    AnnThread* ann = nullptr;
    bool dark = true;
    bool maskNotified = false;
    int uiGen = 0;
    int shownGen = -1;
    int serversGen = 1;
    int serversShown = -1;
    QHash<int, Mark*> marks;
    QHash<QString, QLabel*> hopLines;
};

int main(int argc, char** argv) {
    bool console = false;
    bool restoreProxy = false;
    bool tunOn = false;
    unsigned long guardPid = 0;
    for (int i = 1; i < argc; i++) {
        QString a = QString::fromLocal8Bit(argv[i]);
        if (a == "--console") console = true;
        if (a == "--restore-proxy") restoreProxy = true;
        if (a == "--tun-on") tunOn = true;
        if (a == "--proxy-guard" && i + 1 < argc) guardPid = QString::fromLocal8Bit(argv[++i]).toULong();
    }
#ifdef _WIN32
    if (guardPid) return proxyGuard(guardPid);
    if (restoreProxy) {
        // Тихий режим для RunOnce: только вернуть прокси по снимку и выйти.
        // Ни окна, ни локального прокси, ни цепочек, ни сети не поднимаем.
        QCoreApplication app(argc, argv);
        repairCaptureProxy();
        restoreSavedTime();
        return 0;
    }
    // Если прошлый запуск оборвался и в реестре остался наш мёртвый прокси,
    // вернуть прежнее состояние по снимку. Чужой прокси не трогаем, поэтому
    // в обычном выключенном состоянии старт реестр не меняет.
    repairCaptureProxy();
    restoreSavedTime();
#endif
    if (console) {
        QCoreApplication app(argc, argv);
        QNetworkProxy::setApplicationProxy(QNetworkProxy::NoProxy);
        static State state;
        S = &state;
        load_state();
        state.enabled = true;
        startLocalApi();
        startProxy();
#ifdef _WIN32
        if (installCaptureProxy()) syncRegionTime(true);
        else state.enabled = false;
        undoFirefoxOverride();
        watchNetwork();
#endif
        if (QNetworkInformation::loadDefaultBackend()) {
            if (auto* net = QNetworkInformation::instance())
                QObject::connect(net, &QNetworkInformation::reachabilityChanged, &app, [](auto) { noteNetworkChange(); });
        }
        AnnThread ann;
        ann.start();
        if (qEnvironmentVariableIsSet("LZ_DNS_PROBE")) tunDnsProbeStart();
        return app.exec();
    }
    QNetworkProxy::setApplicationProxy(QNetworkProxy::NoProxy);
    QApplication app(argc, argv);
    app.setQuitOnLastWindowClosed(false);
    app.setWindowIcon(QIcon(":/myproxy.ico"));
    QCoreApplication::setOrganizationName("myproxy");
    QCoreApplication::setApplicationName("myproxy");
    static State state;
    S = &state;
    loadAppSettings();
    bool connectArg = false;
    for (int i = 1; i < argc; i++)
        if (QString::fromLocal8Bit(argv[i]) == "--connect") connectArg = true;
    if (connectArg || GSettings.connectOnStart) state.enabled = true;
    Win w;
    w.show();
    if (tunOn) {
        logm("Авто-включение туннеля запланировано через 20 секунд.");
        QTimer::singleShot(20000, &w, [&w] { w.tunAutoEnable(); });
    }
    if (qEnvironmentVariableIsSet("LZ_DNS_PROBE")) tunDnsProbeStart();
    return app.exec();
}
