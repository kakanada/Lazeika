#include "client_common.hpp"
#include "client_ui.hpp"
#include "client_log.hpp"
#include "client_settings.hpp"
#include "client_chains.hpp"
#include "client_sysproxy.hpp"
#include "client_mask.hpp"
#include "client_tun.hpp"
#include "client_api.hpp"
#include "client_flows.hpp"
#include "client_version.hpp"

#include <QDesktopServices>

// Публичный репозиторий ПК-клиента. Ссылка на него есть в справке: оттуда
// пользователь сам берёт свежую сборку, когда автообновление недоступно.
static const char* kUpdatesUrl = "https://github.com/kakanada/lazeyka-desktop";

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
// Проверка связи с узлом. Основной путь — поток уже открытого общего
// соединения (v2) к этому же узлу: ни нового TCP, ни нового TLS-рукопожатия,
// плюс работает возобновление сессии. Отдельное короткое TLS-соединение
// остаётся только запасным путём, когда общего соединения к узлу ещё нет.
// Пинг потоком — кадр MPX1 с несуществующим идентификатором цепочки: узел
// отвечает в тот же поток kError, то есть это честный round-trip по живому
// TLS/h2 без выхода в интернет и без создания цепочек на узле.
class ServerTlsPing : public QThread {
public:
    QString key, label, host, tlsName;
    int port = 0;
    WireProfile wire;
    QString error;
    int result = -2;  // мс или -2 (не отвечает)
    // Живое общее соединение к этому узлу (если узел — первый шаг маршрута).
    std::shared_ptr<mpx::H2Mux> mux;
    bool viaPool = false;

    int poolPing() {
        int32_t sid = mux->openStream("/api/v1/sync", "application/json");
        if (sid < 0) return -2;
        // Идентификатор цепочки заведомо неизвестен узлу: он ответит kError.
        mpx::Frame f;
        f.type = mpx::kControl;
        const mpx::Bytes rnd = mpx::random_bytes(16);
        std::memcpy(f.chain.data(), rnd.data(), 16);
        f.payload.assign(16, 0);
        mpx::Bytes enc;
        mpx::append_frame(enc, f);
        // Время считаем от отправки кадра: ожидание, пока насос заберёт
        // команду открытия потока, к сетевой задержке не относится.
        const auto t0 = std::chrono::steady_clock::now();
        auto spent = [&] {
            return (int)std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0).count();
        };
        if (!mux->writeStream(sid, enc.data(), enc.size())) {
            mux->closeStream(sid);
            return -2;
        }
        uint8_t buf[512];
        const int n = mux->readStream(sid, buf, sizeof(buf), 1500);
        mux->closeStream(sid);
        return n > 0 ? std::max(1, spent()) : -2;
    }

    void run() override {
        if (mux && mux->alive()) {
            viaPool = true;
            result = poolPing();
            if (result <= 0) error = "нет ответа через общее соединение";
            return;
        }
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
                 .arg(tunBusy() ? "да" : "нет").arg(tunThreadRunning() ? "да" : "нет"));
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
        themeBtn->setToolTip("Переключить окно на светлое оформление.");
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
        tunTitle->setToolTip("Направить трафик компьютера через маршрут по правилам «Забирает», не настраивая прокси в каждой программе. Включается по кнопке и только когда маршрут уже работает.");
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
        servers->setHorizontalHeaderLabels({"Флаг", "Название и домен", "Состояние", "Отклик"});
        servers->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Fixed);
        servers->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
        servers->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Fixed);
        servers->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Fixed);
        servers->setColumnWidth(0, 40);
        servers->setColumnWidth(2, 84);
        servers->setColumnWidth(3, 64);
        servers->horizontalHeader()->setStretchLastSection(false);
        // Прокрутка вбок не нужна: «Название и домен» тянется, остальные
        // колонки узкие и влезают в панель при любой разумной ширине окна.
        servers->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        servers->verticalHeader()->hide();
        servers->setSelectionBehavior(QAbstractItemView::SelectRows);
        servers->setSelectionMode(QAbstractItemView::SingleSelection);
        servers->setEditTriggers(QAbstractItemView::NoEditTriggers);
        servers->setShowGrid(false);
        servers->setWordWrap(false);
        servers->setTextElideMode(Qt::ElideRight);
        servers->setIconSize(QSize(28, 20));
        servers->setContextMenuPolicy(Qt::CustomContextMenu);
        servers->setToolTip("Правый щелчок: добавить сервер, удалить или проверить связь сразу, не дожидаясь автоопроса.");
        if (auto* flagHead = servers->horizontalHeaderItem(0)) flagHead->setToolTip("Страна, где находится сервер");
        if (auto* nameHead = servers->horizontalHeaderItem(1)) nameHead->setToolTip("Название сервера, рядом — его доменное имя. Полное описание домена видно во всплывающей подсказке");
        if (auto* stateHead = servers->horizontalHeaderItem(2)) stateHead->setToolTip("Зелёный — сервер отвечает, красный — нет ответа");
        if (auto* pingHead = servers->horizontalHeaderItem(3)) pingHead->setToolTip("Время ответа сервера. Проверяется через уже открытое соединение; новое открывается, только если его ещё нет. Проверить сейчас — правый щелчок по строке");
        serverLay->addWidget(serverTitle);
        serverLay->addWidget(servers, 1);
        timeZoneBox = new QComboBox;
        timeZoneBox->setObjectName("field");
        timeZoneBox->setIconSize(QSize(22, 16));
        timeZoneBox->setToolTip("Пока компьютер подключён, время и страна берутся у выбранного сервера или цепочки. Пункт «Местное время» ничего не меняет, а «По текущему серверу» следует за тем сервером, через который идёт трафик.");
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
        // Время «по цепочке»: окно знает, какой сервер последний в цепочке,
        // и отдаёт его страну модулю маскировки.
        setChainTimeProfileResolver([this](int uid) { return chainPlaceProfile(uid); });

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
            if (on && prof.startsWith("chain:")) maybeApplyChainTime();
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
            // Штатный выход помечается флагом первым же действием: по нему
            // сторож прокси отличает выход пользователя от аварии и не
            // перезапускает клиент.
            markCleanExit();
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
                    logm("Туннель: он включён, а приложение уже закрывалось. Обычные настройки сети вернутся автоматически.");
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
        if (!on && (tunThreadRunning() || tunRunView().on)) {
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
    // Поток отмечает heartbeat на каждой итерации своего цикла, поэтому
    // замерший heartbeat — это затык в синхронном колбэке или на блокирующем
    // вводе-выводе, а не простой без трафика: пока поток жив, heartbeat растёт
    // и тогда, когда пользователь ничего не грузит.
    static constexpr uint64_t kTunStallMs = 10000;
    // Включение и выключение законно молчат дольше: поток ждёт службу (старт —
    // до 45 с на попытку, остановка — до 15 с), поэтому порог для них больше.
    static constexpr uint64_t kTunStartStallMs = 120000;
    // Жёсткий срок подготовки после включения адаптера: проверка сети, выбор
    // цепочки, подъём DNS-соединения, init стека и самодиагностика. На этом
    // участке heartbeat отмечает отдельный поток (TunPrepareBeat), поэтому
    // порог застоя его не ловит; если подготовка не уложилась в срок — это
    // настоящий отказ, и режим надо гасить, а не держать ПК без сети.
    // Самодиагностика сама по себе занимает до ~12 с (две попытки по 4 с
    // DNS-бюджета + пауза 1,5 с), поэтому срок с запасом.
    static constexpr uint64_t kTunPrepareMaxMs = 45000;
    static constexpr uint64_t kTunStopStallMs = 30000;
    // Счётчики пакетов обновляются раз в 5 с. Если менялись не дольше этого
    // окна, реальный трафик идёт и гасить режим нельзя.
    static constexpr uint64_t kTunTrafficFreshMs = 15000;
    // Сколько ждём подтверждения STOP, прежде чем считать, что штатное
    // выключение не удалось (служба останавливается до 15 с).
    static constexpr std::chrono::seconds kTunStopWait{20};
    // Сторож вызывается раз в 400 мс. Больший разрыв значит, что окно не
    // просыпалось (сон ПК или долгий модальный вызов): судить о потоке по
    // возрасту heartbeat в этот момент нельзя.
    static constexpr uint64_t kTunTickGapMs = 3000;

    // Сброс наблюдения: режим выключен, новый сеанс или окно просыпалось
    // после паузы — прежние замеры больше не годятся.
    void resetTunWatch() {
        tunWatchActive_ = false;
        tunEmergencyStarted_ = false;
        tunEmergencySlowLogged_ = false;
        tunWatchCbLogged_ = false;
        tunWatchTickMs_ = 0;
        tunWatchBeatMs_ = 0;
        tunWatchBeatSeenMs_ = 0;
        tunWatchPkts_ = 0;
        tunWatchPktMs_ = 0;
    }

    // Сторож TUN-потока. Настоящее зависание — нет ни heartbeat, ни новых
    // пакетов. Тогда сначала пытаемся выключить режим штатно (STOP по каналу,
    // без UAC) и отменяем блокирующее чтение/запись. Аварийный --restore с UAC
    // — только если поток на это не отреагировал.
    void checkTunWatchdog() {
        TunRunView run = tunRunView();
        const bool active = run.on || run.starting || run.preparing || run.stopping;
        if (!active) {
            resetTunWatch();
            return;
        }
        const uint64_t now = GetTickCount64();
        const TunDiagView diag = tunDiagView();
        // Окно могло не просыпаться: ПК уходил в сон или UI был занят долгим
        // вызовом. Тогда возраст heartbeat ничего не говорит о потоке —
        // пересчитываем базу наблюдения, иначе исправный туннель гасится сразу
        // после возвращения окна. Начатый отсчёт остановки тоже начинаем
        // заново: старые замеры к текущему моменту не относятся.
        const uint64_t prevTick = tunWatchTickMs_;
        tunWatchTickMs_ = now;
        if (prevTick != 0 && now - prevTick > kTunTickGapMs) {
            tunWatchBeatMs_ = diag.beatMs;
            tunWatchBeatSeenMs_ = now;
            tunWatchPkts_ = run.pktIn + run.pktOut;
            tunWatchPktMs_ = now;
            if (tunWatchActive_) tunWatchSince_ = std::chrono::steady_clock::now();
            logm(QString("Туннель: окно не просыпалось %1 с — проверяю поток заново.")
                     .arg((now - prevTick) / 1000));
            return;
        }
        // Поток ещё не отметился после запуска: судить не о чем.
        if (diag.beatMs == 0) return;
        // Колбэк дольше 5 с: пишем аварийный лог один раз, с именем колбэка.
        const int cb = diag.cbId;
        if (!tunWatchCbLogged_ && cb >= 0) {
            const uint64_t cbStart = diag.cbStartMs;
            if (cbStart && now - cbStart > 5000) {
                tunWatchCbLogged_ = true;
                logm(QString("Туннель: обработка данных идёт дольше 5 с (%1 с) — "
                             "маршрут отвечает слишком медленно.")
                         .arg((now - cbStart) / 1000.0, 0, 'f', 1));
            }
        }
        // Свежий трафик: счётчики пакетов из состояния потока выросли недавно.
        const uint64_t pktSum = run.pktIn + run.pktOut;
        if (pktSum != tunWatchPkts_) {
            tunWatchPkts_ = pktSum;
            tunWatchPktMs_ = now;
        }
        const bool trafficFresh =
            tunWatchPktMs_ != 0 && now - tunWatchPktMs_ < kTunTrafficFreshMs;
        // Heartbeat растёт, пока поток крутит цикл, — это главный признак
        // жизни. Его возраст считаем от последнего изменения.
        if (diag.beatMs != tunWatchBeatMs_) {
            tunWatchBeatMs_ = diag.beatMs;
            tunWatchBeatSeenMs_ = now;
        }
        if (tunWatchBeatSeenMs_ == 0) tunWatchBeatSeenMs_ = now;
        // Пока режим включается (в том числе подготовка после включения
        // адаптера) или выключается, поток занят вызовами службы и работой с
        // цепочкой — heartbeat законно молчит, порог для этих состояний свой.
        // Обычный порог в 10 с применяется только к рабочему циклу: иначе
        // подготовка (проверка сети, DNS-соединение, init стека) съедала всё
        // окно и живой туннель гасился сразу после включения.
        const uint64_t stallLimit = (run.starting || run.preparing) ? kTunStartStallMs
                                   : run.stopping ? kTunStopStallMs
                                                  : kTunStallMs;
        const uint64_t beatAgeMs = now - tunWatchBeatSeenMs_;
        // Подготовка не может длиться вечно: heartbeat на этом участке
        // отмечает отдельный поток (см. TunPrepareBeat в client_tun.cpp),
        // поэтому сам по себе он застой не покажет. Жёсткий срок держит
        // «вечный» heartbeat от маскировки настоящего зависания: если
        // подготовка не уложилась — это отказ, режим гасим как обычно.
        const bool prepareOverdue =
            run.preparing && run.prepareSinceMs != 0 &&
            now - run.prepareSinceMs > kTunPrepareMaxMs;
        if (!tunWatchActive_) {
            // Простой без трафика — не зависание: heartbeat растёт, а пакетов
            // в покое и не должно быть. Ждём застоя дольше порога и отсутствия
            // свежего трафика.
            if (!prepareOverdue && (beatAgeMs < stallLimit || trafficFresh))
                return;
            // Потока уже нет: он завершился сам, состояние режима обновится в
            // onFinished. Это не зависание — UAC поднимать не за что.
            if (!diag.threadRunning) {
                resetTunWatch();
                return;
            }
            tunWatchActive_ = true;
            tunWatchSince_ = std::chrono::steady_clock::now();
            if (prepareOverdue) {
                logm(QString("Туннель: подготовка идёт дольше %1 с "
                             "(адаптер включён, рабочий цикл не начался) — "
                             "выключаю туннель и возвращаю обычные настройки сети.")
                         .arg(kTunPrepareMaxMs / 1000));
            } else {
                logm(QString("Туннель: поток не подаёт признаков жизни %1 с "
                             "(heartbeat не растёт, новых пакетов нет: принято %2, "
                             "отправлено %3) — выключаю туннель и возвращаю "
                             "обычные настройки сети.")
                         .arg(beatAgeMs / 1000)
                         .arg(run.pktIn)
                         .arg(run.pktOut));
            }
            tunCancelThreadIo();
            tunStopAsync();
            return;
        }
        // STOP уже запрошен. Ждём подтверждения (поток завершился и состояние
        // режима сброшено).
        if (!diag.threadRunning && !tunRunView().on && !tunRunView().stopping) {
            logm("Туннель: штатное выключение подтвердилось, аварийное восстановление не нужно.");
            resetTunWatch();
            return;
        }
        if (tunEmergencyStarted_) return;
        const auto waited = std::chrono::steady_clock::now() - tunWatchSince_;
        if (waited < std::chrono::seconds(10)) return;
        // Аварийный --restore с UAC — только для настоящего зависания: поток
        // не подаёт признаков жизни и на STOP не отреагировал. Живой, но
        // медленный поток не трогаем: он ещё закроется штатно, а сеть вернёт
        // служба своим сторожем. Так UAC не поднимается зря.
        const bool alive = beatAgeMs < kTunStallMs || trafficFresh;
        if (alive) {
            if (!tunEmergencySlowLogged_ && waited >= kTunStopWait) {
                tunEmergencySlowLogged_ = true;
                logm("Туннель: остановка идёт долго, но поток ещё работает — "
                     "жду штатного выключения.");
            }
            return;
        }
        tunEmergencyStarted_ = true;
        tunSetForcedError(true);
        logm("Туннель: поток завис и не реагирует на остановку — возвращаю настройки сети аварийно.");
        tunEmergencyRestore();
        // Сеть вернули принудительно: обновляем карточку и список серверов,
        // чтобы интерфейс не остался с устаревшими статусами/пингами.
        uiAfterTunOff();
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
        if (run.on && onConfirmed && !run.preparing) {
            text = "Включён";
            hint = run.adapter.isEmpty()
                       ? QString("Весь трафик компьютера идёт через маршрут.")
                       : QString("Сетевой адаптер «%1». Весь трафик компьютера идёт через маршрут.").arg(run.adapter);
        } else if (run.starting || run.preparing) {
            // Адаптер уже включён, но рабочий цикл ещё не пошёл: проверяю
            // сеть, маршрут и DNS. Врать «Включён» в этот момент нельзя.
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
            tunToggle->setChecked((run.on && onConfirmed) || run.starting ||
                                  run.preparing || run.stopping);
        }
        QString tip = "Весь трафик компьютера пойдёт через выбранный маршрут. При выключении сеть вернётся в обычное состояние.";
        if (run.on && onConfirmed && !run.preparing && run.pktIn + run.pktOut > 0)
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
        tunPruneThreadSlot();
        if (tunBusy() || tunThreadRunning()) {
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
            "Трафик компьютера пойдёт через выбранный маршрут по правилам «Забирает» "
            "(программы, сайты, адреса); остальное открывается напрямую, с обычного IP.\n\n"
            "• Системный прокси на это время будет отключён, чтобы трафик не пошёл по кругу.\n"
            "• Программы в туннеле узнаются так же, как в обычном режиме — правила по программам работают.\n"
            "• Если ни в одном маршруте нет правил, через маршрут пойдёт весь трафик.\n"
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
        // Сеанс поднимает модуль TUN: сам снимает наш системный прокси,
        // сбрасывает диагностику прошлого сеанса и заводит поток.
        tunStartSession(hints, this, [this] {
            // Режим закончился (штатно или аварийно): сеть уже возвращена
            // службой, принудительно обновляем серверы/флаги/пинги.
            uiAfterTunOff();
        });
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

    // Проверка раскладки таблицы серверов (LZ_UI_TRACE=1): видна ли
    // горизонтальная прокрутка и сколько места досталось колонкам.
    void resizeEvent(QResizeEvent* event) override {
        QMainWindow::resizeEvent(event);
        if (!qEnvironmentVariableIsSet("LZ_UI_TRACE") || !servers) return;
        if (width() == traceLastW) return;
        traceLastW = width();
        // Раскладка пересчитывается после обработки изменения размера,
        // поэтому меряем ещё раз с задержкой — уже установившееся состояние.
        QTimer::singleShot(300, this, [this] { traceLayout("устоялось"); });
        traceLayout("сразу");
    }

    void traceLayout(const char* when) {
        auto* hb = servers->horizontalScrollBar();
        int sum = 0;
        for (int c = 0; c < servers->columnCount(); c++) sum += servers->columnWidth(c);
        logm(QString("Раскладка серверов (%1): окно %2x%3, поле таблицы %4 px, сумма колонок %5 px, прокрутка вбок %6 (предел %7), колонки %8")
                 .arg(QString::fromUtf8(when)).arg(width()).arg(height())
                 .arg(servers->viewport()->width()).arg(sum)
                 .arg(hb->isVisible() ? "видна" : "скрыта").arg(hb->maximum())
                 .arg([this] {
                     QStringList w;
                     for (int c = 0; c < servers->columnCount(); c++) w << QString::number(servers->columnWidth(c));
                     return w.join('/');
                 }()));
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
        themeBtn->setToolTip(dark ? "Переключить окно на светлое оформление." : "Переключить окно на тёмное оформление.");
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
        // Проверка связи раз в 30–60 с (рандом) и только через уже открытое
        // общее соединение к узлу; отдельное короткое TLS-соединение — лишь
        // когда пула к этому узлу нет. Раньше был «голый» TCP-connect каждые ~10 с.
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

    // Название сервера и рядом — доменное имя: по нему узел отвечает и оно
    // нужно при обращении в поддержку, а в первом столбце места мало.
    QString serverLabel(const ServerInfo& s) const {
        const QString title = s.title();
        const QString dom = s.domains.isEmpty() ? QString() : s.domains.first().trimmed();
        if (dom.isEmpty() || dom.compare(title, Qt::CaseInsensitive) == 0) return title;
        return title + "  ·  " + dom;
    }

    QString serverTip(const ServerInfo& s) const {
        QStringList lines;
        if (!s.name.trimmed().isEmpty()) lines << QString("Название: ") + s.name.trimmed();
        if (!s.domains.isEmpty()) lines << QString("Домен: ") + s.domains.join(", ");
        if (!s.connect_ip.trimmed().isEmpty()) lines << QString("Адрес для подключения: ") + s.connect_ip.trimmed();
        if (!s.slot.isEmpty()) lines << QString("Ключ: ") + s.slot;
        if (lines.isEmpty()) lines << QString("Домен не указан");
        return lines.join("\n");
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
        auto* name = new QTableWidgetItem(serverLabel(s));
        name->setToolTip(serverTip(s));
        mark(name);
        auto* st = new QTableWidgetItem;
        int kind = live.ping >= 0 ? 1 : live.ping == -2 ? 2 : 0;
        st->setIcon(QIcon(dotIcon(kind == 1 ? QColor("#3cba6e") : kind == 2 ? QColor("#e06c6c") : QColor("#8b93a3"))));
        st->setToolTip(kind == 1 ? "Отвечает" : kind == 2 ? "Не отвечает" : "Проверяю…");
        st->setTextAlignment(Qt::AlignCenter);
        mark(st);
        auto* ping = new QTableWidgetItem(live.ping >= 0 ? QString::number(live.ping) + " мс" : live.ping == -2 ? QString("нет") : QString("—"));
        ping->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
        ping->setToolTip("Время ответа сервера. Проверяется через уже открытое соединение; новое открывается, только если его ещё нет");
        mark(ping);
        servers->setItem(row, 0, flag);
        servers->setItem(row, 1, name);
        servers->setItem(row, 2, st);
        servers->setItem(row, 3, ping);
        servers->setRowHeight(row, 36);
    }

    // Немедленная проверка связи из контекстного меню: сбрасываем срок
    // автоопроса и запускаем замер прямо сейчас.
    void pingServerNow(const QString& key) {
        ServerInfo target;
        bool found = false;
        {
            std::lock_guard<std::mutex> g(S->mu);
            for (const auto& s : S->servers)
                if (serverKey(s) == key) { target = s; found = true; break; }
        }
        if (!found) return;
        auto& live = serverLive[key];
        if (live.pinging) return;
        live.pinging = true;
        live.ping = -1;
        live.nextPing = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        patchServerRow(key);
        startPing(target, key);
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
            st->setToolTip(kind == 1 ? "Отвечает" : kind == 2 ? "Не отвечает" : "Проверяю…");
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
        QTableWidgetItem* hit = servers->itemAt(pos);
        if (hit) servers->selectRow(hit->row());
        QMenu menu(servers);
        menu.addAction("Добавить из буфера обмена", this, [this] { addFromClipboard(); });
        menu.addAction("Добавить из текстового файла", this, [this] { addFromFile(); });
        menu.addAction("Добавить из текста", this, [this] { addFromTextDialog(); });
        menu.addSeparator();
        // Ручная проверка: результат появляется сразу, ждать автоопрос
        // (раз в 30–60 с) не нужно.
        QString key;
        if (hit) {
            if (auto* first = servers->item(hit->row(), 0)) key = first->data(Qt::UserRole).toString();
        }
        const bool pinging = !key.isEmpty() && serverLive.value(key).pinging;
        QAction* check = menu.addAction(pinging ? QString("Проверяю…") : QString("Проверить связь"), this, [this, key] {
            if (!key.isEmpty()) pingServerNow(key);
        });
        check->setEnabled(!key.isEmpty() && !pinging);
        QAction* del = menu.addAction("Удалить сервер", this, [this] { removeServer(); });
        del->setEnabled(servers->currentRow() >= 0 && hit != nullptr);
        // След для отладки (LZ_UI_TRACE=1): какие пункты предлагает меню.
        if (qEnvironmentVariableIsSet("LZ_UI_TRACE")) {
            QStringList seen;
            for (auto* a : menu.actions())
                seen << (a->isSeparator() ? QString("---")
                                          : a->text() + (a->isEnabled() ? "" : " (недоступно)"));
            logm(QString("Меню серверов: %1; строка выбрана %2")
                     .arg(seen.join(", "), hit ? "да" : "нет"));
        }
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

    void finishPing(const QString& key, int ms, bool viaPool = false, const QString& label = QString()) {
        auto& live = serverLive[key];
        live.pinging = false;
        live.ping = ms;
        patchServerRow(key);
        // Диагностика (LZ_PING_TRACE=1): откуда взялся пинг. В обычной работе
        // молчим, чтобы не засорять журнал строкой на каждую проверку.
        if (qEnvironmentVariableIsSet("LZ_PING_TRACE"))
            logm(QString("Проверка связи %1: %2%3.")
                     .arg(label.isEmpty() ? key.section('\n', 0, 0) : label,
                          ms > 0 ? QString::number(ms) + " мс" : QString("нет"),
                          viaPool ? QString(", потоком общего соединения")
                                  : QString(", отдельным TLS-соединением")));
    }

    // Живое общее соединение (v2) к узлу, если узел — первый шаг готового
    // маршрута. Только оно позволяет проверить связь, не открывая новое TCP.
    std::shared_ptr<mpx::H2Mux> poolForServer(const ServerInfo& target) {
        bool on = false;
        std::vector<ChainCfg> chains;
        std::vector<ServerInfo> servers;
        {
            std::lock_guard<std::mutex> g(S->mu);
            on = S->enabled;
            chains = S->chains;
            servers = S->servers;
        }
        if (!on) return {};
        for (const auto& c : chains) {
            if (!c.enabled) continue;
            if (!c.ready || c.proto != 2 || c.hops.empty()) continue;
            const auto& hop = c.hops[0];
            if (hop.server_id != target.id) continue;
            if (!hop.slot.isEmpty() && hop.slot != target.slot) continue;
            const ServerInfo* srv = nullptr;
            for (const auto& s : servers) {
                if (s.id != hop.server_id) continue;
                if (!hop.slot.isEmpty() && s.slot != hop.slot) continue;
                srv = &s;
                break;
            }
            if (!srv) continue;
            QString domain = hop.domain;
            if (domain.isEmpty() && !srv->domains.isEmpty()) domain = srv->domains.first();
            if (domain.isEmpty()) continue;
            auto group = muxGet(c.uid, muxKeyFor(c.live, *srv, domain));
            if (!group) continue;
            auto mux = group->pick();
            if (mux && mux->alive()) return mux;
        }
        return {};
    }

    void startPing(const ServerInfo& s, const QString& key) {
        const QString domain = s.domains.isEmpty() ? QString() : s.domains.first();
        const QString host = s.connect_ip.trimmed().isEmpty() ? domain : s.connect_ip.trimmed();
        int port = portOf(s).toInt();
        if (port <= 0) port = 18443;
        if (host.isEmpty() || port <= 0) { finishPing(key, -2); return; }
        auto* th = new ServerTlsPing;
        th->key = key;
        th->label = s.title();
        th->host = host;
        th->tlsName = domain;  // SNI и проверка сертификата — всегда по домену
        th->port = port;
        th->wire = wireProfileFor("auto");
        // Сначала пробуем поток уже открытого общего соединения к этому узлу:
        // нового TCP/TLS не появляется. Отдельное соединение — только если
        // общего пула к узлу нет (или он не поднялся).
        th->mux = poolForServer(s);
        connect(th, &QThread::finished, this, [this, th] {
            finishPing(th->key, th->result, th->viaPool, th->label);
            th->deleteLater();
        });
        th->start();
    }

    void askCountry(const QString& key, const QString& ip) {
        if (!geoNet || ip.isEmpty()) return;
        ipByServerKey.insert(key, ip);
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

    // Страна и часовой пояс цепочки — по её последнему серверу (через него
    // трафик и выходит в интернет). Строка «страна|зона», как у профилей
    // времени; пусто — страна этого сервера ещё не определилась.
    QString chainPlaceProfile(int uid) const {
        QString ip;
        {
            std::lock_guard<std::mutex> g(S->mu);
            const ChainCfg* chain = nullptr;
            for (const auto& c : S->chains)
                if (c.uid == uid) { chain = &c; break; }
            if (!chain || chain->hops.empty()) return {};
            const auto& hop = chain->hops.back();
            for (const auto& s : S->servers) {
                if (s.id != hop.server_id) continue;
                if (!hop.slot.isEmpty() && s.slot != hop.slot) continue;
                ip = ipByServerKey.value(serverKey(s));
                break;
            }
        }
        if (ip.isEmpty()) return {};
        std::lock_guard<std::mutex> g(placeMu);
        auto it = placeByIp.constFind(ip);
        if (it == placeByIp.cend()) return {};
        const PlaceZone& place = it.value();
        if (place.cc.size() != 2) return {};
        return place.cc + "|" + place.iana;
    }

    // Профиль времени «chain:<uid>» применяется, как только страна сервера
    // этой цепочки станет известна. Повторно время не переставляем: помним,
    // какой профиль уже применён.
    void maybeApplyChainTime() {
        QString prof;
        { std::lock_guard<std::mutex> g(settingsMu); prof = GSettings.timeProfile.trimmed(); }
        if (!prof.startsWith("chain:")) return;
        bool on = false;
        { std::lock_guard<std::mutex> g(S->mu); on = S->enabled; }
        if (!on) return;
        bool num = false;
        const int uid = prof.mid(6).toInt(&num);
        if (!num) return;
        const QString want = chainPlaceProfile(uid);
        if (want.isEmpty() || want == chainTimeApplied) return;
        chainTimeApplied = want;
        syncRegionTime(true);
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
        // Время по конкретной цепочке: у разных цепочек последние серверы в
        // разных странах, и часы удобнее привязать к нужной, а не к текущей.
        {
            std::vector<ChainCfg> chains;
            { std::lock_guard<std::mutex> g(S->mu); chains = S->chains; }
            for (const auto& c : chains) {
                if (!c.enabled) continue;
                const QString prof = chainPlaceProfile(c.uid);
                const QString cc = prof.section('|', 0, 0);
                const QString iana = prof.section('|', 1, 1);
                QString text = QString("По цепочке «%1»").arg(c.name);
                if (cc.size() == 2) {
                    if (!iana.isEmpty()) text += "  " + zoneClock(iana, 0);
                    fetchFlag(cc);
                }
                rows.push_back({"chain:" + QString::number(c.uid), text, cc});
            }
        }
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
            auto& live = serverLive[key];
            if (!live.pinging &&
                (live.nextPing.time_since_epoch().count() == 0 || now >= live.nextPing)) {
                live.pinging = true;
                live.nextPing = now + std::chrono::seconds(30 + (int)(mpx::random_bytes(1)[0] % 31));
                // Если у узла есть живое общее соединение, пинг идёт его
                // потоком — без нового TCP/TLS каждые 10–15 с по всем узлам.
                startPing(s, key);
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
        auto* rest = new QCheckBox("Весь остальной трафик, который не забрали другие маршруты");
        rest->setChecked(false);
        // DNS-запросы через эту цепочку. Если галочка стоит в нескольких
        // маршрутах, работает верхняя по списку.
        auto* dnsVia = new QCheckBox("DNS идёт через эту цепочку");
        dnsVia->setToolTip(
            "В туннеле запросы к DNS-серверам идут через эту цепочку, а не "
            "напрямую.\n"
            "Если галочка стоит в нескольких маршрутах, применяется верхний "
            "по списку.");
        {
            std::lock_guard<std::mutex> g(S->mu);
            if (ChainCfg* c = chainBy(uid)) {
                rest->setChecked(c->fallback);
                dnsVia->setChecked(c->dns_via_chain);
            }
        }
        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        if (auto* ok = buttons->button(QDialogButtonBox::Ok)) ok->setText("ОК");
        if (auto* cancel = buttons->button(QDialogButtonBox::Cancel)) cancel->setText("Отмена");
        auto* bottom = new QHBoxLayout;
        auto* boxes = new QVBoxLayout;
        boxes->addWidget(rest);
        boxes->addWidget(dnsVia);
        bottom->addLayout(boxes, 1);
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
            c->dns_via_chain = dnsVia->isChecked();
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
        return "сервер не найден";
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
                {"enabled", mpx::jbool(c.enabled)},
                {"entry", mpx::jobj({{"apps", jlist(c.entry.apps)},
                                      {"domains", jlist(c.entry.domains)},
                                      {"ips", jlist(c.entry.ips)},
                                      {"dns", mpx::jbool(c.dns_via_chain)}})},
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
        auto* restartCrash = new QCheckBox("Перезапускать клиент при сбое");
        restartCrash->setChecked(restartOnCrash());
        restartCrash->setToolTip("Если приложение аварийно завершится, оно запустится снова и восстановит туннель.");
        auto* restartHint = new QLabel("Если приложение аварийно завершится, оно запустится снова и восстановит туннель. "
                                       "При обычном выходе кнопкой «Закрыть» перезапуска не будет.");
        restartHint->setObjectName("muted");
        restartHint->setWordWrap(true);
        auto* allowBypass = new QCheckBox("Пробовать следующий сервер, если этот не отвечает");
        allowBypass->setChecked(cur.allowBypass);
        allowBypass->setToolTip("Если сервер не отвечает, подключение может уйти через следующий сервер. Точные пределы задаются в настройках звена.");
        auto* maskLocale = new QCheckBox("Показывать язык и регион выбранной страны");
        maskLocale->setChecked(cur.maskLocale);
        maskLocale->setToolTip("Пока маршрут подключён, язык и регион Windows совпадают с выбранной страной. При отключении возвращаются прежние.");
        auto* maskBrowsers = new QCheckBox("Язык браузеров как у выбранной страны (нужен перезапуск браузера)");
        maskBrowsers->setChecked(cur.maskBrowsers);
        maskBrowsers->setToolTip("В Edge, Chrome, Яндекс Браузере и Firefox выставляется язык и регион выбранной страны. Уже открытый браузер применит это после перезапуска.");
        auto* maskEnv = new QCheckBox("Настроить прокси для программ (нужен перезапуск)");
        maskEnv->setChecked(cur.maskEnv);
        maskEnv->setToolTip("Пока маршрут подключён, программы вроде Node, curl и подобные узнают о прокси из настроек Windows. При отключении вернутся прежние значения.");
        auto* rotate = new QSpinBox;
        rotate->setRange(15, 600);
        rotate->setSuffix(" с");
        rotate->setValue(cur.reannounce);
        rotate->setToolTip("Как часто пересобирать маршрут и менять сервер в звене, если серверов несколько.");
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
        auto* hint = new QLabel("Число «мс» рядом со статусом маршрута — время ответа проверочного адреса через этот маршрут. Проверка идёт раз в 15 секунд.");
        hint->setObjectName("muted");
        hint->setWordWrap(true);
        auto* box = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Close);
        box->button(QDialogButtonBox::Save)->setText("Сохранить");
        box->button(QDialogButtonBox::Close)->setText("Закрыть");
        form->addRow(autoStart);
        form->addRow(connectNow);
        form->addRow(restartCrash);
        form->addRow(restartHint);
        form->addRow(allowBypass);
        form->addRow(maskLocale);
        form->addRow(maskBrowsers);
        form->addRow(maskEnv);
        form->addRow("Как часто менять сервер", rotate);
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
            setRestartOnCrash(restartCrash->isChecked());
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
        dlg->resize(560, 400);
        auto* lay = new QVBoxLayout(dlg);
        auto* title = new QLabel("Лазейка");
        title->setObjectName("brand");
        // Короткое объяснение функций: что делает окно и зачем нужны кнопки.
        auto* what = new QLabel(
            "«Лазейка» направляет трафик через свои серверы. Слева — серверы, справа — маршруты из них. "
            "Нажмите «Подключить», чтобы сайты и программы пошли через маршрут; кнопка «Отключить» вернёт обычный интернет.\n\n"
            "Маршрут собирается из звеньев: чем больше звеньев, тем длиннее путь. Двойной щелчок по звену открывает его настройки. "
            "Галочка «Включена» у маршрута отключает и снова включает его целиком, не удаляя настройки. "
            "Карточка «Забирает» показывает, что через маршрут пойдёт: программы, сайты и адреса.\n\n"
            "Переключатель «Туннель» направляет трафик компьютера через маршрут, не настраивая прокси в каждой программе. "
            "Он работает, только когда подключение уже установлено и маршрут готов. "
            "Правила «Забирает» действуют и в туннеле: программа, сайт или адрес из списка идут через маршрут, "
            "остальное — напрямую, с обычного IP; если правила не заполнены ни в одном маршруте, через маршрут идёт всё. "
            "Галочка «DNS идёт через эту цепочку» в настройках «Забирает» направляет DNS-запросы через выбранный маршрут "
            "(если таких маршрутов несколько — через верхний).\n\n"
            "Журнал внизу показывает, что происходит. Время в журнале — по часам этого компьютера. "
            "Текст журнала можно выделять и копировать, он не пропадает при обновлении.");
        what->setObjectName("muted");
        what->setWordWrap(true);
        // Обновления лежат в публичном репозитории: ссылка открывает страницу
        // в браузере. Так сборку можно взять вручную, даже если обновление
        // через сервер недоступно.
        const QString accent = dark ? "#e0a15a" : "#9a6230";
        auto* updates = new QLabel(QStringLiteral("<a href=\"%1\" style=\"color:%2;\">Скачать обновления на GitHub</a>")
                                       .arg(QString::fromLatin1(kUpdatesUrl), accent));
        updates->setTextFormat(Qt::RichText);
        updates->setOpenExternalLinks(false);
        updates->setCursor(Qt::PointingHandCursor);
        updates->setToolTip(QString("Открыть в браузере страницу с обновлениями: %1").arg(QString::fromLatin1(kUpdatesUrl)));
        connect(updates, &QLabel::linkActivated, dlg, [](const QString& url) {
            QDesktopServices::openUrl(QUrl(url));
        });
        auto* ver = new QLabel(QString("Версия %1").arg(appVersion()));
        auto* built = new QLabel(QString("Собрано %1").arg(appBuildStamp()));
        auto* who = new QLabel(QString("Автор %1").arg(appAuthor()));
        for (auto* lab : {ver, built, who}) lab->setObjectName("muted");
        lay->addWidget(title);
        lay->addWidget(what);
        lay->addStretch(1);
        lay->addWidget(updates);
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
            if (p.name == name) { tell("Такое название уже занято"); return; }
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
            if (i != row && list[i].name == name) { tell("Такое название уже занято"); return; }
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
            if (!c.enabled) { chainPingMs.insert(c.uid, -1); continue; }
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
            // Включение цепочки: выключенная не используется для трафика,
            // её выбор хранится в config.json и переживает перезапуск.
            auto* onBox = new QCheckBox("Включена");
            onBox->setChecked(cfg.enabled);
            onBox->setObjectName(QString("en%1").arg(cfg.uid));
            onBox->setToolTip(cfg.enabled
                                  ? "Маршрут включён: трафик может идти через него."
                                  : "Маршрут выключен: трафик через него не идёт. Включите, чтобы использовать.");
            onBox->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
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
            head->addWidget(onBox);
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
            if (cfg.dns_via_chain) entryLabel += " · DNS через этот маршрут";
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
            connect(onBox, &QCheckBox::toggled, this, [this, uid, onBox, cname = cfg.name](bool on) {
                // Подсказку меняем сразу: состояние читается с самой строки.
                onBox->setToolTip(on ? "Маршрут включён: трафик может идти через него."
                                     : "Маршрут выключен: трафик через него не идёт. Включите, чтобы использовать.");
                bool allOff = false, running = false;
                {
                    std::lock_guard<std::mutex> g(S->mu);
                    ChainCfg* c = chainBy(uid);
                    if (!c || c->enabled == on) return;
                    c->enabled = on;
                    if (!on) {
                        c->ready = false;
                        c->status = "Выключен";
                        markPhase(*c, Face::Off, "выключен");
                    } else if (S->enabled) {
                        c->last_announce = {};
                        c->next_try = {};
                        markPhase(*c, Face::Init, "готовится к запуску");
                        c->status = "Запуск";
                    }
                    running = S->enabled;
                    allOff = running;
                    for (const auto& other : S->chains)
                        if (other.enabled) allOff = false;
                    S->announce_now = running;
                }
                save_state();
                logm(QString("«%1»: маршрут %2.").arg(cname, on ? QString("включён") : QString("выключен")));
                if (!on && allOff)
                    logm("Все маршруты выключены: трафик идёт обычным путём, мимо приложения.");
                else if (on && running)
                    logm(QString("«%1»: маршрут включён, собираю заново.").arg(cname));
                uiGen++;
            });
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
            QString phase = !on ? QString("не подключён") : (!c.enabled ? QString("выключен") : c.phase);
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
                QString pt = (!on || !c.enabled || !c.ready) ? QString("—") : pingText(chainPingMs.value(c.uid, -1));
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
    int traceLastW = -1;
    QComboBox* timeZoneBox = nullptr;
    QString tzSig;
    std::chrono::steady_clock::time_point lastTzUi{};
    QNetworkAccessManager* geoNet = nullptr;
    QHash<QString, SrvLive> serverLive;
    // Адрес, под которым сервер уже опрошен: по нему находится его страна
    // (для времени «по цепочке», когда у сервера задан только домен).
    QHash<QString, QString> ipByServerKey;
    QString chainTimeApplied;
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
    // Сторож TUN-потока (см. checkTunWatchdog). Возраст heartbeat считается от
    // последнего его изменения; счётчики пакетов — второй, независимый признак
    // жизни: реальный трафик подтверждает, что туннель работает.
    bool tunWatchActive_ = false;
    bool tunWatchCbLogged_ = false;
    bool tunEmergencyStarted_ = false;
    bool tunEmergencySlowLogged_ = false;
    std::chrono::steady_clock::time_point tunWatchSince_{};
    uint64_t tunWatchTickMs_ = 0;      // GetTickCount64 прошлого вызова сторожа
    uint64_t tunWatchBeatMs_ = 0;      // прошлое значение heartbeat
    uint64_t tunWatchBeatSeenMs_ = 0;  // когда heartbeat менялся в последний раз
    uint64_t tunWatchPkts_ = 0;        // прошлая сумма pktIn + pktOut
    uint64_t tunWatchPktMs_ = 0;       // когда счётчики пакетов менялись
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

// Точка входа UI-модуля: всё, что нужно окну (приложение, настройки, трей),
// создаётся здесь. main() остаётся тонким диспетчером режимов.
int runGuiClient(int argc, char** argv, bool tunOn) {
    QNetworkProxy::setApplicationProxy(QNetworkProxy::NoProxy);
    QApplication app(argc, argv);
    app.setQuitOnLastWindowClosed(false);
    app.setWindowIcon(QIcon(":/myproxy.ico"));
    QCoreApplication::setOrganizationName("myproxy");
    QCoreApplication::setApplicationName("myproxy");
    // Аргументы запуска передаются сторожу: по ним он поднимет клиент заново
    // после аварийной смерти, включая --tun-on, если туннель был включён.
    setRestartArgs(argc, argv);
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
