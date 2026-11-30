#include "sysinfo.hpp"

#include "app.hpp"
#include "util.hpp"

#include <QFile>
#include <QMutexLocker>
#include <QProcess>
#include <QString>
#include <QStringList>
#include <QTextStream>
#include <QVector>

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/utsname.h>

#include <cmath>
#include <cstring>
#include <thread>

namespace mpx {

// IPv4-адреса интерфейсов узла, кроме петли: админке нужны все, а не только
// connect_ip (по нему клиенты подключаются, у узла их может быть больше).
// getifaddrs, а не QNetworkInterface: QtNetwork в сервер не линкуется.
std::vector<std::string> local_ips() {
    QVector<QString> found;
    ifaddrs* ifa = nullptr;
    if (getifaddrs(&ifa) != 0) return {};
    for (ifaddrs* p = ifa; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        if (!(p->ifa_flags & IFF_UP)) continue;
        char buf[64];
        auto* sin = reinterpret_cast<sockaddr_in*>(p->ifa_addr);
        if (!inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) continue;
        const QString a = QString::fromLatin1(buf);
        if (a.startsWith(QLatin1String("127.")) || a == QLatin1String("0.0.0.0")) continue;
        if (!found.contains(a)) found.push_back(a);
    }
    freeifaddrs(ifa);
    std::vector<std::string> out;
    out.reserve((size_t)found.size());
    for (const QString& a : found) out.push_back(a.toStdString());
    return out;
}

std::string os_name() {
    QFile in(QStringLiteral("/etc/os-release"));
    if (in.open(QIODevice::ReadOnly)) {
        QTextStream ts(&in);
        QString line;
        while (ts.readLineInto(&line)) {
            if (!line.startsWith(QLatin1String("PRETTY_NAME="))) continue;
            QString v = line.mid(12);
            if (v.size() >= 2 && v.front() == '"' && v.back() == '"') v = v.mid(1, v.size() - 2);
            if (!v.isEmpty()) return v.toStdString();
        }
    }
    utsname u{};
    if (uname(&u) == 0) return std::string(u.sysname) + " " + u.release;
    return "Linux";
}

int64_t uptime_seconds() {
    QFile in(QStringLiteral("/proc/uptime"));
    if (!in.open(QIODevice::ReadOnly)) return 0;
    const QByteArray head = in.read(64).trimmed();
    bool ok = false;
    const double up = head.split(' ').value(0).toDouble(&ok);
    return ok ? (int64_t)up : 0;
}

// Swap в килобайтах: total и used (total - free).
void read_swap_kb(long long& total, long long& used) {
    total = 0;
    used = 0;
    QFile mem(QStringLiteral("/proc/meminfo"));
    if (!mem.open(QIODevice::ReadOnly)) return;
    QTextStream ts(&mem);
    QString line;
    long long free_kb = 0;
    while (ts.readLineInto(&line)) {
        const QStringList parts = line.split(QLatin1Char(' '), Qt::SkipEmptyParts);
        if (parts.size() < 2) continue;
        if (parts[0] == QLatin1String("SwapTotal:")) total = parts[1].toLongLong();
        else if (parts[0] == QLatin1String("SwapFree:")) free_kb = parts[1].toLongLong();
    }
    if (total > 0 && free_kb >= 0 && free_kb <= total) used = total - free_kb;
}

std::string load_avg_text() {
    QFile in(QStringLiteral("/proc/loadavg"));
    if (!in.open(QIODevice::ReadOnly)) return {};
    const QStringList parts = QString::fromLatin1(in.readLine()).split(QLatin1Char(' '), Qt::SkipEmptyParts);
    if (parts.size() < 3) return {};
    return QString(parts[0] + QLatin1Char(' ') + parts[1] + QLatin1Char(' ') + parts[2]).toStdString();
}

bool public_v4(const std::string& ip) {
    const QStringList parts = QString::fromStdString(ip).split(QLatin1Char('.'));
    if (parts.size() != 4) return false;
    int v[4] = {0, 0, 0, 0};
    for (int i = 0; i < 4; i++) {
        bool ok = false;
        v[i] = parts[i].toInt(&ok);
        if (!ok || v[i] < 0 || v[i] > 255) return false;
    }
    const int a = v[0], b = v[1];
    if (a == 0 || a == 10 || a == 127) return false;
    if (a == 192 && b == 168) return false;
    if (a == 169 && b == 254) return false;
    if (a == 172 && b >= 16 && b <= 31) return false;
    return true;
}

namespace {

// Короткий GET через curl. QProcess, а не popen: без shell и без экранирования
// адреса. Сервер живёт без QCoreApplication, но синхронный режим QProcess
// работает и в обычном потоке.
QString curl_get(const QString& url, int timeout_sec) {
    QProcess proc;
    proc.start(QStringLiteral("curl"),
               {QStringLiteral("-fsS"), QStringLiteral("--max-time"),
                QString::number(timeout_sec), url});
    if (!proc.waitForFinished((timeout_sec + 2) * 1000)) {
        proc.kill();
        proc.waitForFinished(500);
        return {};
    }
    return QString::fromUtf8(proc.readAllStandardOutput());
}

bool grab_num(const QString& body, const QString& key, double& out) {
    int p = body.indexOf(key);
    if (p < 0) return false;
    p += key.size();
    while (p < body.size() && (body[p] == QLatin1Char(' ') || body[p] == QLatin1Char(':'))) p++;
    int e = p;
    while (e < body.size()) {
        const QChar c = body[e];
        if ((c >= QLatin1Char('0') && c <= QLatin1Char('9')) || c == QLatin1Char('.') ||
            c == QLatin1Char('-') || c == QLatin1Char('+') || c == QLatin1Char('e') ||
            c == QLatin1Char('E'))
            e++;
        else
            break;
    }
    bool ok = false;
    out = body.mid(p, e - p).toDouble(&ok);
    return ok;
}

QString grab_str(const QString& body, const QString& key) {
    const int p = body.indexOf(key);
    if (p < 0) return {};
    const int q = body.indexOf(QLatin1Char(':'), p + key.size());
    if (q < 0) return {};
    const int a = body.indexOf(QLatin1Char('"'), q + 1);
    if (a < 0) return {};
    const int b = body.indexOf(QLatin1Char('"'), a + 1);
    if (b < 0) return {};
    return body.mid(a + 1, b - a - 1);
}

void geo_lookup(const std::string& ip) {
    const QString qip = QString::fromStdString(ip);
    const QString who = curl_get(QStringLiteral("https://ipwho.is/") + qip, 5);
    const QString api = curl_get(QStringLiteral("http://ip-api.com/json/") + qip +
                                     QStringLiteral("?fields=status,lat,lon,city,country,query"),
                                 5);
    double lat = 0, lon = 0, alat = 0, alon = 0;
    const bool who_ok = who.contains(QLatin1String("\"success\":true")) &&
                        grab_num(who, QStringLiteral("\"latitude\""), lat) &&
                        grab_num(who, QStringLiteral("\"longitude\""), lon);
    const bool api_ok = api.contains(QLatin1String("\"status\":\"success\"")) &&
                        grab_num(api, QStringLiteral("\"lat\""), alat) &&
                        grab_num(api, QStringLiteral("\"lon\""), alon);
    if (api_ok && !(std::fabs(alat) < 0.5 && std::fabs(alon) < 0.5)) {
        lat = alat;
        lon = alon;
    }
    const bool found = (who_ok || api_ok) && lat >= -90 && lat <= 90 && lon >= -180 &&
                       lon <= 180 && !(std::fabs(lat) < 0.5 && std::fabs(lon) < 0.5);
    QString city = api_ok ? grab_str(api, QStringLiteral("\"city\"")) : QString();
    QString country = api_ok ? grab_str(api, QStringLiteral("\"country\"")) : QString();
    if (city.isEmpty()) city = grab_str(who, QStringLiteral("\"city\""));
    if (country.isEmpty()) country = grab_str(who, QStringLiteral("\"country\""));
    QString place = city;
    if (!country.isEmpty())
        place = place.isEmpty() ? country : place + QStringLiteral(", ") + country;
    QMutexLocker lock(&G->mu);
    App::GeoFix& fix = G->geo[ip];
    fix.pending = false;
    fix.ready = found;
    fix.lat = lat;
    fix.lon = lon;
    fix.place = place.toStdString();
    fix.city = city.toStdString();
    fix.country = country.toStdString();
}

}  // namespace

// Гео по публичному IP спрашиваем в фоне: панель не должна ждать внешний API.
// Поток короткоживущий (один IP), поэтому std::thread: объект QThread на
// каждый IP был бы дороже самого запроса.
void queue_geo(const std::string& ip) {
    if (!public_v4(ip)) return;
    {
        QMutexLocker lock(&G->mu);
        if (G->geo.count(ip)) return;
        G->geo[ip].pending = true;
    }
    std::thread([ip] { geo_lookup(ip); }).detach();
}

}  // namespace mpx
