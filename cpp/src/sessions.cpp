#include "sessions.hpp"

#include "net.hpp"

#include <QByteArray>
#include <QFile>
#include <QHash>
#include <QMutex>
#include <QMutexLocker>
#include <QString>
#include <QTextStream>

#include <chrono>
#include <cstring>
#include <string>

namespace mpx {

namespace {
QHash<QString, LoginGate> login_gates;
QMutex login_mu;

QHash<QString, int64_t> cookie_seen;
}  // namespace

// Ограничение попыток входа: 10 неудач с одного IP — блокировка на 10 минут.
Gate login_gate(bool password_ok) {
    QMutexLocker lock(&login_mu);
    const auto now = std::chrono::steady_clock::now();
    LoginGate& slot = login_gates[QString::fromStdString(req_ip)];
    if (slot.banned_until > now) return Gate::Banned;
    if (password_ok) {
        slot.fails = 0;
        return Gate::Ok;
    }
    if (++slot.fails >= 10) {
        slot.fails = 0;
        slot.banned_until = now + std::chrono::minutes(10);
        return Gate::Banned;
    }
    return Gate::Bad;
}

const char* kBanned =
    "Слишком много неудачных попыток. Вход с этого IP заблокирован на 10 минут.";

std::string cookie_header(const std::string& tok) {
    return QByteArray("Set-Cookie: mpx=" + QByteArray::fromStdString(tok) +
                      "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=3600\r\n")
        .toStdString();
}

thread_local std::string refresh_cookie;

void remember_cookie(const std::string& tok, const std::string&) {
    const int64_t now = now_unix();
    cookie_seen[QString::fromStdString(tok)] = now;
    QFile out(QString::fromStdString(G->data_dir + "/sessions.txt"));
    if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) return;
    QByteArray buf;
    QMutexLocker lock(&G->mu);
    for (auto it = G->cookies.constBegin(); it != G->cookies.constEnd(); ++it) {
        const int64_t seen = cookie_seen.contains(it.key()) ? cookie_seen.value(it.key()) : now;
        if (now - seen > 3600) continue;
        buf += it.key().toUtf8() + " " + it.value().toUtf8() + " " +
               QByteArray::number((qlonglong)seen) + "\n";
    }
    out.write(buf);
}

void load_sessions() {
    QFile in(QString::fromStdString(G->data_dir + "/sessions.txt"));
    if (!in.open(QIODevice::ReadOnly)) return;
    QTextStream ts(&in);
    const int64_t now = now_unix();
    QMutexLocker lock(&G->mu);
    while (true) {
        QString tok, role;
        qint64 seen = 0;
        ts >> tok;
        if (tok.isEmpty() || ts.status() != QTextStream::Ok) break;
        ts >> role >> seen;
        if (role.isEmpty() || ts.status() != QTextStream::Ok) break;
        if (now - seen > 3600) continue;
        G->cookies[tok] = role;
        cookie_seen[tok] = seen;
    }
}

bool session_live(const std::string& tok) {    QMutexLocker lock(&G->mu);
    const QString key = QString::fromStdString(tok);
    const int64_t now = now_unix();
    auto it = cookie_seen.find(key);
    if (it == cookie_seen.end()) cookie_seen[key] = now;
    if (now - cookie_seen.value(key) > 3600) {
        cookie_seen.remove(key);
        G->cookies.remove(key);
        return false;
    }
    cookie_seen[key] = now;
    refresh_cookie = tok;
    return true;
}

void set_session(const std::string& tok, const std::string& role) {
    const QString key = QString::fromStdString(tok);
    QMutexLocker lock(&G->mu);
    G->cookies[key] = QString::fromStdString(role);
    cookie_seen[key] = now_unix();
}

std::string first_domain() {
    const QByteArray d = QByteArray::fromStdString(G->store.get("domains"));
    const int comma = d.indexOf(',');
    const std::string one = trim((comma < 0 ? d : d.left(comma)).toStdString());
    return one.empty() ? "localhost" : one;
}

std::string format_key(const std::string& pub, const uint8_t sec[32]) {
    const QString ip = QString::fromStdString(trim(G->store.get("connect_ip")));
    QByteArray out = "mpx-slot-v1\nserver_id=" +
                     QByteArray::fromStdString(G->store.get("server_id")) + "\nname=" +
                     QByteArray::fromStdString(one_line(G->store.get("display_name", "node"))) +
                     "\ndomain=" + QByteArray::fromStdString(first_domain()) +
                     "\nport=" + QByteArray::fromStdString(G->store.get("public_port", G->peer_port));
    if (!ip.isEmpty()) out += "\nip=" + ip.toUtf8();
    out += "\nslot_public=" + QByteArray::fromStdString(pub) +
           "\nslot_key=" + QByteArray::fromStdString(encode_key(sec)) + "\n";
    return out.toStdString();
}

std::string role_of(const std::string& cookie) {
    if (cookie.empty()) return {};
    QString role;
    {
        QMutexLocker lock(&G->mu);
        auto it = G->cookies.find(QString::fromStdString(cookie));
        if (it == G->cookies.end()) return {};
        role = it.value();
    }
    if (!session_live(cookie)) return {};
    return role.toStdString();
}

std::string cookie_token(const std::string& headers) {
    const QByteArray h = QByteArray::fromStdString(headers);
    int p = h.indexOf("cookie:");
    if (p < 0) p = h.indexOf("Cookie:");
    if (p < 0) return {};
    const int nl = h.indexOf('\n', p);
    const QByteArray line = h.mid(p, nl < 0 ? -1 : nl - p);
    int m = line.indexOf("mpx=");
    if (m < 0) return {};
    m += 4;
    const int e = line.indexOf(';', m);
    return trim(line.mid(m, e < 0 ? -1 : e - m).toStdString());
}

bool admin_ok(const std::string& headers, const std::string& api_key) {
    if (!api_key.empty() && api_key == G->mgmt_key) return true;
    return role_of(cookie_token(headers)) == "admin";
}

}  // namespace mpx
