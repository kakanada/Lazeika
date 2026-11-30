#include "app.hpp"

#include "net.hpp"

#include <QByteArray>
#include <QMutexLocker>

#include <unistd.h>

namespace mpx {

App* G = nullptr;

// Журнал — подробный, с уровнями. Тело записи никогда не содержит ключей,
// паролей, cookie и содержимого слотов: только адреса, профили, причины.
// Пишем в кольцо (2000 записей) и в stderr/journald в виде
// `[INFO] 2026-11-30T02:00:00Z сообщение`.
void App::add_log(const std::string& level, const std::string& msg) {
    const int64_t at = now_unix();
    {
        QMutexLocker lock(&mu);
        log.push_back({level, msg, at});
        if (log.size() > 2000) log.remove(0, log.size() - 2000);
    }
    const QByteArray line = QByteArray("[") + log_marker(level) + "] " +
                            QByteArray::fromStdString(iso_utc(at)) + " " +
                            QByteArray::fromStdString(msg) + "\n";
    const ssize_t wr = ::write(STDERR_FILENO, line.constData(), (size_t)line.size());
    (void)wr;
}

// Доступ к страницам и API — debug. Опрос панели (dashboard/log/clients)
// идёт каждые ~3 секунды, поэтому одинаковый запрос с того же IP пишем в
// журнал не чаще раза в минуту, иначе подробности вытеснят предупреждения.
void App::log_access(const std::string& method, const std::string& path, int status,
                     long long ms, const std::string& via) {
    const int64_t now = now_unix();
    const QString qpath = QString::fromStdString(path);
    const QString key = QString::fromStdString(req_ip) + "|" + qpath;
    const bool poll = qpath.startsWith("/admin/api/") || qpath.startsWith("/api/v1/") ||
                      qpath.startsWith("/portal/") || qpath.startsWith("/panel/");
    const int64_t min_gap = poll ? 60 : 1;
    {
        QMutexLocker lock(&mu);
        auto it = access_last.find(key);
        if (it != access_last.end() && now - it.value() < min_gap) return;
        access_last[key] = now;
        if (access_last.size() > 4096) access_last.clear();
    }
    QString line = "HTTP " + QString::fromStdString(method) + " " + qpath + " -> " +
                   (status > 0 ? QString::number(status) : QStringLiteral("проксировано")) + " " +
                   QString::number(ms) + QStringLiteral(" мс, ") + QString::fromStdString(req_ip) +
                   " (" + QString::fromStdString(via) + ")";
    if (ms >= 1000) line += QStringLiteral(", медленно");
    log_debug(line.toStdString());
    // Ответ 5xx — уже сбой, а не подробность: кроме debug оставляем error.
    if (status >= 500) log_error(line.toStdString());
}

}  // namespace mpx
