#include "client_common.hpp"
#include "client_log.hpp"
#include "client_settings.hpp"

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
void maskLog(const QString& m) { proxyLog(m); }