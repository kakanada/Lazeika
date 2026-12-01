#include "update.hpp"

#include "cover.hpp"
#include "logging.hpp"
#include "util.hpp"

#include <QFile>
#include <QProcess>
#include <QString>
#include <QStringList>
#include <QTextStream>
#include <QVector>

#include <cctype>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace mpx {

// Версия ПО узла. Узел 3 (45.83.26.150) раздаёт её как актуальную.
// 0.5.0 — протокол v2: мультиплексирование, профили, cover_kind.
// 0.5.2 — версия и итог обновления видны в админке и мобильной панели.
// 0.5.3 — журнал и служебное время только в UTC, у каждого узла своё имя.
// 0.5.4 — раздача Android-клиента: /api/v1/app/version и /api/v1/app/release.apk.
// 0.5.5 — шейпер TLS-записей: исходящие данные уходят записями 12–16 КиБ
//         (у профиля «сайт» — 1–4 КиБ), а не по кадру 8 КБ на SSL_write.
// 0.5.6 — имена подключений: label от пользователя, принудительное имя и
//         локальная заметка админа; подробности узла (swap, все IP, ОС,
//         аптайм) и данные для карты подключений (IP клиента, гео).
// 0.5.7 — подробный журнал с уровнями debug/info/warning/error/critical:
//         стабильные маркеры и UTC-время в journalctl, level/t/ts и фильтры
//         в /admin/api/log, отбор по уровням в веб-панели и мобильной админке.
// 0.5.8 — раздача обновлений админ-приложения (/api/v1/admin-app/...) и
//         данные входа в веб-панель (/admin/api/web-access).
// 0.5.9 — монолит server.cpp разложен по модулям, новый код на Qt; протокол
//         MPX1, API и страницы не менялись.
// 0.5.10 — после модуляризации возвращены раздача админ-приложения
//          (/api/v1/admin-app/...) и данные входа в веб-панель
//          (/admin/api/web-access), потерянные в 0.5.9; API прежний.
// 0.5.11 — TLS-профиль узла как у обычного HTTPS-сервера: TLS 1.3/1.2,
//          браузерные ECDHE-шифры, сессионные тикеты (resumption), ALPN
//          только h2; на пробы без TLS сервер больше не отвечает
//          7-байтным алертом. Протокол MPX1, API и страницы прежние.
const char* kServerVersion = "0.5.11";

std::vector<int> version_parts(const std::string& v) {
    QVector<int> out;
    QString cur;
    for (const QChar c : QString::fromStdString(v)) {
        if (c >= QLatin1Char('0') && c <= QLatin1Char('9')) cur += c;
        else if (c == QLatin1Char('.')) {
            out.push_back(cur.isEmpty() ? 0 : cur.toInt());
            cur.clear();
        } else break;
    }
    out.push_back(cur.isEmpty() ? 0 : cur.toInt());
    std::vector<int> res;
    res.reserve((size_t)out.size());
    for (const int x : out) res.push_back(x);
    return res;
}

bool version_newer(const std::string& a, const std::string& b) {
    if (a.empty() || b.empty()) return false;
    const std::vector<int> x = version_parts(a), y = version_parts(b);
    const size_t n = x.size() > y.size() ? x.size() : y.size();
    for (size_t i = 0; i < n; i++) {
        const int xi = i < x.size() ? x[i] : 0;
        const int yi = i < y.size() ? y[i] : 0;
        if (xi != yi) return xi > yi;
    }
    return false;
}

std::string release_binary() {
    const std::string own = read_file(G->data_dir + "/release/myproxy-server");
    if (!own.empty()) return own;
    return read_file("/proc/self/exe");
}

// Короткий GET через curl. QProcess, а не popen: без shell и без
// экранирования адреса; синхронный режим работает в любом потоке.
std::string fetch_url_text(const std::string& url, int timeout_sec) {
    if (url.rfind("https://", 0) != 0) return {};
    for (const char c : url) {
        if (!(std::isalnum((unsigned char)c) || std::strchr(":/._-?=&%", c))) return {};
    }
    QProcess proc;
    proc.start(QStringLiteral("curl"),
               {QStringLiteral("-fsS"), QStringLiteral("--max-time"),
                QString::number(timeout_sec), QString::fromStdString(url)});
    if (!proc.waitForFinished((timeout_sec + 2) * 1000)) {
        proc.kill();
        proc.waitForFinished(500);
        return {};
    }
    if (proc.exitStatus() != QProcess::NormalExit || proc.exitCode() != 0) return {};
    const QByteArray out = proc.readAllStandardOutput().left(4096).trimmed();
    return out.toStdString();
}

std::string json_version_of(const std::string& text) {
    const QString t = QString::fromStdString(text);
    const int key = t.indexOf(QStringLiteral("\"version\""));
    if (key < 0) return {};
    const int colon = t.indexOf(QLatin1Char(':'), key);
    if (colon < 0) return {};
    const int q1 = t.indexOf(QLatin1Char('"'), colon + 1);
    if (q1 < 0) return {};
    const int q2 = t.indexOf(QLatin1Char('"'), q1 + 1);
    if (q2 < 0) return {};
    return t.mid(q1 + 1, q2 - q1 - 1).toStdString();
}

// Последние строки журнала обновления. update-self.sh пишет его в каталог
// узла (~/myproxy/update.log), а не в data/, поэтому смотрим оба места:
// старые сборки и ручные выкладки могли положить файл по-разному.
std::vector<std::string> update_log_tail(size_t max_lines) {
    QVector<QString> last;
    const std::string paths[] = {
        G->data_dir + "/update.log",
        G->data_dir + "/../update.log",
        G->web_root + "/../update.log",
    };
    for (const auto& path : paths) {
        QFile in(QString::fromStdString(path));
        if (!in.open(QIODevice::ReadOnly)) continue;
        QTextStream ts(&in);
        QString line;
        while (ts.readLineInto(&line)) {
            if (line.isEmpty()) continue;
            last.push_back(line);
            if ((size_t)last.size() > max_lines) last.removeFirst();
        }
        if (!last.isEmpty()) break;
    }
    std::vector<std::string> out;
    out.reserve((size_t)last.size());
    for (const QString& line : last) out.push_back(line.toStdString());
    return out;
}

namespace {

bool api_version(HttpCtx& q) {
    JsonBuf o;
    o << "{\"version\":" << jstr(std::string(kServerVersion)) << ",\"name\":\"myproxy-server\"}";
    return reply_json(q.out, o.take().toStdString());
}

bool api_release(HttpCtx& q) {
    const std::string bin = release_binary();
    if (bin.empty()) return reply_text(q.out, 404, "no release", "text/plain");
    if (q.path == "/api/v1/release") {
        q.out.type = "application/octet-stream";
        q.out.body = bin;
    } else {
        q.out.type = "text/plain";
        q.out.body = sha256_hex(bin) + "  myproxy-server\n";
    }
    q.out.extra = "Cache-Control: no-store\r\n";
    return true;
}

// Android-клиент: версию, sha256 и размер держим в data/release/app.json,
// чтобы выпускать обновление телефона без пересборки сервера. Ответ
// собираем сами — лишние поля файла наружу не попадают.
bool api_app_version(HttpCtx& q) {
    const std::string meta = read_file(G->data_dir + "/release/app.json");
    bool ok = false;
    const J in = J::parse(meta, &ok);
    const std::string version = ok ? in.str("version") : std::string();
    if (version.empty()) return reply_text(q.out, 404, "нет описания приложения");
    std::string apk = in.str("apk");
    if (apk.empty()) apk = "/api/v1/app/release.apk";
    std::string app = in.str("app");
    if (app.empty()) app = "lazeyka-android";
    JsonBuf o;
    o << "{\"app\":" << jstr(app) << ",\"version\":" << jstr(version)
      << ",\"version_code\":" << in.num("version_code") << ",\"apk\":" << jstr(apk)
      << ",\"sha256\":" << jstr(in.str("sha256")) << ",\"size\":" << in.num("size") << '}';
    q.out.type = "application/json";
    q.out.extra = "Cache-Control: no-store\r\n";
    q.out.body = o.take().toStdString();
    return true;
}

bool api_app_apk(HttpCtx& q) {
    std::string apk = read_file(G->data_dir + "/release/lazeyka.apk");
    if (apk.empty()) return reply_text(q.out, 404, "нет файла обновления");
    q.out.type = "application/vnd.android.package-archive";
    q.out.extra = "Cache-Control: no-store\r\n";
    q.out.body = std::move(apk);
    return true;
}

// Админ-приложение: та же схема, что у Android-клиента, но свои файлы
// data/release/admin-app.json и data/release/admin-app.apk. Версию и sha256
// пишет выпуск админки; лишние поля файла наружу не попадают.
bool api_admin_app_version(HttpCtx& q) {
    const std::string meta = read_file(G->data_dir + "/release/admin-app.json");
    bool ok = false;
    const J in = J::parse(meta, &ok);
    const std::string version = ok ? in.str("version") : std::string();
    if (version.empty()) return reply_text(q.out, 404, "нет описания админ-приложения");
    std::string apk = in.str("apk");
    if (apk.empty()) apk = "/api/v1/admin-app/release.apk";
    std::string app = in.str("app");
    if (app.empty()) app = "lazeyka-admin";
    JsonBuf o;
    o << "{\"app\":" << jstr(app) << ",\"version\":" << jstr(version)
      << ",\"version_code\":" << in.num("version_code") << ",\"apk\":" << jstr(apk)
      << ",\"sha256\":" << jstr(in.str("sha256")) << ",\"size\":" << in.num("size") << '}';
    q.out.type = "application/json";
    q.out.extra = "Cache-Control: no-store\r\n";
    q.out.body = o.take().toStdString();
    return true;
}

bool api_admin_app_apk(HttpCtx& q) {
    std::string apk = read_file(G->data_dir + "/release/admin-app.apk");
    if (apk.empty()) return reply_text(q.out, 404, "нет файла обновления");
    q.out.type = "application/vnd.android.package-archive";
    q.out.extra = "Cache-Control: no-store\r\n";
    q.out.body = std::move(apk);
    return true;
}

bool admin_version(HttpCtx& q) {
    if (!q.admin()) return reply_unauthorized(q.out);
    const std::string base = trim(G->store.get("update_url", "https://llight3d.ru:18443"));
    const std::string remote = json_version_of(fetch_url_text(base + "/api/v1/version", 6));
    const bool avail = version_newer(remote, kServerVersion);
    G->log_debug(std::string("Проверка версии: текущая ") + kServerVersion + ", источник " +
                 (remote.empty() ? std::string("не ответил") : remote) +
                 (avail ? ", доступно обновление" : ", обновление не нужно"));
    JsonBuf o;
    o << "{\"current\":" << jstr(std::string(kServerVersion)) << ",\"source\":" << jstr(remote)
      << ",\"source_ok\":" << !remote.empty() << ",\"update_available\":" << avail
      << ",\"source_url\":" << jstr(base) << ",\"update_log\":[";
    const auto lines = update_log_tail(6);
    for (size_t i = 0; i < lines.size(); i++) {
        if (i) o << ',';
        o << jstr(lines[i]);
    }
    o << "]}";
    return reply_json(q.out, o.take().toStdString());
}

// Обновление запускается отдельной службой systemd: сам обработчик должен
// ответить сразу, иначе панель ждёт перезапуска процесса.
bool admin_update(HttpCtx& q) {
    if (!q.admin()) return reply_unauthorized(q.out);
    const std::string base = trim(G->store.get("update_url", "https://llight3d.ru:18443"));
    if (base.rfind("https://", 0) != 0) {
        G->log_warn("Обновление отклонено: источник не https (" + base + ")");
        return reply_text(q.out, 400, "источник обновлений должен быть https");
    }
    for (const char c : base) {
        if (!(std::isalnum((unsigned char)c) || std::strchr(":/._-", c))) {
            G->log_warn("Обновление отклонено: недопустимый адрес источника");
            return reply_text(q.out, 400, "недопустимый адрес источника");
        }
    }
    const std::string script = G->data_dir + "/update-self.sh";
    if (read_file(script).empty()) {
        G->log_error("Обновление невозможно: на узле нет " + script);
        return reply_text(q.out, 500, "на узле нет update-self.sh");
    }
    QProcess proc;
    proc.start(QStringLiteral("sudo"),
               {QStringLiteral("-n"), QStringLiteral("systemd-run"),
                QStringLiteral("--unit=myproxy-update"), QStringLiteral("--collect"),
                QStringLiteral("--quiet"), QStringLiteral("/bin/sh"),
                QString::fromStdString(script), QString::fromStdString(base)});
    int rc = 0;
    if (!proc.waitForFinished(5000)) {
        proc.kill();
        proc.waitForFinished(500);
        rc = -1;
    } else if (proc.exitStatus() != QProcess::NormalExit) {
        rc = -1;
    } else {
        rc = proc.exitCode();
    }
    if (rc != 0) {
        G->log_error("Не удалось запустить обновление с " + base + ": код " +
                     std::to_string(rc));
        return reply_text(q.out, 500, "не удалось запустить обновление (код " +
                                          std::to_string(rc) + ")");
    }
    G->add_log("info", "Запущено обновление с " + base);
    return reply_ok(q.out);
}

}  // namespace

// /api/v1/version, /api/v1/release*, /api/v1/app*, /api/v1/admin-app*,
// /admin/api/version, /admin/api/update. Возвращает true, если путь обслужен.
bool update_handle(HttpCtx& q) {
    if (q.path == "/api/v1/version") return api_version(q);
    if (q.path == "/api/v1/release" || q.path == "/api/v1/release.sha256") return api_release(q);
    if (q.path == "/api/v1/app/version") return api_app_version(q);
    if (q.path == "/api/v1/app/release.apk") return api_app_apk(q);
    if (q.path == "/api/v1/admin-app/version") return api_admin_app_version(q);
    if (q.path == "/api/v1/admin-app/release.apk") return api_admin_app_apk(q);
    if (q.path == "/admin/api/version") return admin_version(q);
    if (q.path == "/admin/api/update" && q.method == "POST") return admin_update(q);
    return false;
}

}  // namespace mpx
