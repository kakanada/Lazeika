#include "client_common.hpp"
#include "client_api.hpp"
#include "client_log.hpp"
#include "client_settings.hpp"
#include "client_chains.hpp"
#include "client_sysproxy.hpp"
#include "client_mask.hpp"
#include "client_flows.hpp"
#include "client_tun.hpp"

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