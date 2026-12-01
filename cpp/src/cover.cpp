#include "cover.hpp"

#include "util.hpp"

#include <cstdlib>
#include <string>

namespace mpx {

std::string cover_kind() {
    std::string k = trim(G->store.get("cover_kind", "site"));
    if (k != "site" && k != "api" && k != "game" && k != "video" && k != "off") k = "site";
    return k;
}

bool cover_kind_ok(const std::string& k) {
    return k == "site" || k == "api" || k == "game" || k == "video" || k == "off";
}

std::string cover_name() {
    const std::string n = one_line(trim(G->store.get("cover_name")));
    return utf8_truncate(n, 64);
}

bool redirect_on() {
    return !trim(G->store.get("redirect_host")).empty();
}

// Маскировочный сервис бывает и на TLS-порту: обычная картина — локальный
// nginx на 443 с сертификатом. Если идти туда открытым HTTP, nginx отвечает
// 400 «The plain HTTP request was sent to HTTPS port», и это единственное,
// что видит случайный посетитель. Схему задаёт redirect_scheme («http» или
// «https»); пустое значение угадываем по порту, чтобы старые настройки
// (redirect_host=127.0.0.1, redirect_port=443) заработали без правки.
bool redirect_tls() {
    const std::string s = lower_copy(trim(G->store.get("redirect_scheme")));
    if (s == "https") return true;
    if (s == "http") return false;
    const int port = std::atoi(G->store.get("redirect_port", "80").c_str());
    return port == 443 || port == 8443 || port == 9443;
}

// Пути, которые узел обслуживает сам и никогда не отдаёт в redirect:
// админка, портал, панель, версия и релиз (клиента и админ-приложения).
// Цепочки на POST /api/v1/* разбираются в HTTP/2-потоке до этой развилки.
bool served_locally(const std::string& path) {
    return path == "/api/v1/version" || path == "/api/v1/release" ||
           path == "/api/v1/release.sha256" || path.rfind("/api/v1/app/", 0) == 0 ||
           path.rfind("/api/v1/admin-app/", 0) == 0 || path == "/v1/health" ||
           path == "/admin" || path == "/admin/" || path.rfind("/admin/", 0) == 0 ||
           path == "/portal" || path == "/portal/" || path.rfind("/portal/", 0) == 0 ||
           path.rfind("/panel/", 0) == 0;
}

// Один раз при старте и при смене настроек, а не на каждый запрос.
void log_cover_config() {
    const std::string host = trim(G->store.get("redirect_host"));
    std::string line = "Маскировка: cover=" + cover_kind();
    if (!host.empty())
        line += ", редирект " + std::string(redirect_tls() ? "https://" : "http://") + host + ":" +
                G->store.get("redirect_port", "80");
    else
        line += ", локальные ответы";
    G->add_log("info", line);
}

// Заглушка для трафика без ключа, когда redirect_host не задан.
// Набор ответов детерминированный и правдоподобный; слов myproxy/not found
// в теле нет, кроме режима off (это прежнее поведение).
HttpOut cover_response(const std::string& path) {
    HttpOut r;
    const std::string kind = cover_kind();
    const std::string name = cover_name();
    auto json = [&](int st, const std::string& body) {
        r.status = st;
        r.type = "application/json";
        r.body = body;
        r.extra = "Cache-Control: no-store\r\n";
        return r;
    };
    auto name_field = [&] { return name.empty() ? std::string() : ",\"name\":" + jstr(name).dump(); };
    if (kind == "off") {
        r.status = 404;
        r.type = "text/plain; charset=utf-8";
        r.body = "not found";
        return r;
    }
    if (kind == "site") {
        if (path == "/" || path == "/index.html") {
            r.type = "text/html; charset=utf-8";
            r.extra = "Cache-Control: no-cache\r\n";
            r.body = read_file(G->web_root + "/decoy/index.html");
            return r;
        }
        if (path.rfind("/assets/", 0) == 0) {
            // без выхода за каталог заглушки
            if (path.find("..") != std::string::npos || path.find('\\') != std::string::npos) {
                r.status = 404;
                r.type = "text/plain";
                return r;
            }
            r.type = ctype_for(path);
            r.extra = "Cache-Control: public, max-age=86400\r\n";
            r.body = read_file(G->web_root + "/decoy" + path);
            if (r.body.empty()) r.status = 404;
            return r;
        }
        if (path == "/favicon.ico") {
            r.status = 204;
            r.type = "image/x-icon";
            return r;
        }
        r.status = 404;
        r.type = "text/html; charset=utf-8";
        r.body = "<!doctype html><html><head><title>404</title></head><body><h1>404</h1></body></html>";
        r.extra = "Cache-Control: no-store\r\n";
        return r;
    }
    if (kind == "api") {
        if (path == "/health") return json(200, "{\"status\":\"ok\"}");
        if (path == "/api/v1/status")
            return json(200, "{\"status\":\"ok\",\"version\":\"1.0\"" + name_field() + "}");
        if (path == "/robots.txt") {
            r.type = "text/plain";
            r.body = "User-agent: *\nDisallow:\n";
            r.extra = "Cache-Control: public, max-age=3600\r\n";
            return r;
        }
        if (path == "/favicon.ico") {
            r.status = 204;
            r.type = "image/x-icon";
            return r;
        }
        return json(404, "{\"error\":\"not_found\"}");
    }
    if (kind == "game") {
        if (path == "/api/v1/launcher/config")
            return json(200,
                        "{\"launcher\":{\"version\":\"1.0.0\",\"news\":\"/api/v1/news\"" +
                            name_field() + "}}");
        if (path == "/api/v1/news") return json(200, "{\"items\":[]}");
        if (path == "/favicon.ico") {
            r.status = 204;
            r.type = "image/x-icon";
            return r;
        }
        return json(404, "{\"error\":\"not_found\"}");
    }
    if (kind == "video") {
        if (path == "/" || path == "/index.html") {
            r.type = "text/html; charset=utf-8";
            r.extra = "Cache-Control: no-cache\r\n";
            const std::string title = name.empty() ? "Media" : html_escape(name);
            r.body = "<!doctype html><html><head><title>" + title + "</title></head><body><h1>" +
                     title + "</h1></body></html>";
            return r;
        }
        if (path == "/manifest")
            return json(200, "{\"manifest\":\"main\",\"segments\":[]" + name_field() + "}");
        if (path == "/favicon.ico") {
            r.status = 204;
            r.type = "image/x-icon";
            return r;
        }
        return json(404, "{\"error\":\"not_found\"}");
    }
    return json(404, "{\"error\":\"not_found\"}");
}

}  // namespace mpx
