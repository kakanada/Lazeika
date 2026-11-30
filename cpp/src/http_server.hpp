#pragma once
// HTTP-слой: разбор запроса, ответ, маршрутизация и управляющий порт.
#include "net.hpp"
#include "sessions.hpp"

#include <openssl/ssl.h>

#include <cstddef>
#include <string>

namespace mpx {

// Предел тела обычного (нецепочечного) HTTP-запроса, который копим в памяти.
// Ответ маскировочного сервиса при этом отдаётся потоково.
constexpr size_t kMaxHttpBody = 8u << 20;

std::string api_key_from_headers(const std::string& headers);

// Запрос, который пришёл на узел: метод, путь (с query), заголовки, тело.
// api_key — X-API-Key, если он есть; проверка прав — через admin().
struct HttpCtx {
    const std::string& method;
    const std::string& path;
    const std::string& headers;
    const std::string& body;
    const std::string& api_key;
    HttpOut& out;

    bool admin() const { return admin_ok(headers, api_key); }
    J json() const { return J::parse(body); }
    const std::string& client_ip() const { return req_ip; }
};

// Короткие ответы, чтобы не повторять три поля в каждом обработчике.
inline bool reply_text(HttpOut& r, int status, const std::string& body,
                       const char* type = "text/plain; charset=utf-8") {
    r.status = status;
    r.type = type;
    r.body = body;
    return true;
}
inline bool reply_unauthorized(HttpOut& r) { return reply_text(r, 401, "unauthorized", "text/plain"); }
inline bool reply_json(HttpOut& r, const std::string& body) {
    r.type = "application/json";
    r.body = body;
    return true;
}
inline bool reply_ok(HttpOut& r) { return reply_json(r, "{\"ok\":\"1\"}"); }

// Ответ в форме HTTP/1.1 (управляющий порт и не-h2 клиенты).
std::string http_response(const HttpOut& r);

// Разбор обычного запроса и выбор обработчика: update → admin → portal →
// маскировка. Используется и HTTP/2-веткой (proxy_h2), и HTTP/1.1.
HttpOut handle_http(const std::string& method, const std::string& path,
                    const std::string& headers, const std::string& body);

void serve_h1(SSL* ssl);
void plain_client(int fd);

}  // namespace mpx
