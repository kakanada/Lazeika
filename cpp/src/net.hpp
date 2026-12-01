#pragma once
// Сетевые вещи: адреса, HTTP-ответ, обратный прокси к маскировочному сервису.
#include "app.hpp"
#include "tls_shaper.hpp"

#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

namespace mpx {

// IP текущего клиента в этом потоке: ставится в начале обработки соединения.
extern thread_local std::string req_ip;
std::string peer_ip(int fd);

// Ответ на обычный HTTP-запрос. На TLS/HTTP2-клиентов идёт HTTP/1.1-ветка.
struct HttpOut {
    int status = 200;
    std::string type = "application/json";
    std::string body;
    std::string extra;
};

int connect_timeout(const std::string& host, int port, int timeout_ms);

// Один запрос следующему узлу через TLS/HTTP2 (пересылка объявления).
bool dial_hop(const std::string& addr, const std::string& sni, const std::string& port,
              const std::string& path, const std::string& ctype, const Bytes& req, Bytes& resp);

// Внешний вид узла: всё, что не цепочка и не наши страницы, уходит на
// настроенный в админке адрес (redirect_host/redirect_port), если он задан.
// Один ответ читаем потоково, чтобы большие страницы и стриминг не копились
// в памяти целиком.
// Схему выбирает redirect_scheme (по умолчанию — по номеру порта): к
// маскировочному сервису на 443 идём по TLS, иначе nginx отвечает на
// открытый HTTP ошибкой 400 «plain HTTP request was sent to HTTPS port».
// WebSocket/Upgrade намеренно не поддерживаем: для маскировки хватает
// обычного HTTP, а туннель потребовал бы отдельной раскрутки кадров.
struct UpstreamStream {
    int fd = -1;
    // TLS к маскировочному сервису: ssl_ctx — свой контекст на один запрос,
    // сертификат не проверяем (сервис свой или локальный, как proxy_ssl_verify
    // off у nginx).
    SSL* ssl_ = nullptr;
    SSL_CTX* ssl_ctx_ = nullptr;
    std::string raw;
    bool head_done = false;
    bool chunked = false;
    bool no_body = false;
    bool eof = false;
    bool finished = false;
    bool failed = false;
    int status = 0;
    std::string type = "text/html; charset=utf-8";
    std::string extra;
    long long clen = -1;
    long long left = -1;
    std::chrono::steady_clock::time_point deadline{};
    std::string error;

    ~UpstreamStream();
    void close_fd();
    void fail(const std::string& why);
    bool begin(const std::string& method, const std::string& path, const std::string& headers_in,
               const std::string& body, const std::string& authority);
    bool parse_head();
    void read_more();
    void check_deadline();
    void pump(int wait_ms, std::vector<std::string>& chunks);
    void extract(std::vector<std::string>& chunks);
};

// Буферизованный вариант обратного прокси — для управляющего порта, где
// отдавать ответ потоково некому.
HttpOut upstream_request(const std::string& method, const std::string& path,
                         const std::string& headers_in, const std::string& body,
                         const std::string& authority = "");

const char* status_text(int st);

// Host из заголовков запроса клиента: в redirect пробрасываем оригинальный.
std::string header_host(const std::string& headers);

}  // namespace mpx
