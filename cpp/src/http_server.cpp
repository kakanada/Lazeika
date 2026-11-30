#include "http_server.hpp"

#include "admin_api.hpp"
#include "cover.hpp"
#include "portal.hpp"
#include "update.hpp"
#include "util.hpp"

#include <QByteArray>
#include <QString>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>

#include <sys/socket.h>
#include <unistd.h>

namespace mpx {

std::string api_key_from_headers(const std::string& headers) {
    const QByteArray h = QByteArray::fromStdString(headers);
    int pos = h.indexOf("x-api-key:");
    if (pos < 0) pos = h.indexOf("X-API-Key:");
    if (pos < 0) return {};
    const int eol = h.indexOf('\n', pos);
    return trim(h.mid(pos + 10, eol < 0 ? -1 : eol - pos - 10).toStdString());
}

std::string http_response(const HttpOut& r) {
    HttpOut out = r;
    if (!refresh_cookie.empty()) out.extra += cookie_header(refresh_cookie);
    JsonBuf o;
    o << "HTTP/1.1 " << out.status << " OK\r\nContent-Type: " << out.type << "\r\nContent-Length: "
      << out.body.size() << "\r\nConnection: close\r\n" << out.extra << "\r\n" << out.body;
    return o.take().toStdString();
}

namespace {

// Отдать ответ маскировочного сервиса в HTTP/1.1-клиент потоком: заголовки
// пишем сразу, тело — по мере чтения. Chunked декодируем, длину не знаем —
// клиенту уходит Connection: close.
template <typename WriteFn>
void stream_upstream_h1(WriteFn write, const std::string& method, const std::string& path,
                        const std::string& headers_in, const std::string& body,
                        const std::string& authority) {
    auto fail_resp = [&] {
        const std::string resp =
            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\n"
            "Content-Length: 20\r\nConnection: close\r\n\r\nupstream unavailable";
        write(resp.data(), resp.size());
    };
    UpstreamStream up;
    if (!up.begin(method, path, headers_in, body, authority)) {
        G->log_warn("Маскировочный сервис недоступен (HTTP/1.1): " + path + ", " + req_ip);
        fail_resp();
        return;
    }
    std::vector<std::string> chunks;
    bool head_written = false;
    while (true) {
        up.pump(1000, chunks);
        if (up.head_done && !head_written) {
            head_written = true;
            std::string head = "HTTP/1.1 " + std::to_string(up.status) + " " +
                               status_text(up.status) + "\r\n";
            head += "Content-Type: " + up.type + "\r\n";
            if (up.clen >= 0) head += "Content-Length: " + std::to_string(up.clen) + "\r\n";
            head += "Connection: close\r\n" + up.extra + "\r\n";
            write(head.data(), head.size());
        }
        for (auto& ch : chunks) write(ch.data(), ch.size());
        chunks.clear();
        if (up.finished) break;
        if (up.failed) {
            if (!head_written) fail_resp();
            break;
        }
    }
    up.close_fd();
}

}  // namespace

// Разбор обычного запроса и выбор обработчика: update → admin → portal →
// маскировка. Используется и HTTP/2-веткой (proxy_h2), и HTTP/1.1.
HttpOut handle_http(const std::string& method, const std::string& path,
                    const std::string& headers, const std::string& body) {
    HttpOut out;
    const std::string api_key = api_key_from_headers(headers);
    HttpCtx q{method, path, headers, body, api_key, out};
    if (update_handle(q)) return out;
    if (admin_api_handle(q)) return out;
    if (portal_handle(q)) return out;
    return cover_response(path);
}

void serve_h1(SSL* ssl) {
    std::string req;
    char buf[4096];
    while (req.find("\r\n\r\n") == std::string::npos) {
        const int n = SSL_read(ssl, buf, sizeof(buf));
        if (n <= 0) return;
        req.append(buf, buf + n);
        if (req.size() > (1 << 20)) return;
    }
    const auto hdr_end = req.find("\r\n\r\n");
    if (hdr_end == std::string::npos) return;
    const std::string head = req.substr(0, hdr_end);
    std::string rest = req.substr(hdr_end + 4);
    std::istringstream ls(head);
    std::string method, path, ver;
    ls >> method >> path >> ver;
    int len = 0;
    std::string low = head;
    auto cl = low.find("Content-Length:");
    if (cl == std::string::npos) cl = low.find("content-length:");
    if (cl != std::string::npos) len = std::atoi(low.c_str() + cl + 15);
    if (len < 0 || (size_t)len > kMaxHttpBody) {
        G->log_debug("HTTP/1.1 " + method + " " + path + " отклонён: тело больше предела, " + req_ip);
        const std::string resp =
            "HTTP/1.1 413 Payload Too Large\r\nContent-Type: text/plain; charset=utf-8\r\n"
            "Content-Length: 17\r\nConnection: close\r\n\r\npayload too large";
        SSL_write(ssl, resp.data(), (int)resp.size());
        return;
    }
    while ((int)rest.size() < len) {
        const int n = SSL_read(ssl, buf, sizeof(buf));
        if (n <= 0) break;
        rest.append(buf, buf + n);
    }
    const std::string body = rest.substr(0, (size_t)len);
    const std::string path_only = path.substr(0, path.find('?'));
    const auto t0 = std::chrono::steady_clock::now();
    if (redirect_on() && !served_locally(path_only)) {
        auto write = [&](const char* p, size_t n) {
            size_t off = 0;
            while (off < n) {
                const int w = SSL_write(ssl, p + off, (int)(n - off));
                if (w <= 0) return;
                off += (size_t)w;
            }
        };
        stream_upstream_h1(write, method, path, head, body, header_host(head));
        const long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - t0)
                                 .count();
        G->log_access(method, path, 0, ms, "http/1.1, маскировочный сервис");
        return;
    }
    const HttpOut out = handle_http(method, path, head, body);
    const long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - t0)
                             .count();
    G->log_access(method, path, out.status, ms, "http/1.1");
    const std::string resp = http_response(out);
    SSL_write(ssl, resp.data(), (int)resp.size());
}

void plain_client(int fd) {
    refresh_cookie.clear();
    req_ip = peer_ip(fd);
    std::string req;
    char buf[4096];
    while (req.find("\r\n\r\n") == std::string::npos) {
        const int n = (int)::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) {
            ::close(fd);
            return;
        }
        req.append(buf, buf + n);
        if (req.size() > (8 << 20)) {
            ::close(fd);
            return;
        }
    }
    const auto hdr_end = req.find("\r\n\r\n");
    const std::string head = req.substr(0, hdr_end);
    std::string rest = req.substr(hdr_end + 4);
    std::istringstream ls(head);
    std::string method, path, ver;
    ls >> method >> path >> ver;
    int len = 0;
    auto cl = head.find("Content-Length:");
    if (cl == std::string::npos) cl = head.find("content-length:");
    if (cl != std::string::npos) len = std::atoi(head.c_str() + cl + 15);
    if (len < 0 || (size_t)len > kMaxHttpBody) {
        const std::string resp =
            "HTTP/1.1 413 Payload Too Large\r\nContent-Type: text/plain; charset=utf-8\r\n"
            "Content-Length: 17\r\nConnection: close\r\n\r\npayload too large";
        ::send(fd, resp.data(), resp.size(), MSG_NOSIGNAL);
        ::close(fd);
        return;
    }
    while ((int)rest.size() < len) {
        const int n = (int)::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        rest.append(buf, buf + n);
    }
    const std::string body = rest.substr(0, (size_t)len);
    const std::string path_only = path.substr(0, path.find('?'));
    const auto t0 = std::chrono::steady_clock::now();
    HttpOut out;
    if (redirect_on() && !served_locally(path_only))
        out = upstream_request(method, path, head, body, header_host(head));
    else
        out = handle_http(method, path, head, body);
    const long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::steady_clock::now() - t0)
                             .count();
    G->log_access(method, path, out.status, ms, "plain");
    const std::string resp = http_response(out);
    ::send(fd, resp.data(), resp.size(), MSG_NOSIGNAL);
    ::close(fd);
}

}  // namespace mpx
