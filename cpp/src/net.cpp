#include "net.hpp"

#include "cover.hpp"
#include "profiles.hpp"
#include "util.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>

#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace mpx {

thread_local std::string req_ip = "0.0.0.0";

std::string peer_ip(int fd) {
    sockaddr_storage ss{};
    socklen_t sl = sizeof(ss);
    if (getpeername(fd, (sockaddr*)&ss, &sl) != 0) return "0.0.0.0";
    char buf[64];
    if (ss.ss_family == AF_INET) {
        inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(&ss)->sin_addr, buf, sizeof(buf));
        return buf;
    }
    if (ss.ss_family == AF_INET6) {
        inet_ntop(AF_INET6, &reinterpret_cast<sockaddr_in6*>(&ss)->sin6_addr, buf, sizeof(buf));
        return buf;
    }
    return "0.0.0.0";
}

int connect_timeout(const std::string& host, int port, int timeout_ms) {
    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0) return -1;
    int fd = -1;
    for (addrinfo* p = res; p; p = p->ai_next) {
        const int s = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (s < 0) continue;
        const int flags = fcntl(s, F_GETFL, 0);
        fcntl(s, F_SETFL, flags | O_NONBLOCK);
        int rc = ::connect(s, p->ai_addr, p->ai_addrlen);
        if (rc != 0 && errno == EINPROGRESS) {
            pollfd pf{s, POLLOUT, 0};
            if (poll(&pf, 1, timeout_ms) == 1) {
                int err = 0;
                socklen_t el = sizeof(err);
                getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &el);
                rc = err == 0 ? 0 : -1;
            } else {
                rc = -1;
            }
        }
        if (rc == 0) {
            fcntl(s, F_SETFL, flags);
            fd = s;
            break;
        }
        ::close(s);
    }
    freeaddrinfo(res);
    return fd;
}

bool dial_hop(const std::string& addr, const std::string& sni, const std::string& port,
              const std::string& path, const std::string& ctype, const Bytes& req, Bytes& resp) {
    SslPipe pipe;
    if (!pipe.connect_to(addr, port.empty() ? G->peer_port : port, sni.empty() ? addr : sni))
        return false;
    H2Post post(&pipe);
    if (!post.open(sni.empty() ? addr : sni, path, ctype)) return false;
    if (!req.empty() && !post.write(req.data(), req.size())) return false;
    uint8_t buf[8192];
    for (int i = 0; i < 50; i++) {
        const int n = post.read_some(buf, sizeof(buf), 200);
        if (n > 0) resp.insert(resp.end(), buf, buf + n);
        if (resp.size() >= 26) {
            Bytes copy = resp;
            Frame f;
            if (take_frame(copy, f)) return true;
        }
        if (n < 0) return !resp.empty();
    }
    return !resp.empty();
}

UpstreamStream::~UpstreamStream() {
    close_fd();
}

void UpstreamStream::close_fd() {
    if (ssl_) {
        // close_notify отправляем один раз и не ждём ответа: соединение
        // всё равно закрывается, а ждать второго close_notify незачем.
        SSL_shutdown(ssl_);
        SSL_free(ssl_);
        ssl_ = nullptr;
    }
    if (ssl_ctx_) {
        SSL_CTX_free(ssl_ctx_);
        ssl_ctx_ = nullptr;
    }
    if (fd >= 0) {
        ::close(fd);
        fd = -1;
    }
}

void UpstreamStream::fail(const std::string& why) {
    failed = true;
    error = why;
    close_fd();
}

namespace {

// Похоже ли имя на IP-литерал: для IP поле SNI по стандарту не отправляют.
bool is_ip_literal(const std::string& host) {
    in_addr v4{};
    in6_addr v6{};
    return ::inet_pton(AF_INET, host.c_str(), &v4) == 1 ||
           ::inet_pton(AF_INET6, host.c_str(), &v6) == 1;
}

// Имя для SNI: маскировочный сервис за nginx выбирает виртуальный хост по
// имени, поэтому берём домен из Host. Если там IP (или Host пустой), SNI не
// шлём — по стандарту IP в SNI недопустим.
std::string sni_for(const std::string& authority, const std::string& host) {
    std::string name = authority;
    const auto colon = name.rfind(':');
    if (colon != std::string::npos && name.find(']') == std::string::npos)
        name = name.substr(0, colon);  // «имя:порт» — оставляем имя
    if (name.size() > 2 && name.front() == '[') name = name.substr(1, name.size() - 2);  // [::1]
    if (name.empty() || is_ip_literal(name)) name = host;
    if (is_ip_literal(name)) name.clear();
    return name;
}

// Дождаться готовности сокета под SSL. false — время вышло или опрос сломан.
bool wait_ssl(int fd, int err, std::chrono::steady_clock::time_point deadline) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                          deadline - std::chrono::steady_clock::now()).count();
    if (left <= 0) return false;
    pollfd pf{fd, (short)(err == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT), 0};
    if (::poll(&pf, 1, (int)left) < 0 && errno != EINTR) return false;
    return true;
}

// TLS-рукопожатие с маскировочным сервисом. Сертификат не проверяем: сервис
// свой (обычно 127.0.0.1 с самоподписанным), а нужен только внешний вид
// сайта. ALPN — http/1.1: дальше идёт обычный HTTP-обмен.
bool tls_handshake(SSL* ssl, int fd, const std::string& sni, int timeout_ms) {
    if (!sni.empty()) SSL_set_tlsext_host_name(ssl, sni.c_str());
    SSL_set_fd(ssl, fd);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    for (;;) {
        const int rc = SSL_connect(ssl);
        if (rc == 1) return true;
        const int err = SSL_get_error(ssl, rc);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            ERR_clear_error();
            return false;
        }
        if (!wait_ssl(fd, err, deadline)) {
            ERR_clear_error();
            return false;
        }
    }
}

// Записать всё в маскировочный сервис: по TLS или открытым текстом. Сокет
// под TLS неблокирующий (иначе SSL_read ждал бы целую запись после poll),
// поэтому SSL_write может вернуть WANT_* — ждём готовности и повторяем.
bool upstream_send(SSL* ssl, int fd, const char* p, size_t n) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    size_t off = 0;
    while (off < n) {
        if (!ssl) {
            const ssize_t w = ::send(fd, p + off, n - off, MSG_NOSIGNAL);
            if (w <= 0) return false;
            off += (size_t)w;
            continue;
        }
        const int w = SSL_write(ssl, p + off, (int)(n - off));
        if (w > 0) {
            off += (size_t)w;
            continue;
        }
        const int err = SSL_get_error(ssl, w);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            ERR_clear_error();
            return false;
        }
        if (!wait_ssl(fd, err, deadline)) {
            ERR_clear_error();
            return false;
        }
    }
    return true;
}

}  // namespace

// Подключиться к маскировочному сервису и отправить запрос. Метод, путь,
// тело и заголовки берём у клиента; Host оставляем оригинальный.
bool UpstreamStream::begin(const std::string& method, const std::string& path,
                           const std::string& headers_in, const std::string& body,
                           const std::string& authority) {
    const std::string host = trim(G->store.get("redirect_host"));
    int port = std::atoi(G->store.get("redirect_port", "80").c_str());
    if (host.empty()) {
        fail("no upstream");
        return false;
    }
    if (port <= 0) port = 80;
    // Строку запроса собираем сами: CR/LF/пробел в пути или методе
    // недопустимы (защита от подмены запроса).
    if (method.find_first_of("\r\n ") != std::string::npos ||
        path.find_first_of("\r\n ") != std::string::npos) {
        fail("bad request");
        return false;
    }
    deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    fd = connect_timeout(host, port, 3000);
    if (fd < 0) {
        fail("connect");
        return false;
    }
    // Маскировочный сервис бывает на TLS-порту (обычно локальный nginx на
    // 443). Открытым HTTP туда идти нельзя: nginx отвечает 400 «The plain
    // HTTP request was sent to HTTPS port», и посетитель видит эту ошибку
    // вместо сайта. Сертификат не проверяем: сервис свой или локальный.
    if (redirect_tls()) {
        ssl_ctx_ = SSL_CTX_new(TLS_client_method());
        if (!ssl_ctx_) {
            fail("tls ctx");
            return false;
        }
        SSL_CTX_set_min_proto_version(ssl_ctx_, TLS1_2_VERSION);
        SSL_CTX_set_verify(ssl_ctx_, SSL_VERIFY_NONE, nullptr);
        const unsigned char alpn[] = "\x08http/1.1";
        SSL_CTX_set_alpn_protos(ssl_ctx_, alpn, sizeof(alpn) - 1);
        ssl_ = SSL_new(ssl_ctx_);
        if (!ssl_) {
            fail("tls");
            return false;
        }
        // Сокет переводим в неблокирующий режим до рукопожатия: тогда и
        // рукопожатие, и обмен идут по опросу сокета с общим сроком, и
        // молчащий сервис не держит поток обработки запроса.
        const int fl = fcntl(fd, F_GETFL, 0);
        if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        if (!tls_handshake(ssl_, fd, sni_for(authority, host), 5000)) {
            fail("tls handshake");
            return false;
        }
        ERR_clear_error();
    }
    const std::string host_hdr =
        authority.empty() ? (host + ((port == 80 || port == 443) ? "" : ":" + std::to_string(port)))
                          : authority;
    std::string req = method + " " + path + " HTTP/1.1\r\nHost: " + host_hdr + "\r\n";
    std::istringstream hs(headers_in);
    std::string line;
    while (std::getline(hs, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == ':') continue;
        const auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        const std::string low = lower_copy(line.substr(0, colon));
        // Hop-by-hop и Host не переносим: Host уже выставлен, остальное
        // относится к конкретному соединению.
        if (low == "connection" || low == "transfer-encoding" || low == "content-length" ||
            low == "keep-alive" || low == "upgrade" || low == "te" || low == "proxy-connection" ||
            low == "expect" || low == "host")
            continue;
        req += line + "\r\n";
    }
    if (!body.empty()) req += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    req += "Connection: close\r\n\r\n";
    req += body;
    if (!upstream_send(ssl_, fd, req.data(), req.size())) {
        fail("send");
        return false;
    }
    no_body = method == "HEAD";
    return true;
}

// Разобрать заголовки ответа, как только пришёл \r\n\r\n.
bool UpstreamStream::parse_head() {
    const auto hend = raw.find("\r\n\r\n");
    if (hend == std::string::npos) return false;
    const std::string head = raw.substr(0, hend);
    raw.erase(0, hend + 4);
    std::istringstream hl(head);
    std::string status_line;
    std::getline(hl, status_line);
    if (!status_line.empty() && status_line.back() == '\r') status_line.pop_back();
    const auto sp = status_line.find(' ');
    if (sp == std::string::npos) {
        fail("bad status");
        return false;
    }
    status = std::atoi(status_line.c_str() + sp + 1);
    if (status <= 0) {
        fail("bad status");
        return false;
    }
    bool have_cl = false;
    long long cl = -1;
    std::string line;
    while (std::getline(hl, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        const std::string low = lower_copy(line.substr(0, colon));
        const std::string val = trim(line.substr(colon + 1));
        if (low == "content-type") type = val;
        else if (low == "transfer-encoding")
            chunked = lower_copy(val).find("chunked") != std::string::npos;
        else if (low == "content-length") {
            cl = std::atoll(val.c_str());
            have_cl = true;
        } else if (low == "cache-control" || low == "location" || low == "etag" ||
                   low == "last-modified" || low == "content-language" ||
                   low == "content-encoding" || low == "vary")
            extra += line.substr(0, colon) + ": " + val + "\r\n";
    }
    if (status >= 100 && status < 200) {
        // промежуточный ответ (100 Continue) — заголовки следующего уже в raw
        return parse_head();
    }
    head_done = true;
    if (chunked) {
        left = -1;
        clen = -1;
    } else if (have_cl) {
        left = cl < 0 ? 0 : cl;
        clen = left;
    } else {
        left = -1;
        clen = -1;
    }
    if (no_body || status == 204 || status == 304) {
        finished = true;
        left = 0;
    }
    return true;
}

void UpstreamStream::read_more() {
    if (fd < 0) return;
    char buf[16384];
    if (ssl_) {
        // Под TLS сокет неблокирующий: WANT_READ значит «запись ещё не вся
        // пришла», это не ошибка — вернёмся после следующего poll.
        const int n = SSL_read(ssl_, buf, (int)sizeof(buf));
        if (n > 0) {
            raw.append(buf, (size_t)n);
            return;
        }
        const int err = SSL_get_error(ssl_, n);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) return;
        if (err == SSL_ERROR_ZERO_RETURN) {
            eof = true;
            close_fd();
            return;
        }
        ERR_clear_error();
        fail("tls recv");
        return;
    }
    const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n > 0) raw.append(buf, (size_t)n);
    else if (n == 0) {
        eof = true;
        close_fd();
    } else if (errno != EAGAIN && errno != EINTR)
        fail("recv");
}

void UpstreamStream::check_deadline() {
    if (finished || failed) return;
    if (std::chrono::steady_clock::now() > deadline) fail("timeout");
}

// Подождать данные (wait_ms), разобрать и выдать готовые куски тела.
void UpstreamStream::pump(int wait_ms, std::vector<std::string>& chunks) {
    if (finished || failed) return;
    if (fd >= 0) {
        // У TLS данные могут уже лежать в OpenSSL, хотя в сокете их нет:
        // тогда poll молчал бы, а ответ бы висел.
        if (!ssl_ || SSL_pending(ssl_) == 0) {
            pollfd pf{fd, POLLIN, 0};
            const int rc = poll(&pf, 1, wait_ms < 0 ? 0 : wait_ms);
            if (rc < 0) {
                fail("poll");
                return;
            }
            if (rc > 0) read_more();
        } else {
            read_more();
        }
    }
    if (failed) return;
    if (!head_done) {
        if (!parse_head()) {
            if (eof) {
                fail("eof before headers");
                return;
            }
            check_deadline();
            return;
        }
    }
    if (!finished) extract(chunks);
    if (failed) return;
    if (eof && !finished) finished = true;  // обрыв до конца тела
    check_deadline();
}

void UpstreamStream::extract(std::vector<std::string>& chunks) {
    if (chunked) {
        while (true) {
            const auto eol = raw.find("\r\n");
            if (eol == std::string::npos) return;
            std::string sz = raw.substr(0, eol);
            const auto semi = sz.find(';');
            if (semi != std::string::npos) sz = sz.substr(0, semi);
            sz = trim(sz);
            char* endp = nullptr;
            const long n = std::strtol(sz.c_str(), &endp, 16);
            if (sz.empty() || endp == sz.c_str() || n < 0) {
                fail("bad chunk");
                return;
            }
            if (n == 0) {
                // терминальный чанк, дальше трейлеры до пустой строки
                const size_t tail = eol + 2;
                if (raw.size() < tail + 2) return;
                if (raw.compare(tail, 2, "\r\n") == 0) {
                    raw.erase(0, tail + 2);
                    finished = true;
                    return;
                }
                const auto endt = raw.find("\r\n\r\n", tail);
                if (endt == std::string::npos) return;
                raw.erase(0, endt + 4);
                finished = true;
                return;
            }
            const size_t need = (size_t)n + 2;
            if (raw.size() < eol + 2 + need) return;
            chunks.emplace_back(raw.substr(eol + 2, (size_t)n));
            raw.erase(0, eol + 2 + need);
        }
    }
    if (left >= 0) {
        const size_t take = std::min<size_t>(raw.size(), (size_t)left);
        if (take) {
            chunks.push_back(raw.substr(0, take));
            raw.erase(0, take);
            left -= (long long)take;
        }
        if (left == 0) finished = true;
    } else {
        if (!raw.empty()) {
            chunks.push_back(std::move(raw));
            raw.clear();
        }
        if (eof) finished = true;
    }
}

// Буферизованный вариант обратного прокси — для управляющего порта, где
// отдавать ответ потоково некому. На TLS/HTTP2-клиентов идёт потоковая ветка.
HttpOut upstream_request(const std::string& method, const std::string& path,
                         const std::string& headers_in, const std::string& body,
                         const std::string& authority) {
    HttpOut out;
    auto bad = [&] {
        out.status = 502;
        out.type = "text/plain; charset=utf-8";
        out.body = "upstream unavailable";
        return out;
    };
    UpstreamStream up;
    if (!up.begin(method, path, headers_in, body, authority)) return bad();
    std::vector<std::string> chunks;
    while (!up.finished && !up.failed) {
        up.pump(2000, chunks);
        for (auto& ch : chunks) {
            if (out.body.size() + ch.size() > (8u << 20)) {
                up.finished = true;
                break;
            }
            out.body += ch;
        }
        chunks.clear();
    }
    if (!up.head_done || (up.failed && !up.head_done)) return bad();
    out.status = up.status;
    out.type = up.type;
    out.extra = up.extra;
    return out;
}

const char* status_text(int st) {
    switch (st) {
        case 200: return "OK";
        case 201: return "Created";
        case 204: return "No Content";
        case 301: return "Moved Permanently";
        case 302: return "Found";
        case 304: return "Not Modified";
        case 307: return "Temporary Redirect";
        case 308: return "Permanent Redirect";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 429: return "Too Many Requests";
        case 500: return "Internal Server Error";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        default: return "Status";
    }
}

// Host из заголовков запроса клиента: в redirect пробрасываем оригинальный.
std::string header_host(const std::string& headers) {
    std::istringstream in(headers);
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        if (lower_copy(line.substr(0, colon)) == "host") return trim(line.substr(colon + 1));
    }
    return {};
}

}  // namespace mpx
