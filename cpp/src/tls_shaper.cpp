#include "tls_shaper.hpp"

#include <cstddef>
#include <cstring>

#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace mpx {

void TlsShaper::set_mode(Mode m) {
    if (m == mode_ && target_) return;
    mode_ = m;
    pick_target();
}

long long TlsShaper::age_ms() const {
    if (buf_.empty()) return 0;
    return (long long)std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now() - since_)
        .count();
}

void TlsShaper::feed(const uint8_t* p, size_t n) {
    if (n == 0) return;
    if (buf_.empty()) since_ = std::chrono::steady_clock::now();
    buf_.insert(buf_.end(), p, p + n);
}

// 1 — что-то отправлено, 0 — записи ещё не полные, -1 — ошибка SSL.
int TlsShaper::pump_full() {
    int any = 0;
    while (buf_.size() >= target_) {
        if (!write_exact(buf_.data(), target_)) return -1;
        buf_.erase(buf_.begin(), buf_.begin() + (std::ptrdiff_t)target_);
        any = 1;
        pick_target();
    }
    return any;
}

// Короткая запись в конце пачки: хвост 0–200 Б — нормальная картина.
int TlsShaper::flush_tail() {
    if (buf_.empty()) return 0;
    if (!write_exact(buf_.data(), buf_.size())) return -1;
    buf_.clear();
    pick_target();
    return 1;
}

bool TlsShaper::write_exact(const uint8_t* p, size_t n) {
    if (!ssl_) return false;
    size_t off = 0;
    while (off < n) {
        const int w = SSL_write(ssl_, p + off, (int)(n - off));
        if (w <= 0) return false;
        off += (size_t)w;
    }
    return true;
}

void TlsShaper::pick_target() {
    const Bytes r = random_bytes(4);
    const uint32_t v = ((uint32_t)r[0] << 24) | ((uint32_t)r[1] << 16) | ((uint32_t)r[2] << 8) | r[3];
    if (mode_ == kSite) {
        // Сайт: 1–4 КиБ со случайным шагом, как ответы HTTP/2-сайта.
        target_ = 1024 + (v % (4096 - 1024 + 1));
        target_ += (v >> 12) % 101;
    } else {
        // Видео и остальные профили: около половины записей — полные
        // 16 КиБ, остальные 12–16 КиБ со случайным шагом и хвостом 0–200 Б.
        if ((v % 100) < 45) target_ = 16384;
        else target_ = 12288 + (v % (16184 - 12288 + 1)) + (v >> 12) % 201;
    }
}

bool SslPipe::connect_to(const std::string& host, const std::string& port, const std::string& sni) {
    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0) return false;
    fd = ::socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0 || ::connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        freeaddrinfo(res);
        return false;
    }
    freeaddrinfo(res);
    ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    const unsigned char alpn[] = "\x02h2";
    SSL_CTX_set_alpn_protos(ctx, alpn, sizeof(alpn) - 1);
    ssl = SSL_new(ctx);
    shaper_.set_ssl(ssl);
    SSL_set_tlsext_host_name(ssl, (sni.empty() ? host : sni).c_str());
    SSL_set_fd(ssl, fd);
    if (SSL_connect(ssl) != 1) return false;
    return true;
}

int SslPipe::read_some(uint8_t* buf, int cap, int timeout_ms) {
    // Недописанную запись не держим дольше kHoldMs: короткий запрос
    // (объявление, ответ) не должен ждать накопления полной записи.
    int wait_ms = timeout_ms;
    if (shaper_.pending()) {
        if (!relay_ || shaper_.age_ms() >= kHoldMs) {
            if (shaper_.flush_tail() < 0) return -1;
        } else {
            int left = (int)(kHoldMs - shaper_.age_ms());
            if (left < 1) left = 1;
            if (wait_ms <= 0 || wait_ms > left) wait_ms = left;
        }
    }
    pollfd p{fd, POLLIN, 0};
    if (SSL_pending(ssl) == 0) {
        const int rc = poll(&p, 1, wait_ms);
        if (rc == 0) return 0;
        if (rc < 0) return -1;
    }
    const int n = SSL_read(ssl, buf, cap);
    return n > 0 ? n : -1;
}

int SslPipe::write_all(const uint8_t* buf, int n) {
    shaper_.feed(buf, (size_t)n);
    if (shaper_.pump_full() < 0) return -1;
    // Разовое сообщение (объявление при пересылке) отправляем сразу,
    // релейный канал копит байты до полной записи.
    if (!relay_ && shaper_.flush_tail() < 0) return -1;
    return n;
}

// Дослать накопленное в шейпере: force — сейчас, иначе когда вышло время
// удержания (вызывает цикл serve_h2). Для релея force не дробит поток.
void SslPipe::flush_pending(bool force) {
    if (!shaper_.pending()) return;
    if (relay_ && shaper_.age_ms() < kHoldMs && shaper_.pending() < shaper_.target()) return;
    if (!force && shaper_.age_ms() < kHoldMs && shaper_.pending() < shaper_.target()) return;
    shaper_.flush_tail();
}

void SslPipe::close() {
    if (ssl && shaper_.pending()) shaper_.flush_tail();
    shaper_.set_ssl(nullptr);
    if (ssl) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
        ssl = nullptr;
    }
    if (ctx) {
        SSL_CTX_free(ctx);
        ctx = nullptr;
    }
    if (fd >= 0) {
        ::close(fd);
        fd = -1;
    }
}

}  // namespace mpx
