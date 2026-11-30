#pragma once
// Шейпер TLS-записей и TLS-труба к следующему узлу.
#include "crypto.hpp"
#include "h2client.hpp"

#include <openssl/ssl.h>

#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

namespace mpx {

// Шейпер TLS-записей.
// Раньше каждый SSL_write отправлял ровно один кадр MPX1, собранный из
// одного recv() на 8192 байта: на проводе это давало записи ~8 КБ с шагом
// 1308 Б и ни одной записи 16 КиБ. Границы TLS-записей протоколу безразличны,
// поэтому открытый текст можно резать иначе: копим байты и отдаём их
// записями 12–16 КиБ (у профиля «сайт» — 1–4 КиБ). Байты внутри (кадры
// MPX1, HTTP/2) и их порядок не меняются — меняются только размеры записей.
// Буфер — std::vector: горячий путь, нужен непрерывный блок под SSL_write.
class TlsShaper {
public:
    enum Mode { kLarge, kSite };

    explicit TlsShaper(SSL* ssl = nullptr, Mode m = kLarge) : ssl_(ssl), mode_(m) { pick_target(); }

    void set_ssl(SSL* ssl) { ssl_ = ssl; }
    Mode mode() const { return mode_; }
    void set_mode(Mode m);
    size_t target() const { return target_; }
    size_t pending() const { return buf_.size(); }
    // Добивка хвоста до полной записи (профиль «видео»).
    bool wants_padding() const { return pad_; }
    void set_padding(bool on) { pad_ = on; }
    long long age_ms() const;
    void feed(const uint8_t* p, size_t n);
    // 1 — что-то отправлено, 0 — записи ещё не полные, -1 — ошибка SSL.
    int pump_full();
    // Короткая запись в конце пачки: хвост 0–200 Б — нормальная картина.
    int flush_tail();

private:
    bool write_exact(const uint8_t* p, size_t n);
    void pick_target();
    SSL* ssl_ = nullptr;
    std::vector<uint8_t> buf_;
    size_t target_ = 0;
    Mode mode_ = kLarge;
    bool pad_ = false;
    std::chrono::steady_clock::time_point since_{};
};

// TLS-соединение к следующему узлу поверх общего интерфейса BytePipe.
class SslPipe : public BytePipe {
public:
    SSL_CTX* ctx = nullptr;
    SSL* ssl = nullptr;
    int fd = -1;
    ~SslPipe() override { close(); }
    bool connect_to(const std::string& host, const std::string& port, const std::string& sni = "");
    int read_some(uint8_t* buf, int cap, int timeout_ms) override;
    int write_all(const uint8_t* buf, int n) override;
    // Дослать накопленное в шейпере: force — сейчас, иначе когда вышло время
    // удержания (вызывает цикл serve_h2). Для релея force не дробит поток.
    void flush_pending(bool force);
    void set_relay(bool on) { relay_ = on; }
    void set_mode(TlsShaper::Mode m) { shaper_.set_mode(m); }
    bool has_pending() const { return shaper_.pending() > 0; }
    long long pending_age_ms() const { return shaper_.age_ms(); }
    void close() override;

private:
    static constexpr long long kHoldMs = 6;
    TlsShaper shaper_;
    bool relay_ = false;
};

}  // namespace mpx
