#pragma once
#include "pipe.hpp"
#include <nghttp2/nghttp2.h>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace mpx {

// Одноразовый POST: одно TLS/HTTP2-соединение = один запрос. Оставлен как
// транспорт версии 1 (серверы 0.4.x, релей на сервере).
class H2Post {
public:
    explicit H2Post(BytePipe* pipe);
    ~H2Post();
    // method — "POST" для MPX1-потоков и "GET" для коротких проверок (пинг
    // узла без «голого» TCP). Для GET тело не отправляется, поток сразу
    // закрывается (END_STREAM).
    bool open(const std::string& authority, const std::string& path, const std::string& content_type,
              const std::string& method = "POST");
    // Для пинга статус ответа не важен: важен сам TLS-обмен.
    void set_accept_any_status(bool v) { accept_any_status_ = v; }
    bool write(const uint8_t* data, size_t n);
    int read_some(uint8_t* buf, int cap, int timeout_ms);
    void close();
    int status() const { return status_; }

    int on_header(const uint8_t* name, size_t nlen, const uint8_t* value, size_t vlen);
    int on_data(const uint8_t* data, size_t len);
    void on_end();
    nghttp2_ssize pull(uint8_t* buf, size_t len, uint32_t* flags);

private:
    bool pump(int timeout_ms, bool want_resp);
    bool flush();

    BytePipe* pipe_ = nullptr;
    nghttp2_session* session_ = nullptr;
    int32_t stream_ = -1;
    std::deque<uint8_t> req_;
    std::deque<uint8_t> resp_;
    int status_ = 0;
    bool resp_closed_ = false;
    bool req_closed_ = false;
    bool failed_ = false;
    bool accept_any_status_ = false;
};

// Долгоживущее соединение версии 2: одна TLS/HTTP2-сессия на цепочку,
// произвольное число потоков (H2 streams). Соединяется и качает байты
// собственный поток-насос, поэтому вызывающие потоки не блокируют друг
// друга и не трогают сокет напрямую.
class H2Mux {
public:
    // Вызывается в потоке-насосе: создать и поднять TLS-соединение.
    using DialFn = std::function<BytePipe*()>;

    H2Mux();
    ~H2Mux();
    H2Mux(const H2Mux&) = delete;
    H2Mux& operator=(const H2Mux&) = delete;

    // Поднять соединение. authority/path/content_type — заголовки потоков
    // по умолчанию (у всех потоков они как у H2Post::open).
    bool open(const DialFn& dial, const std::string& authority, const std::string& path,
              const std::string& content_type);
    // Новый POST-поток. Возвращает id потока или -1.
    int32_t openStream();
    int32_t openStream(const std::string& path, const std::string& content_type);
    // Тело запроса: дописывает байты и будит насос.
    bool writeStream(int32_t id, const uint8_t* data, size_t n);
    // >0 — байты, 0 — поток закрыт сервером, -1 — ошибка, -2 — нет данных
    // за timeout_ms.
    int readStream(int32_t id, uint8_t* buf, int cap, int timeout_ms);
    // Закрыть поток (RST_STREAM), остальные продолжают работать.
    void closeStream(int32_t id);
    // Закрыть соединение, все потоки получают ошибку.
    void close();
    bool alive() const;
    // HTTP-статус ответа потока (0 — ещё не пришёл).
    int status(int32_t id) const;
    std::string lastError() const;
    // Сколько потоков ещё открыто (для журнала/диагностики).
    size_t streamCount() const;

private:
    struct Core;
    std::unique_ptr<Core> core_;
};

}  // namespace mpx
