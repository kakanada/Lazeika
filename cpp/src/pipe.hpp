#pragma once
#include <cstdint>
#include <cstddef>

namespace mpx {

class BytePipe {
public:
    virtual ~BytePipe() = default;
    virtual int read_some(uint8_t* buf, int cap, int timeout_ms) = 0;
    virtual int write_all(const uint8_t* buf, int n) = 0;
    // Дослать накопленное в шейпере. force — отдать всё сейчас (короткие
    // одноразовые запросы), иначе транспорт сам решает, когда накопил запись.
    virtual void flush_pending(bool /*force*/) {}
    virtual void close() = 0;
    virtual int native_fd() const { return -1; }
};

}  // namespace mpx
