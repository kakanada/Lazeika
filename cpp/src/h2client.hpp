#pragma once
#include "pipe.hpp"
#include <nghttp2/nghttp2.h>
#include <cstdint>
#include <deque>
#include <string>
#include <utility>
#include <vector>

namespace mpx {

class H2Post {
public:
    explicit H2Post(BytePipe* pipe);
    ~H2Post();
    bool open(const std::string& authority, const std::string& path, const std::string& content_type);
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
};

}  // namespace mpx
