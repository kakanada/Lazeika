#include "h2client.hpp"
#include <nghttp2/nghttp2.h>
#include <cstdlib>
#include <cstring>

namespace mpx {
namespace {
nghttp2_ssize pull_cb(nghttp2_session*, int32_t, uint8_t* buf, size_t len, uint32_t* flags, nghttp2_data_source* src, void*) {
    return static_cast<H2Post*>(src->ptr)->pull(buf, len, flags);
}
int on_header_cb(nghttp2_session*, const nghttp2_frame* frame, const uint8_t* name, size_t nlen,
                 const uint8_t* value, size_t vlen, uint8_t, void* ud) {
    if (frame->hd.type != NGHTTP2_HEADERS) return 0;
    return static_cast<H2Post*>(ud)->on_header(name, nlen, value, vlen);
}
int on_data_cb(nghttp2_session*, uint8_t, int32_t, const uint8_t* data, size_t len, void* ud) {
    return static_cast<H2Post*>(ud)->on_data(data, len);
}
int on_frame_cb(nghttp2_session*, const nghttp2_frame* frame, void* ud) {
    if ((frame->hd.type == NGHTTP2_DATA || frame->hd.type == NGHTTP2_HEADERS) &&
        (frame->hd.flags & NGHTTP2_FLAG_END_STREAM))
        static_cast<H2Post*>(ud)->on_end();
    return 0;
}
}  // namespace

H2Post::H2Post(BytePipe* pipe) : pipe_(pipe) {}
H2Post::~H2Post() { close(); }

nghttp2_ssize H2Post::pull(uint8_t* buf, size_t len, uint32_t* flags) {
    if (req_.empty()) {
        if (req_closed_) {
            *flags |= NGHTTP2_DATA_FLAG_EOF;
            return 0;
        }
        return NGHTTP2_ERR_DEFERRED;
    }
    size_t n = req_.size() < len ? req_.size() : len;
    for (size_t i = 0; i < n; i++) {
        buf[i] = req_.front();
        req_.pop_front();
    }
    return (nghttp2_ssize)n;
}

int H2Post::on_header(const uint8_t* name, size_t nlen, const uint8_t* value, size_t vlen) {
    if (nlen == 7 && std::memcmp(name, ":status", 7) == 0) status_ = std::atoi((const char*)std::string((char*)value, vlen).c_str());
    return 0;
}
int H2Post::on_data(const uint8_t* data, size_t len) {
    resp_.insert(resp_.end(), data, data + len);
    return 0;
}
void H2Post::on_end() { resp_closed_ = true; }

bool H2Post::flush() {
    const uint8_t* data = nullptr;
    while (true) {
        nghttp2_ssize n = nghttp2_session_mem_send2(session_, &data);
        if (n == 0) return true;
        if (n < 0) return false;
        if (pipe_->write_all(data, (int)n) != (int)n) return false;
    }
}

bool H2Post::pump(int timeout_ms, bool want_resp) {
    if (!flush()) return false;
    if (!want_resp && !resp_.empty()) return true;
    uint8_t buf[16384];
    int n = pipe_->read_some(buf, sizeof(buf), timeout_ms);
    if (n < 0) return false;
    if (n == 0) return true;
    nghttp2_ssize rv = nghttp2_session_mem_recv2(session_, buf, (size_t)n);
    if (rv < 0) return false;
    return flush();
}

bool H2Post::open(const std::string& authority, const std::string& path, const std::string& content_type) {
    nghttp2_session_callbacks* cb = nullptr;
    nghttp2_session_callbacks_new(&cb);
    nghttp2_session_callbacks_set_on_header_callback(cb, on_header_cb);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cb, on_data_cb);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cb, on_frame_cb);
    if (nghttp2_session_client_new(&session_, cb, this) != 0) {
        nghttp2_session_callbacks_del(cb);
        return false;
    }
    nghttp2_session_callbacks_del(cb);
    nghttp2_settings_entry iv[] = {{NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 16u << 20}, {NGHTTP2_SETTINGS_MAX_FRAME_SIZE, 1u << 20}};
    nghttp2_submit_settings(session_, NGHTTP2_FLAG_NONE, iv, 2);
    nghttp2_session_set_local_window_size(session_, NGHTTP2_FLAG_NONE, 0, 16 << 20);

    std::string scheme = "https", method = "POST";
    std::vector<std::pair<std::string, std::string>> hdrs = {
        {":method", method}, {":scheme", scheme}, {":authority", authority}, {":path", path},
        {"content-type", content_type}, {"user-agent", "Mozilla/5.0"}};
    std::vector<nghttp2_nv> nv(hdrs.size());
    for (size_t i = 0; i < hdrs.size(); i++) {
        nv[i].name = (uint8_t*)hdrs[i].first.data();
        nv[i].namelen = hdrs[i].first.size();
        nv[i].value = (uint8_t*)hdrs[i].second.data();
        nv[i].valuelen = hdrs[i].second.size();
        nv[i].flags = NGHTTP2_NV_FLAG_NONE;
    }
    nghttp2_data_provider2 prd;
    prd.source.ptr = this;
    prd.read_callback = pull_cb;
    stream_ = nghttp2_submit_request2(session_, nullptr, nv.data(), nv.size(), &prd, this);
    if (stream_ < 0) return false;
    nghttp2_session_set_local_window_size(session_, NGHTTP2_FLAG_NONE, stream_, 16 << 20);
    for (int i = 0; i < 20 && status_ == 0 && !failed_; i++) {
        if (!pump(200, true)) return false;
        if (status_ != 0) break;
    }
    return status_ > 0 && status_ < 400;
}

bool H2Post::write(const uint8_t* data, size_t n) {
    req_.insert(req_.end(), data, data + n);
    nghttp2_session_resume_data(session_, stream_);
    return pump(50, false);
}

int H2Post::read_some(uint8_t* buf, int cap, int timeout_ms) {
    if (resp_.empty()) {
        if (resp_closed_) return 0;
        if (!pump(timeout_ms, true)) return -1;
    }
    int n = (int)resp_.size();
    if (n > cap) n = cap;
    for (int i = 0; i < n; i++) {
        buf[i] = resp_.front();
        resp_.pop_front();
    }
    return n;
}

void H2Post::close() {
    req_closed_ = true;
    if (session_ && stream_ >= 0) nghttp2_session_resume_data(session_, stream_);
    if (session_) {
        flush();
        nghttp2_session_del(session_);
        session_ = nullptr;
    }
    if (pipe_) pipe_->close();
}

}  // namespace mpx
