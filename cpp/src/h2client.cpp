#include "h2client.hpp"
#include <nghttp2/nghttp2.h>
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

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
    // Кадры одного витка nghttp2 копим и отдаём ОДНОЙ записью: иначе каждый
    // служебный кадр (SETTINGS ACK, WINDOW_UPDATE, RST_STREAM) уходит на провод
    // отдельной крошечной TLS-записью, и по ровному ритму таких записей клиента
    // легко отличить от браузера.
    const uint8_t* data = nullptr;
    std::vector<uint8_t> batch;
    while (true) {
        nghttp2_ssize n = nghttp2_session_mem_send2(session_, &data);
        if (n == 0) break;
        if (n < 0) return false;
        batch.insert(batch.end(), data, data + n);
    }
    if (!batch.empty() && pipe_->write_all(batch.data(), (int)batch.size()) != (int)batch.size())
        return false;
    // Одноразовый POST: ждать накопления записи некому, отдаём сразу.
    pipe_->flush_pending(true);
    return true;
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

bool H2Post::open(const std::string& authority, const std::string& path, const std::string& content_type,
                  const std::string& method) {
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

    std::string scheme = "https", meth = method.empty() ? "POST" : method;
    std::vector<std::pair<std::string, std::string>> hdrs = {
        {":method", meth}, {":scheme", scheme}, {":authority", authority}, {":path", path},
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
    // GET/HEAD без тела: провайдер не нужен, иначе поток повиснет без
    // END_STREAM и узел не ответит.
    const bool bodyless = meth == "GET" || meth == "HEAD";
    nghttp2_data_provider2* prd_p = bodyless ? nullptr : &prd;
    stream_ = nghttp2_submit_request2(session_, nullptr, nv.data(), nv.size(), prd_p, this);
    if (stream_ < 0) return false;
    nghttp2_session_set_local_window_size(session_, NGHTTP2_FLAG_NONE, stream_, 16 << 20);
    for (int i = 0; i < 20 && status_ == 0 && !failed_; i++) {
        if (!pump(200, true)) return false;
        if (status_ != 0) break;
    }
    return status_ > 0 && (accept_any_status_ || status_ < 400);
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
        // Корректное завершение HTTP/2: GOAWAY, затем close_notify. Так
        // собеседник видит штатное закрытие сессии, а не молчаливый обрыв.
        nghttp2_submit_goaway(session_, NGHTTP2_FLAG_NONE,
                              nghttp2_session_get_last_proc_stream_id(session_), NGHTTP2_NO_ERROR,
                              nullptr, 0);
        flush();
        nghttp2_session_del(session_);
        session_ = nullptr;
    }
    if (pipe_) pipe_->close();
}

// ---------------------------------------------------------------------------
// H2Mux: одно TLS/HTTP2-соединение на цепочку, много потоков.
// ---------------------------------------------------------------------------

namespace {
// Окна HTTP/2 (это окна потоков, не путать с кадрами MPX1). Как у H2Post.
constexpr int32_t kStreamWindow = 16 << 20;
// Соединение целиком: с запасом, чтобы один медленный поток не задерживал
// поток-сосед по общему окну.
constexpr int32_t kConnWindow = 64 << 20;
// Предел накопленного в очередях: дальше насос перестаёт читать сокет и
// притормаживает отправителя, вместо того чтобы копить память.
constexpr size_t kMaxBuffered = 32u << 20;

// Буфер очереди без поштучного deque: читаем с начала, иногда сжимаем.
struct MuxBuf {
    std::vector<uint8_t> data;
    size_t off = 0;
    size_t size() const { return data.size() - off; }
    bool empty() const { return data.size() == off; }
    void append(const uint8_t* p, size_t n) {
        if (n == 0) return;
        if (empty()) {
            data.clear();
            off = 0;
        }
        data.insert(data.end(), p, p + n);
    }
    size_t read(uint8_t* out, size_t cap) {
        size_t n = size();
        if (n > cap) n = cap;
        if (n > 0) std::memcpy(out, data.data() + off, n);
        off += n;
        if (off == data.size()) {
            data.clear();
            off = 0;
        } else if (off >= 65536 && off * 2 >= data.size()) {
            data.erase(data.begin(), data.begin() + (std::ptrdiff_t)off);
            off = 0;
        }
        return n;
    }
};
}  // namespace

struct H2Mux::Core {
    struct Stream {
        MuxBuf in, out;
        size_t consumed = 0;   // отдано вызывающему, окно ещё не пополнено
        bool out_eof = false;
        bool in_eof = false;
        bool failed = false;
        bool need_resume = false;
        int status = 0;
    };
    struct OpenCmd {
        std::string path, ctype;
        int32_t id = -1;
        bool done = false;
        bool failed = false;
    };

    std::mutex mu;
    std::condition_variable cv;
    std::thread th;

    BytePipe* pipe = nullptr;
    nghttp2_session* session = nullptr;
    DialFn dial;
    std::string authority, path, content_type;

    std::map<int32_t, std::shared_ptr<Stream>> streams;
    std::deque<std::shared_ptr<OpenCmd>> opens;
    std::deque<int32_t> resets;

    bool ready = false;
    bool alive = false;
    bool failed = false;
    bool stopping = false;
    bool goaway = false;
    std::string err;

    void setFail(const std::string& why) {
        std::lock_guard<std::mutex> g(mu);
        failed = true;
        alive = false;
        if (err.empty()) err = why;
    }

    bool sendAll() {
        // Все кадры, которые nghttp2 выдал за этот виток, уходят одной
        // write_all (одной TLS-записью). Иначе мелкие служебные кадры
        // (WINDOW_UPDATE/RST_STREAM/SETTINGS ACK) дают на проводе ровный
        // «машинный» ряд крошечных записей — характерный отпечаток туннеля.
        const uint8_t* data = nullptr;
        std::vector<uint8_t> batch;
        while (true) {
            nghttp2_ssize n = nghttp2_session_mem_send2(session, &data);
            if (n == 0) break;
            if (n < 0) return false;
            batch.insert(batch.end(), data, data + n);
        }
        if (!batch.empty() && pipe->write_all(batch.data(), (int)batch.size()) != (int)batch.size())
            return false;
        // Шейпер длинного соединения: если накопилась крупная запись или
        // прошло время удержания, байты уходят на провод; иначе ждём
        // следующего витка насоса, чтобы не дробить поток на мелкие записи.
        pipe->flush_pending(false);
        return true;
    }

    // Колбэки nghttp2. Все вызываются в потоке-насосе, поэтому session
    // трогает только он; общие очереди защищены mu.
    int onHeader(int32_t id, const uint8_t* name, size_t nlen, const uint8_t* value, size_t vlen) {
        if (nlen != 7 || std::memcmp(name, ":status", 7) != 0) return 0;
        int status = std::atoi(std::string((const char*)value, vlen).c_str());
        std::lock_guard<std::mutex> g(mu);
        auto it = streams.find(id);
        if (it != streams.end()) it->second->status = status;
        return 0;
    }

    int onData(int32_t id, const uint8_t* data, size_t len) {
        std::lock_guard<std::mutex> g(mu);
        auto it = streams.find(id);
        if (it == streams.end()) return 0;
        it->second->in.append(data, len);
        return 0;
    }

    int onFrame(int32_t id, uint8_t type, uint8_t flags) {
        if (type == NGHTTP2_GOAWAY) {
            std::lock_guard<std::mutex> g(mu);
            goaway = true;
            return 0;
        }
        if ((type == NGHTTP2_DATA || type == NGHTTP2_HEADERS) && (flags & NGHTTP2_FLAG_END_STREAM)) {
            std::lock_guard<std::mutex> g(mu);
            auto it = streams.find(id);
            if (it != streams.end()) it->second->in_eof = true;
        }
        return 0;
    }

    int onStreamClose(int32_t id, uint32_t error_code) {
        std::lock_guard<std::mutex> g(mu);
        auto it = streams.find(id);
        if (it == streams.end()) return 0;
        it->second->in_eof = true;
        if (error_code != NGHTTP2_NO_ERROR) it->second->failed = true;
        return 0;
    }

    nghttp2_ssize pullBody(int32_t id, uint8_t* buf, size_t len, uint32_t* flags) {
        std::lock_guard<std::mutex> g(mu);
        auto it = streams.find(id);
        if (it == streams.end()) {
            *flags |= NGHTTP2_DATA_FLAG_EOF;
            return 0;
        }
        Stream& st = *it->second;
        if (!st.out.empty()) {
            size_t n = st.out.read(buf, len);
            if (st.out.empty() && st.out_eof) *flags |= NGHTTP2_DATA_FLAG_EOF;
            return (nghttp2_ssize)n;
        }
        if (st.out_eof || st.failed) {
            *flags |= NGHTTP2_DATA_FLAG_EOF;
            return 0;
        }
        return NGHTTP2_ERR_DEFERRED;
    }

    bool submitOpen(const std::shared_ptr<OpenCmd>& cmd) {
        std::vector<std::pair<std::string, std::string>> hdrs = {
            {":method", "POST"}, {":scheme", "https"}, {":authority", authority},
            {":path", cmd->path}, {"content-type", cmd->ctype}, {"user-agent", "Mozilla/5.0"}};
        std::vector<nghttp2_nv> nv(hdrs.size());
        for (size_t i = 0; i < hdrs.size(); i++) {
            nv[i].name = (uint8_t*)hdrs[i].first.data();
            nv[i].namelen = hdrs[i].first.size();
            nv[i].value = (uint8_t*)hdrs[i].second.data();
            nv[i].valuelen = hdrs[i].second.size();
            nv[i].flags = NGHTTP2_NV_FLAG_NONE;
        }
        nghttp2_data_provider2 prd;
        prd.source.ptr = nullptr;
        prd.read_callback = +[](nghttp2_session*, int32_t sid, uint8_t* buf, size_t len, uint32_t* flags,
                                nghttp2_data_source*, void* ud) -> nghttp2_ssize {
            return static_cast<Core*>(ud)->pullBody(sid, buf, len, flags);
        };
        int32_t id = nghttp2_submit_request2(session, nullptr, nv.data(), nv.size(), &prd, nullptr);
        if (id < 0) return false;
        {
            std::lock_guard<std::mutex> g(mu);
            streams[id] = std::make_shared<Stream>();
        }
        nghttp2_session_set_local_window_size(session, NGHTTP2_FLAG_NONE, id, kStreamWindow);
        cmd->id = id;
        return true;
    }

    // Открытия/закрытия/окна — только из потока-насоса, session не потокобезопасна.
    void processCommands() {
        std::deque<std::shared_ptr<OpenCmd>> opensNow;
        std::deque<int32_t> resetsNow;
        std::vector<int32_t> resumes;
        std::vector<std::pair<int32_t, size_t>> consumes;
        {
            std::lock_guard<std::mutex> g(mu);
            opensNow.swap(opens);
            resetsNow.swap(resets);
            for (auto& kv : streams) {
                Stream& st = *kv.second;
                if (st.consumed) {
                    consumes.push_back({kv.first, st.consumed});
                    st.consumed = 0;
                }
                if (st.need_resume) {
                    st.need_resume = false;
                    resumes.push_back(kv.first);
                }
            }
        }
        for (int32_t id : resumes) nghttp2_session_resume_data(session, id);
        for (const auto& c : consumes) nghttp2_session_consume_stream(session, c.first, c.second);
        for (int32_t id : resetsNow) {
            bool wasOpen = false;
            {
                std::lock_guard<std::mutex> g(mu);
                auto it = streams.find(id);
                if (it != streams.end()) {
                    wasOpen = !it->second->in_eof && !it->second->failed;
                    streams.erase(it);
                }
            }
            if (wasOpen) nghttp2_submit_rst_stream(session, NGHTTP2_FLAG_NONE, id, NGHTTP2_CANCEL);
        }
        for (auto& cmd : opensNow) {
            bool ok = submitOpen(cmd);
            std::lock_guard<std::mutex> g(mu);
            cmd->failed = !ok;
            cmd->done = true;
        }
        cv.notify_all();
    }

    void finish() {
        {
            std::lock_guard<std::mutex> g(mu);
            alive = false;
            if (!failed) {
                failed = true;
                if (err.empty()) err = stopping ? "соединение закрыто" : "соединение потеряно";
            }
            for (auto& kv : streams) {
                kv.second->failed = true;
                kv.second->in_eof = true;
                kv.second->out_eof = true;
            }
            for (auto& cmd : opens) {
                cmd->failed = true;
                cmd->done = true;
            }
            opens.clear();
        }
        cv.notify_all();
        if (session) {
            nghttp2_session_del(session);
            session = nullptr;
        }
        if (pipe) {
            pipe->close();
            delete pipe;
            pipe = nullptr;
        }
        cv.notify_all();
    }

    void worker() {
        pipe = dial ? dial() : nullptr;
        if (!pipe) {
            setFail("не удалось открыть соединение");
            finish();
            return;
        }
        nghttp2_session_callbacks* cb = nullptr;
        if (nghttp2_session_callbacks_new(&cb) != 0) {
            setFail("nghttp2: callbacks");
            finish();
            return;
        }
        nghttp2_session_callbacks_set_on_header_callback(
            cb, +[](nghttp2_session*, const nghttp2_frame* f, const uint8_t* name, size_t nlen,
                    const uint8_t* value, size_t vlen, uint8_t, void* ud) -> int {
                if (f->hd.type != NGHTTP2_HEADERS) return 0;
                return static_cast<Core*>(ud)->onHeader(f->hd.stream_id, name, nlen, value, vlen);
            });
        nghttp2_session_callbacks_set_on_data_chunk_recv_callback(
            cb, +[](nghttp2_session*, uint8_t, int32_t id, const uint8_t* data, size_t len, void* ud) -> int {
                return static_cast<Core*>(ud)->onData(id, data, len);
            });
        nghttp2_session_callbacks_set_on_frame_recv_callback(
            cb, +[](nghttp2_session*, const nghttp2_frame* f, void* ud) -> int {
                return static_cast<Core*>(ud)->onFrame(f->hd.stream_id, f->hd.type, f->hd.flags);
            });
        nghttp2_session_callbacks_set_on_stream_close_callback(
            cb, +[](nghttp2_session*, int32_t id, uint32_t error_code, void* ud) -> int {
                return static_cast<Core*>(ud)->onStreamClose(id, error_code);
            });
        if (nghttp2_session_client_new(&session, cb, this) != 0) {
            nghttp2_session_callbacks_del(cb);
            setFail("nghttp2: session");
            finish();
            return;
        }
        nghttp2_session_callbacks_del(cb);
        nghttp2_settings_entry iv[] = {{NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, (uint32_t)kStreamWindow},
                                       {NGHTTP2_SETTINGS_MAX_FRAME_SIZE, 1u << 20}};
        nghttp2_submit_settings(session, NGHTTP2_FLAG_NONE, iv, 2);
        nghttp2_session_set_local_window_size(session, NGHTTP2_FLAG_NONE, 0, kConnWindow);
        if (!sendAll()) {
            setFail("не удалось отправить preface");
            finish();
            return;
        }
        {
            std::lock_guard<std::mutex> g(mu);
            ready = true;
            alive = true;
        }
        cv.notify_all();

        std::vector<uint8_t> buf(16384);
        while (true) {
            {
                std::lock_guard<std::mutex> g(mu);
                if (stopping || goaway) break;
            }
            processCommands();
            if (!sendAll()) break;
            int waitMs = 4;
            size_t buffered = 0;
            {
                std::lock_guard<std::mutex> g(mu);
                if (streams.empty()) waitMs = 15;
                for (auto& kv : streams) buffered += kv.second->in.size();
            }
            if (buffered > kMaxBuffered) {
                // Никто не читает — не раздуваем очередь, ждём освобождения.
                std::unique_lock<std::mutex> lk(mu);
                cv.wait_for(lk, std::chrono::milliseconds(5));
            } else {
                int n = pipe->read_some(buf.data(), (int)buf.size(), waitMs);
                if (n < 0) break;
                if (n > 0) {
                    nghttp2_ssize rv = nghttp2_session_mem_recv2(session, buf.data(), (size_t)n);
                    if (rv < 0) break;
                }
            }
            if (!sendAll()) break;
            cv.notify_all();
        }
        // Штатное закрытие: сначала GOAWAY, потом close_notify в ClientPipe.
        // Так сервер (и наблюдатель на проводе) видит обычное завершение
        // HTTP/2-сессии, а не молчаливый обрыв, после которого сервер отвечает
        // RST. При аварии (n < 0, ошибка nghttp2) GOAWAY писать уже не в кого.
        if (session) {
            nghttp2_submit_goaway(session, NGHTTP2_FLAG_NONE,
                                  nghttp2_session_get_last_proc_stream_id(session), NGHTTP2_NO_ERROR,
                                  nullptr, 0);
            sendAll();
        }
        finish();
    }
};

H2Mux::H2Mux() : core_(new Core()) {}
H2Mux::~H2Mux() { close(); }

bool H2Mux::open(const DialFn& dial, const std::string& authority, const std::string& path,
                 const std::string& content_type) {
    if (!core_) return false;
    Core& c = *core_;
    {
        std::lock_guard<std::mutex> g(c.mu);
        if (c.th.joinable()) return false;
        c.dial = dial;
        c.authority = authority;
        c.path = path;
        c.content_type = content_type;
        c.ready = false;
        c.alive = false;
        c.failed = false;
        c.stopping = false;
        c.goaway = false;
        c.err.clear();
    }
    c.th = std::thread([&c] { c.worker(); });
    std::unique_lock<std::mutex> lk(c.mu);
    c.cv.wait_for(lk, std::chrono::seconds(10), [&c] { return c.ready || c.failed; });
    return c.ready && !c.failed;
}

int32_t H2Mux::openStream() {
    if (!core_) return -1;
    std::string path, ctype;
    {
        std::lock_guard<std::mutex> g(core_->mu);
        path = core_->path;
        ctype = core_->content_type;
    }
    return openStream(path, ctype);
}

int32_t H2Mux::openStream(const std::string& path, const std::string& content_type) {
    if (!core_) return -1;
    Core& c = *core_;
    auto cmd = std::make_shared<Core::OpenCmd>();
    cmd->path = path;
    cmd->ctype = content_type;
    {
        std::lock_guard<std::mutex> g(c.mu);
        if (!c.alive || !c.ready || c.stopping) return -1;
        c.opens.push_back(cmd);
    }
    c.cv.notify_all();
    std::unique_lock<std::mutex> lk(c.mu);
    c.cv.wait_for(lk, std::chrono::seconds(5), [&cmd] { return cmd->done; });
    if (!cmd->done || cmd->failed) return -1;
    return cmd->id;
}

bool H2Mux::writeStream(int32_t id, const uint8_t* data, size_t n) {
    if (!core_) return false;
    Core& c = *core_;
    std::lock_guard<std::mutex> g(c.mu);
    if (!c.alive) return false;
    auto it = c.streams.find(id);
    if (it == c.streams.end() || it->second->failed) return false;
    it->second->out.append(data, n);
    it->second->need_resume = true;
    c.cv.notify_all();
    return true;
}

int H2Mux::readStream(int32_t id, uint8_t* buf, int cap, int timeout_ms) {
    if (!core_ || cap < 1) return -1;
    Core& c = *core_;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms > 0 ? timeout_ms : 0);
    std::unique_lock<std::mutex> lk(c.mu);
    while (true) {
        auto it = c.streams.find(id);
        if (it == c.streams.end()) return -1;
        Core::Stream& st = *it->second;
        size_t n = st.in.read(buf, (size_t)cap);
        if (n > 0) {
            st.consumed += n;
            return (int)n;
        }
        if (st.failed) return -1;
        if (st.in_eof) return 0;
        if (!c.alive) return -1;
        if (timeout_ms <= 0) return -2;
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return -2;
        auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        c.cv.wait_for(lk, left < std::chrono::milliseconds(5) ? left : std::chrono::milliseconds(5));
    }
}

void H2Mux::closeStream(int32_t id) {
    if (!core_ || id < 0) return;
    Core& c = *core_;
    {
        std::lock_guard<std::mutex> g(c.mu);
        c.resets.push_back(id);
    }
    c.cv.notify_all();
}

void H2Mux::close() {
    if (!core_) return;
    Core& c = *core_;
    {
        std::lock_guard<std::mutex> g(c.mu);
        c.alive = false;
        c.stopping = true;
    }
    c.cv.notify_all();
    if (c.th.joinable()) c.th.join();
    {
        std::lock_guard<std::mutex> g(c.mu);
        for (auto& kv : c.streams) {
            kv.second->failed = true;
            kv.second->in_eof = true;
        }
        c.streams.clear();
        c.opens.clear();
    }
    c.cv.notify_all();
}

bool H2Mux::alive() const {
    if (!core_) return false;
    std::lock_guard<std::mutex> g(core_->mu);
    return core_->alive && core_->ready && !core_->failed && !core_->stopping;
}

int H2Mux::status(int32_t id) const {
    if (!core_) return 0;
    std::lock_guard<std::mutex> g(core_->mu);
    auto it = core_->streams.find(id);
    return it == core_->streams.end() ? 0 : it->second->status;
}

std::string H2Mux::lastError() const {
    if (!core_) return {};
    std::lock_guard<std::mutex> g(core_->mu);
    return core_->err;
}

size_t H2Mux::streamCount() const {
    if (!core_) return 0;
    std::lock_guard<std::mutex> g(core_->mu);
    return core_->streams.size();
}

}  // namespace mpx
