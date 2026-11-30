#include "proxy_h2.hpp"

#include "app.hpp"
#include "chains.hpp"
#include "cover.hpp"
#include "filters.hpp"
#include "http_server.hpp"
#include "logging.hpp"
#include "net.hpp"
#include "profiles.hpp"
#include "sessions.hpp"
#include "sysinfo.hpp"
#include "tls_shaper.hpp"
#include "util.hpp"

#include <nghttp2/nghttp2.h>
#include <openssl/ssl.h>

#include <QMutexLocker>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <deque>
#include <memory>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace mpx {
namespace {

// HTTP/2-сервер цепочек. Это горячий путь: буферы, очереди и таблицы потоков
// оставлены на std, потому что байты уходят прямо в nghttp2/OpenSSL и не
// должны копироваться или аллоцироваться Qt-объектами на каждый кадр.
// Qt живёт в HTTP-слое (admin_api, portal, update), см. docs/РАЗРАБОТКА.md.

struct HopLink {
    SslPipe pipe;
    H2Post* post = nullptr;
    bool ok = false;
    ~HopLink() { delete post; }
};

struct H2Stream {
    std::map<std::string, std::string> hdrs;
    Bytes in;
    std::deque<uint8_t> out;
    bool proxy = false;
    bool end_out = false;
    int up = -1;
    std::array<uint8_t, 16> chain{};
    Bytes session;
    bool exit = false;
    bool blocked = false;
    Bytes down_acc;
    std::unique_ptr<HopLink> link;
    // Ответ маскировочного сервиса (redirect) читается потоково.
    std::unique_ptr<UpstreamStream> upstream;
    bool up_head_sent = false;
    // UDP через цепочку: один H2-поток = один target (host:port).
    // Сокет неблокирующий: отправляем на kData, читаем recvfrom в poll-цикле
    // serve_h2; каждая принятая датаграмма — отдельный кадр kData.
    bool udp = false;
    int udp_fd = -1;
    sockaddr_storage udp_addr{};
    socklen_t udp_addrlen = 0;
    std::chrono::steady_clock::time_point udp_last{};
    uint64_t udp_pkts = 0;
    uint64_t udp_bytes = 0;
    // Профиль маскировки цепочки этого потока: от него зависит вид TLS-записей.
    std::string profile;
};

struct H2Conn;

nghttp2_ssize h2_pull(nghttp2_session*, int32_t stream_id, uint8_t* buf, size_t len, uint32_t* flags, nghttp2_data_source* src, void*);

// Клиенту объявляем 256 потоков (SETTINGS_MAX_CONCURRENT_STREAMS), 512 —
// страховка от невоспитанного клиента. Соединение при превышении не рвём:
// лишний поток получает RST_STREAM(REFUSED_STREAM) и клиент повторит позже.
constexpr size_t kMaxStreamsPerConn = 512;
constexpr uint32_t kMaxConcurrentStreams = 256;

// UDP в цепочке (будущий TUN-режим: DNS, QUIC, игры). Один H2-поток — один
// target host:port, сколько датаграмм, столько кадров kData. Поток живёт, пока
// по нему есть датаграммы; молчание дольше kUdpIdleSecs закрывает его.
constexpr int kUdpIdleSecs = 45;
constexpr size_t kMaxUdpPayload = 1400;      // больше — не шлём и не принимаем
constexpr uint64_t kMaxUdpBytes = 4u << 20;  // бюджет потока, оба направления
constexpr uint64_t kMaxUdpPackets = 10000;

struct H2Conn {
    SSL* ssl = nullptr;
    int fd = -1;
    std::string peer;
    std::set<std::string> slots_seen;
    nghttp2_session* session = nullptr;
    std::map<int32_t, H2Stream> streams;
    std::set<int32_t> refused;
    // Для шейпера: последний профиль цепочки на соединении и поток, куда
    // недавно писали данные (в него же добавляется добивка kPad).
    std::string last_profile;
    int32_t last_out_sid = -1;
};

H2Stream* stream_find(H2Conn* c, int32_t sid) {
    auto it = c->streams.find(sid);
    return it == c->streams.end() ? nullptr : &it->second;
}

H2Stream* stream_create(H2Conn* c, int32_t sid) {
    auto it = c->streams.find(sid);
    if (it != c->streams.end()) return &it->second;
    if (c->streams.size() >= kMaxStreamsPerConn) return nullptr;
    return &c->streams[sid];
}

// Мягкий отказ: поток не заводим, клиент получает REFUSED_STREAM.
void stream_refuse(H2Conn* c, int32_t sid) {
    if (!c->refused.insert(sid).second) return;
    nghttp2_submit_rst_stream(c->session, NGHTTP2_FLAG_NONE, sid, NGHTTP2_REFUSED_STREAM);
}

// Ответ принимаем только от того адреса, на который слали: UDP-сокет не
// connect-нут, иначе он принял бы датаграммы от любого источника.
bool same_udp_addr(const sockaddr_storage& a, socklen_t alen, const sockaddr* b, socklen_t blen) {
    if (!b || alen < sizeof(sa_family_t) || blen < sizeof(sa_family_t)) return false;
    if (a.ss_family != b->sa_family) return false;
    if (a.ss_family == AF_INET) {
        if (alen < sizeof(sockaddr_in) || blen < sizeof(sockaddr_in)) return false;
        const auto* x = reinterpret_cast<const sockaddr_in*>(&a);
        const auto* y = reinterpret_cast<const sockaddr_in*>(b);
        return x->sin_port == y->sin_port &&
               std::memcmp(&x->sin_addr, &y->sin_addr, sizeof(x->sin_addr)) == 0;
    }
    if (a.ss_family == AF_INET6) {
        if (alen < sizeof(sockaddr_in6) || blen < sizeof(sockaddr_in6)) return false;
        const auto* x = reinterpret_cast<const sockaddr_in6*>(&a);
        const auto* y = reinterpret_cast<const sockaddr_in6*>(b);
        return x->sin6_port == y->sin6_port && x->sin6_scope_id == y->sin6_scope_id &&
               std::memcmp(&x->sin6_addr, &y->sin6_addr, sizeof(x->sin6_addr)) == 0;
    }
    return false;
}

// Закрыть UDP-сокет потока; при необходимости завершить H2-поток (end_out).
void close_udp_stream(H2Conn* c, int32_t sid, H2Stream& s) {
    if (s.udp_fd >= 0) {
        ::close(s.udp_fd);
        s.udp_fd = -1;
    }
    if (!s.end_out) {
        s.end_out = true;
        nghttp2_session_resume_data(c->session, sid);
    }
}

// Ошибка UDP-потока: клиенту уходит kError в том же потоке, затем EOF.
void fail_udp_stream(H2Conn* c, int32_t sid, H2Stream& s, const char* msg) {
    if (!s.end_out) {
        Frame ef;
        ef.type = kError;
        ef.chain = s.chain;
        std::string js = std::string("{\"error\":\"") + msg + "\"}";
        ef.payload.assign(js.begin(), js.end());
        Bytes enc;
        append_frame(enc, ef);
        s.out.insert(s.out.end(), enc.begin(), enc.end());
    }
    G->log_debug(std::string("UDP-поток закрыт: ") + msg + ", " + req_ip);
    close_udp_stream(c, sid, s);
}

void touch_slot(H2Conn* c, const std::string& slot) {
    if (!c || slot.empty()) return;
    bool first = c->slots_seen.insert(slot).second;
    std::string ip;
    {
        QMutexLocker g(&G->mu);
        auto& live = G->slots_live[slot];
        if (!c->peer.empty() && c->peer != "0.0.0.0") live.ip = c->peer;
        live.ever = true;
        live.last_unix = (int64_t)std::time(nullptr);
        if (first) live.conns++;
        ip = live.ip;
    }
    queue_geo(ip);
}

void release_conn(H2Conn* c) {
    if (!c) return;
    QMutexLocker g(&G->mu);
    int64_t now = (int64_t)std::time(nullptr);
    for (const auto& slot : c->slots_seen) {
        auto it = G->slots_live.find(slot);
        if (it == G->slots_live.end()) continue;
        if (it->second.conns > 0) it->second.conns--;
        it->second.last_unix = now;
    }
}

nghttp2_ssize h2_pull(nghttp2_session* session, int32_t stream_id, uint8_t* buf, size_t len, uint32_t* flags, nghttp2_data_source*, void* ud) {
    auto* c = static_cast<H2Conn*>(ud);
    auto it = c->streams.find(stream_id);
    if (it == c->streams.end()) return 0;
    auto& s = it->second;
    if (s.out.empty()) {
        if (s.end_out) { *flags |= NGHTTP2_DATA_FLAG_EOF; return 0; }
        return NGHTTP2_ERR_DEFERRED;
    }
    size_t n = std::min(len, s.out.size());
    for (size_t i = 0; i < n; i++) { buf[i] = s.out.front(); s.out.pop_front(); }
    return (nghttp2_ssize)n;
}

bool bad_target(const std::string& host) {
    in_addr a{};
    if (inet_pton(AF_INET, host.c_str(), &a) != 1) return false;
    uint32_t v = ntohl(a.s_addr);
    if ((v >> 24) == 127 || (v >> 24) == 10 || (v >> 16) == 0xC0A8 || (v & 0xFFF00000) == 0xAC100000) return true;
    return false;
}

// Дочитать порцию от следующего узла и отдать её в H2-поток клиента.
// H2Post::write() сам читает сокет (pump с таймаутом), поэтому быстрый ответ
// может оказаться уже в его буфере, а poll по сокету уже молчит. Вызываем
// эту функцию не только по poll, но и сразу после пересылки кадра в релее,
// иначе быстрый UDP-ответ (DNS/QUIC) застревает у промежуточного узла.
void pump_link(H2Conn* c, int32_t sid) {
    H2Stream* sp = stream_find(c, sid);
    if (!sp || !sp->link || !sp->link->post) return;
    auto& s = *sp;
    // Читаем крупными порциями: из нескольких кадров следующего узла сразу
    // набирается TLS-запись 12–16 КиБ, и добивать её не приходится.
    uint8_t buf[16384];
    for (;;) {
        int r = s.link->post->read_some(buf, sizeof(buf), 0);
        if (r < 0) {
            s.link->ok = false;
            return;
        }
        if (r == 0) return;
        s.out.insert(s.out.end(), buf, buf + r);
        s.down_acc.insert(s.down_acc.end(), buf, buf + r);
        c->last_out_sid = sid;
        Frame fr;
        while (take_frame(s.down_acc, fr)) {
            if (fr.type != kData) continue;
            std::string cid = hex_encode(fr.chain.data(), 16);
            Bytes sess;
            {
                QMutexLocker g(&G->mu);
                auto it = G->chains.find(cid);
                if (it == G->chains.end() || it->second.session.size() != 32) continue;
                sess = it->second.session;
            }
            uint8_t key[32];
            std::memcpy(key, sess.data(), 32);
            Bytes plain = open_aead(key, fr.chain.data(), 16, fr.payload.data(), fr.payload.size());
            if (!plain.empty()) note_traffic(cid, 0, plain.size());
        }
        nghttp2_session_resume_data(c->session, sid);
        if (r < (int)sizeof(buf)) return;
    }
}

bool open_link(H2Stream& s, App::Chain& ch) {
    if (s.link && s.link->ok) return true;
    s.link.reset();
    while (!ch.rest.empty()) {
        App::Chain::HopAddr& hop = ch.rest[0];
        std::string mode = hop.skip_mode.empty() ? ch.skip_mode : hop.skip_mode;
        bool may_skip = mode == "on" || mode == "auto";
        int max_n = hop.max_n < 0 ? 0 : hop.max_n;
        int max_m = hop.max_m < 0 ? 0 : hop.max_m;
        s.link = std::make_unique<HopLink>();
        std::string port = hop.port.empty() ? G->peer_port : hop.port;
        std::string addr = hop.ip.empty() ? hop.domain : hop.ip;
        if (!s.link->pipe.connect_to(addr, port, hop.domain)) {
            s.link.reset();
            bool more = ch.rest.size() > 1;
            bool room = hop.skipped < max_m && hop.skip_run < max_n;
            if (may_skip && more && room) {
                hop.skipped++;
                hop.skip_run++;
                ch.skipped = hop.skipped;
                ch.skip_run = hop.skip_run;
                ch.degraded = true;
                G->add_log("warning", "Звено пропущено (обход): " + hop.domain + ", профиль " + ch.profile);
                ch.rest.erase(ch.rest.begin());
                ch.next = ch.rest[0].domain;
                continue;
            }
            if (may_skip && G->store.get("allow_exit", "1") != "0" && hop.skipped < max_m) {
                ch.skipped++;
                ch.degraded = true;
                ch.exit = true;
                ch.next.clear();
                ch.rest.clear();
                G->add_log("warning", "Выход вместо звена: " + hop.domain + ", профиль " + ch.profile);
                remember_chain(ch);
                return false;
            }
            G->add_log("warning", "Звено недоступно: " + hop.domain + " (" + addr + ":" + port + ")");
            return false;
        }
        s.link->post = new H2Post(&s.link->pipe);
        // Канал к следующему узлу живёт долго: копим открытый текст до
        // записи 12–16 КиБ (у «сайта» — 1–4 КиБ), а не шлём по кадру 8 КБ.
        s.link->pipe.set_relay(true);
        s.link->pipe.set_mode(ch.profile == "http2_site" ? TlsShaper::kSite : TlsShaper::kLarge);
        if (!s.link->post->open(hop.domain, camouflage_path(ch.profile), camouflage_type(ch.profile))) {
            s.link.reset();
            G->add_log("warning", "Звено отказало в HTTP/2: " + hop.domain + ", профиль " + ch.profile);
            return false;
        }
        s.link->ok = true;
        ch.next = hop.domain;
        ch.skip_run = 0;
        remember_chain(ch);
        G->log_debug("Звено открыто: " + hop.domain + " (" + addr + ":" + port + "), профиль " + ch.profile);
        return true;
    }
    return false;
}

// Объявление цепочки: проверка auth-билета, профиль, память цепочки, ack.
// Отдельная функция, чтобы обработчик кадров читался как диспетчер.
void handle_announce(H2Conn* c, int32_t sid, const Frame& f) {
    auto& s = c->streams[sid];
            bool ok = false;
            J an = J::parse(std::string(f.payload.begin(), f.payload.end()), &ok);
            std::string err = "bad announce";
            J ack = jobj({});
            int64_t client_v = 1;
            if (ok) {
                const J* hops = an.get("hops");
                int idx = (int)an.num("hop_index");
                if (hops && idx >= 0 && idx < (int)hops->a.size()) {
                    const J& hop = hops->a[idx];
                    std::string auth = hop.str("auth");
                    auto dot = auth.find('.');
                    std::string pub = dot == std::string::npos ? "" : auth.substr(0, dot);
                    std::string b64 = dot == std::string::npos ? auth : auth.substr(dot + 1);
                    SlotRow slot = G->store.slot_by_public(pub);
                    std::string slot_name;
                    uint8_t sec[32] = {};
                    if (slot.secret.size() == 32) {
                        std::memcpy(sec, slot.secret.data(), 32);
                        if (open_auth(sec, f.chain, b64, slot_name)) {
                            std::string cid = hex_encode(f.chain.data(), 16);
                            std::string prev = an.str("prev_chain");
                            touch_slot(c, pub);
                            bool last = idx == (int)hops->a.size() - 1;
                            App::Chain ch;
                            ch.id = f.chain;
                            ch.slot = pub;
                            // v2: клиент может попросить конкретный профиль, но
                            // только если он разрешён в настройках узла.
                            std::string want_profile = an.str("profile");
                            if (!want_profile.empty() && profile_allowed(want_profile)) ch.profile = want_profile;
                            else ch.profile = pick_profile();
                            client_v = an.num("v", 1);
                            s.profile = ch.profile;
                            c->last_profile = ch.profile;
                            const J* skip = an.get("skip");
                            if (skip) {
                                ch.skip_mode = skip->str("mode", "auto");
                                ch.max_n = (int)skip->num("max_skip_n", 1);
                                ch.max_m = (int)skip->num("max_skip_m", 2);
                            }
                            if (ch.max_n < 0) ch.max_n = 0;
                            if (ch.max_m < 0) ch.max_m = 0;
                            for (int i = idx + 1; i < (int)hops->a.size(); i++) {
                                App::Chain::HopAddr h;
                                h.domain = hops->a[i].str("domain");
                                h.port = hops->a[i].str("port");
                                h.ip = hops->a[i].str("ip");
                                if (h.port.empty()) h.port = G->peer_port;
                                const J* hopSkip = hops->a[i].get("skip");
                                if (hopSkip) {
                                    h.skip_mode = hopSkip->str("mode", ch.skip_mode);
                                    h.max_n = (int)hopSkip->num("max_skip_n", ch.max_n);
                                    h.max_m = (int)hopSkip->num("max_skip_m", ch.max_m);
                                } else {
                                    h.skip_mode = ch.skip_mode;
                                    h.max_n = ch.max_n;
                                    h.max_m = ch.max_m;
                                }
                                if (h.max_n < 0) h.max_n = 0;
                                if (h.max_m < 0) h.max_m = 0;
                                ch.rest.push_back(h);
                            }
                            if (!ch.rest.empty()) ch.next = ch.rest[0].domain;
                            ch.exit = last;
                            Bytes sess;
                            if (last) {
                                if (G->store.get("allow_exit", "1") == "0") err = "exit disabled";
                                else {
                                    {
                                        QMutexLocker g(&G->mu);
                                        auto it = G->chains.find(cid);
                                        if (it != G->chains.end() && it->second.session.size() == 32) sess = it->second.session;
                                    }
                                    if (sess.size() != 32) sess = random_bytes(32);
                                    ch.session = sess;
                                    err.clear();
                                }
                            } else if (G->store.get("allow_relay", "1") == "0") {
                                err = "relay disabled";
                            } else {
                                J fwd = an;
                                for (auto& kv : fwd.o)
                                    if (kv.first == "hop_index") kv.second = jnum(idx + 1);
                                Frame nf;
                                nf.type = kAnnounce;
                                nf.chain = f.chain;
                                std::string js = fwd.dump();
                                nf.payload.assign(js.begin(), js.end());
                                Bytes req;
                                append_frame(req, nf);
                                pad_for_profile(req, f.chain, ch.profile);
                                Bytes resp;
                                std::string next_port = hops->a[idx + 1].str("port");
                                std::string next_ip = hops->a[idx + 1].str("ip");
                                std::string next_addr = next_ip.empty() ? ch.next : next_ip;
                                if (!dial_hop(next_addr, ch.next, next_port, camouflage_path(ch.profile), camouflage_type(ch.profile), req, resp)) {
                                    err = "hop unavailable:" + ch.next;
                                } else {
                                    Frame af;
                                    if (take_frame(resp, af)) {
                                        bool aok = false;
                                        J got = J::parse(std::string(af.payload.begin(), af.payload.end()), &aok);
                                        if (!got.str("error").empty()) err = got.str("error");
                                        else {
                                        Bytes raw = hex_decode(got.str("session_raw"));
                                        if (raw.size() == 32) ch.session = raw;
                                        ack = got;
                                        if (ch.degraded) {
                                            bool found = false;
                                            for (auto& kv : ack.o)
                                                if (kv.first == "degraded") { kv.second = jbool(true); found = true; }
                                            if (!found) ack.o.push_back({"degraded", jbool(true)});
                                        }
                                        if (idx == 0 && ch.session.size() == 32) {
                                            for (auto& kv : ack.o) {
                                                if (kv.first == "session") kv.second = jstr(wrap_session(sec, f.chain, ch.session));
                                                if (kv.first == "session_raw") kv.second = jstr("");
                                            }
                                        }
                                        err.clear();
                                        }
                                    }
                                }
                            }
                            if (err.empty()) {
                                if (last) {
                                    ack = jobj({{"chain_id", jstr(cid)},
                                                {"session", jstr(wrap_session(sec, f.chain, sess))},
                                                {"session_raw", jstr(hex_encode(sess.data(), 32))},
                                                {"degraded", jbool(ch.degraded)},
                                                {"profiles", jobj({{G->store.get("server_id"), jstr(ch.profile)}})}});
                                }
                                {
                                    QMutexLocker g(&G->mu);
                                    ch.generation = ++G->slots_live[pub].generation;
                                }
                                remember_chain(ch);
                            }
                            if (err.empty()) {
                                size_t total = hops ? hops->a.size() : 0;
                                size_t left = total > (size_t)idx ? total - (size_t)idx : 0;
                                G->log_info("Цепочка объявлена: профиль " + ch.profile + ", звеньев " +
                                            std::to_string(left) + ", версия клиента " + std::to_string(client_v) +
                                            (ch.degraded ? ", сокращена" : "") + ", " + req_ip);
                            }
                            if (err.empty()) {
                                // Новые поля ack: старые клиенты их просто не читают.
                                auto put = [&](const char* key, J v) {
                                    for (auto& kv : ack.o)
                                        if (kv.first == key) { kv.second = std::move(v); return; }
                                    ack.o.push_back({key, std::move(v)});
                                };
                                put("profile", jstr(ch.profile));
                                // Новое: узел умеет UDP через цепочку (kControl
                                // с proto=udp). Старые клиенты поле игнорируют.
                                put("udp", jnum(1));
                                if (client_v >= 2) {
                                    put("v", jnum(2));
                                    put("mux", jnum(1));
                                }
                            }
                        } else err = "auth failed";
                    } else err = "unknown slot";
                }
            }
            if (!err.empty()) {
                G->log_warn("Объявление отклонено: " + err + ", " + req_ip);
                ack = jobj({{"error", jstr(err)}});
            }
            Frame outf;
            outf.type = err.empty() ? kAnnounceAck : kError;
            outf.chain = f.chain;
            std::string js = ack.dump();
            outf.payload.assign(js.begin(), js.end());
            Bytes enc;
            append_frame(enc, outf);
            s.out.insert(s.out.end(), enc.begin(), enc.end());
            s.end_out = true;
            nghttp2_session_resume_data(c->session, sid);
}

// Один кадр цепочки: релей следующему узлу, выход в интернет, UDP, подсчёт
// трафика. Оставлен одним разбором: в нём много веток с общим состоянием
// потока, а разрезание на функции требует передавать полдесятка ссылок.
void handle_proxy_bytes(H2Conn* c, int32_t sid) {
    auto& s = c->streams[sid];
    Frame f;
    while (take_frame(s.in, f)) {
        if (f.type == kPad) continue;
        if (f.type == kAnnounce) {
            handle_announce(c, sid, f);
            continue;
        }
        if (f.type != kControl && f.type != kData) continue;
            std::string id = hex_encode(f.chain.data(), 16);
            App::Chain ch;
            bool known = false;
            {
                QMutexLocker g(&G->mu);
                auto it = G->chains.find(id);
                if (it != G->chains.end()) {
                    ch = it->second;
                    it->second.seen = std::chrono::steady_clock::now();
                    known = true;
                }
            }
            if (!known) {
                // Цепочки нет (истекла или её не объявляли на этом узле).
                // Раньше поток молча висел; теперь отдаём kError, чтобы
                // клиент v2 переобъявил цепочку и пересоздал пул потоков.
                Frame ef;
                ef.type = kError;
                ef.chain = f.chain;
                std::string js = "{\"error\":\"unknown chain\"}";
                ef.payload.assign(js.begin(), js.end());
                Bytes enc;
                append_frame(enc, ef);
                s.out.insert(s.out.end(), enc.begin(), enc.end());
                s.end_out = true;
                s.in.clear();
                nghttp2_session_resume_data(c->session, sid);
                break;
            }
            if (ch.session.size() != 32) continue;
            s.profile = ch.profile;
            c->last_profile = ch.profile;
            touch_slot(c, ch.slot);
            // Один слот может держать несколько живых цепочек: владелец вправе
            // подключить телефон и компьютер одним ключом. Старые цепочки
            // убирает общая чистка по 150 секундам без объявлений и данных.
            if (!ch.exit) {
                if (!s.blocked && f.type == kControl) {
                    uint8_t key[32];
                    std::memcpy(key, ch.session.data(), 32);
                    Bytes plain = open_aead(key, f.chain.data(), 16, f.payload.data(), f.payload.size());
                    bool jok = false;
                    J meta = J::parse(std::string(plain.begin(), plain.end()), &jok);
                    std::string host = jok ? host_of_target(meta.str("target")) : std::string();
                    if (!host.empty() && filter_hit(host, false)) {
                        s.blocked = true;
                        G->add_log("warning", "Заблокирован проходящий адрес " + host);
                    }
                }
                if (s.blocked) continue;
                if (!s.link || !s.link->ok) open_link(s, ch);
                if (!ch.exit && s.link && s.link->ok && s.link->post) {
                    Bytes enc;
                    append_frame(enc, f);
                    if (!s.link->post->write(enc.data(), enc.size())) {
                        s.link->ok = false;
                        G->add_log("error", "Сбой записи в следующее звено " + ch.next + " (профиль " + ch.profile + ")");
                    } else {
                        if (f.type == kData) {
                            uint8_t key[32];
                            std::memcpy(key, ch.session.data(), 32);
                            Bytes plain = open_aead(key, f.chain.data(), 16, f.payload.data(), f.payload.size());
                            if (!plain.empty()) note_traffic(id, plain.size(), 0);
                        }
                        // Быстрый ответ мог уже прочитаться в H2Post::write
                        // и ждать в его буфере, пока poll по сокету молчит.
                        pump_link(c, sid);
                    }
                    continue;
                }
                if (!ch.exit) continue;
            }
            uint8_t key[32];
            std::memcpy(key, ch.session.data(), 32);
            if (s.blocked) continue;
            if (f.type == kControl && s.up < 0 && !s.udp && ch.exit) {
                Bytes plain = open_aead(key, f.chain.data(), 16, f.payload.data(), f.payload.size());
                bool jok = false;
                J meta = J::parse(std::string(plain.begin(), plain.end()), &jok);
                if (!jok) continue;
                std::string target = meta.str("target");
                auto colon = target.rfind(':');
                if (colon == std::string::npos) continue;
                std::string host = target.substr(0, colon);
                std::string port = target.substr(colon + 1);
                // Поле proto новое: старые клиенты его не шлют, это TCP.
                bool udp = meta.str("proto", "tcp") == "udp";
                s.chain = f.chain;
                s.session = ch.session;
                if (bad_target(host)) {
                    G->add_log("warning", "Заблокирован локальный адрес " + host);
                    if (udp) fail_udp_stream(c, sid, s, "blocked target");
                    continue;
                }
                if (filter_hit(host, true)) {
                    s.blocked = true;
                    G->add_log("warning", "Заблокирован исходящий адрес " + host);
                    if (udp) fail_udp_stream(c, sid, s, "blocked target");
                    continue;
                }
                addrinfo hints{};
                hints.ai_socktype = udp ? SOCK_DGRAM : SOCK_STREAM;
                addrinfo* res = nullptr;
                if (getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0) {
                    G->log_debug("Не удалось разрешить имя " + host + ":" + port);
                    if (udp) fail_udp_stream(c, sid, s, "udp resolve");
                    continue;
                }
                bool resolved_blocked = false;
                std::string blocked_ip;
                {
                    App::NetFilter filt;
                    { QMutexLocker g(&G->mu); filt = G->exit_filter; }
                    for (addrinfo* p = res; p; p = p->ai_next) {
                        char buf[64] = {};
                        if (p->ai_family == AF_INET) inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(p->ai_addr)->sin_addr, buf, sizeof(buf));
                        else if (p->ai_family == AF_INET6) inet_ntop(AF_INET6, &reinterpret_cast<sockaddr_in6*>(p->ai_addr)->sin6_addr, buf, sizeof(buf));
                        if (buf[0] && addr_listed(buf, filt)) { resolved_blocked = true; blocked_ip = buf; break; }
                    }
                }
                if (resolved_blocked) {
                    { QMutexLocker g(&G->mu); G->exit_blocked++; }
                    s.blocked = true;
                    freeaddrinfo(res);
                    G->add_log("warning", "Заблокирован исходящий адрес " + host + " (" + blocked_ip + ")");
                    if (udp) fail_udp_stream(c, sid, s, "blocked target");
                    continue;
                }
                if (udp) {
                    // Неблокирующий SOCK_DGRAM; target запоминаем целиком.
                    // Отправка — sendto на каждый kData, приём — recvfrom в
                    // poll-цикле serve_h2. Для localhost-переадресации домена
                    // здесь же отсекаем адреса из bad_target.
                    int fd = -1;
                    bool any_bad = false;
                    for (addrinfo* p = res; p; p = p->ai_next) {
                        if (p->ai_family != AF_INET && p->ai_family != AF_INET6) continue;
                        if ((size_t)p->ai_addrlen > sizeof(s.udp_addr)) continue;
                        char ipbuf[64] = {};
                        if (p->ai_family == AF_INET)
                            inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(p->ai_addr)->sin_addr, ipbuf, sizeof(ipbuf));
                        else
                            inet_ntop(AF_INET6, &reinterpret_cast<sockaddr_in6*>(p->ai_addr)->sin6_addr, ipbuf, sizeof(ipbuf));
                        if (ipbuf[0] && bad_target(ipbuf)) { any_bad = true; continue; }
                        fd = ::socket(p->ai_family, SOCK_DGRAM, 0);
                        if (fd < 0) continue;
                        int fl = fcntl(fd, F_GETFL, 0);
                        if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
                        std::memset(&s.udp_addr, 0, sizeof(s.udp_addr));
                        std::memcpy(&s.udp_addr, p->ai_addr, p->ai_addrlen);
                        s.udp_addrlen = p->ai_addrlen;
                        break;
                    }
                    freeaddrinfo(res);
                    if (fd < 0) {
                        fail_udp_stream(c, sid, s, any_bad ? "blocked target" : "udp socket");
                        continue;
                    }
                    s.udp = true;
                    s.udp_fd = fd;
                    s.udp_last = std::chrono::steady_clock::now();
                    s.exit = true;
                    G->log_debug("UDP-поток открыт: " + target);
                    continue;
                }
                int fd = ::socket(res->ai_family, SOCK_STREAM, 0);
                if (fd >= 0 && ::connect(fd, res->ai_addr, res->ai_addrlen) == 0) s.up = fd;
                else {
                    if (fd >= 0) ::close(fd);
                    G->log_debug("Не удалось открыть соединение к " + host + ":" + port);
                }
                freeaddrinfo(res);
                s.exit = true;
            } else if (f.type == kData && s.up >= 0) {
                Bytes plain = open_aead(key, f.chain.data(), 16, f.payload.data(), f.payload.size());
                int sent = 0;
                while (sent < (int)plain.size()) {
                    int n = ::send(s.up, plain.data() + sent, plain.size() - sent, MSG_NOSIGNAL);
                    if (n <= 0) break;
                    sent += n;
                }
                if (sent > 0) note_traffic(id, (uint64_t)sent, 0);
            } else if (f.type == kData && s.udp_fd >= 0) {
                // Один кадр — ровно одна датаграмма. Пустые, битые и слишком
                // большие выбрасываем; бюджет потока ограничен.
                Bytes plain = open_aead(key, f.chain.data(), 16, f.payload.data(), f.payload.size());
                if (plain.empty() || plain.size() > kMaxUdpPayload) continue;
                if (s.udp_bytes + plain.size() > kMaxUdpBytes || s.udp_pkts + 1 > kMaxUdpPackets) {
                    fail_udp_stream(c, sid, s, "udp limit");
                    continue;
                }
                ssize_t sent = ::sendto(s.udp_fd, plain.data(), plain.size(), MSG_NOSIGNAL,
                                        reinterpret_cast<const sockaddr*>(&s.udp_addr), s.udp_addrlen);
                if (sent > 0) {
                    s.udp_last = std::chrono::steady_clock::now();
                    s.udp_pkts++;
                    s.udp_bytes += (uint64_t)sent;
                    note_traffic(id, (uint64_t)sent, 0);
                }
            }
    }
}

int h2_on_header(nghttp2_session*, const nghttp2_frame* frame, const uint8_t* name, size_t nlen, const uint8_t* value, size_t vlen, uint8_t, void* ud) {
    if (frame->hd.type != NGHTTP2_HEADERS || frame->headers.cat != NGHTTP2_HCAT_REQUEST) return 0;
    auto* c = static_cast<H2Conn*>(ud);
    if (c->refused.count(frame->hd.stream_id)) return 0;
    H2Stream* s = stream_create(c, frame->hd.stream_id);
    if (!s) {
        stream_refuse(c, frame->hd.stream_id);
        return 0;
    }
    s->hdrs[std::string((char*)name, nlen)] = std::string((char*)value, vlen);
    return 0;
}

// Отправить заголовки ответа и повесить источник данных на h2_pull.
void submit_headers(H2Conn* c, int32_t sid, HttpOut r, bool with_length) {
    if (!refresh_cookie.empty()) r.extra += cookie_header(refresh_cookie);
    std::vector<std::string> names, values;
    auto add = [&](const std::string& n, const std::string& v) { names.push_back(n); values.push_back(v); };
    add(":status", std::to_string(r.status));
    add("content-type", r.type);
    if (with_length) add("content-length", std::to_string(r.body.size()));
    std::istringstream extra(r.extra);
    std::string line;
    while (std::getline(extra, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string name = line.substr(0, colon);
        for (char& ch : name) ch = (char)std::tolower((unsigned char)ch);
        add(name, trim(line.substr(colon + 1)));
    }
    std::vector<nghttp2_nv> hdrs(names.size());
    for (size_t i = 0; i < names.size(); i++) {
        hdrs[i] = {(uint8_t*)names[i].data(), (uint8_t*)values[i].data(), names[i].size(), values[i].size(), NGHTTP2_NV_FLAG_NONE};
    }
    nghttp2_data_provider2 prd;
    prd.source.ptr = c;
    prd.read_callback = h2_pull;
    nghttp2_submit_response2(c->session, sid, hdrs.data(), hdrs.size(), &prd);
}

void submit_buffered(H2Conn* c, int32_t sid, HttpOut r) {
    auto it = c->streams.find(sid);
    if (it == c->streams.end()) return;
    it->second.out.assign(r.body.begin(), r.body.end());
    it->second.end_out = true;
    submit_headers(c, sid, std::move(r), true);
}

// Начать потоковый ответ маскировочного сервиса на обычный запрос.
// Заголовки отправим, когда сервис их пришлёт.
void start_redirect_stream(H2Conn* c, int32_t sid) {
    H2Stream* sp = stream_find(c, sid);
    if (!sp) return;
    auto& s = *sp;
    std::string method = s.hdrs[":method"];
    std::string path = s.hdrs[":path"];
    std::string authority = s.hdrs[":authority"];
    std::string headers;
    for (auto& kv : s.hdrs)
        if (!kv.first.empty() && kv.first[0] != ':') headers += kv.first + ": " + kv.second + "\n";
    std::string body(s.in.begin(), s.in.end());
    s.in.clear();
    auto up = std::make_unique<UpstreamStream>();
    if (!up->begin(method, path, headers, body, authority)) {
        G->log_warn("Маскировочный сервис недоступен: " + path + ", " + req_ip);
        HttpOut out;
        out.status = 502;
        out.type = "text/plain; charset=utf-8";
        out.body = "upstream unavailable";
        submit_buffered(c, sid, out);
        return;
    }
    s.upstream = std::move(up);
}

// Прочитать доступное от маскировочного сервиса и отдать в H2-поток.
void pump_redirect(H2Conn* c, int32_t sid) {
    H2Stream* sp = stream_find(c, sid);
    if (!sp || !sp->upstream) return;
    auto& s = *sp;
    auto& up = *s.upstream;
    std::vector<std::string> chunks;
    up.pump(0, chunks);
    if (up.failed && !up.head_done) {
        G->log_warn("Маскировочный сервис недоступен (h2-поток): " + req_ip);
        s.upstream.reset();
        HttpOut out;
        out.status = 502;
        out.type = "text/plain; charset=utf-8";
        out.body = "upstream unavailable";
        submit_buffered(c, sid, out);
        return;
    }
    if (up.head_done && !s.up_head_sent) {
        s.up_head_sent = true;
        HttpOut meta;
        meta.status = up.status;
        meta.type = up.type;
        meta.extra = up.extra;
        submit_headers(c, sid, std::move(meta), false);
    }
    bool wake = !chunks.empty();
    if (wake) c->last_out_sid = sid;
    for (auto& ch : chunks) s.out.insert(s.out.end(), ch.begin(), ch.end());
    if (up.failed) {
        // обрыв после заголовков — просто закрываем поток
        s.upstream.reset();
        s.end_out = true;
        wake = true;
    } else if (up.finished) {
        s.upstream.reset();
        s.end_out = true;
        wake = true;
    }
    if (wake) nghttp2_session_resume_data(c->session, sid);
}

int h2_on_frame(nghttp2_session*, const nghttp2_frame* frame, void* ud) {
    auto* c = static_cast<H2Conn*>(ud);
    if (c->refused.count(frame->hd.stream_id)) return 0;
    if (frame->hd.type == NGHTTP2_HEADERS && (frame->hd.flags & NGHTTP2_FLAG_END_HEADERS)) {
        H2Stream* sp = stream_create(c, frame->hd.stream_id);
        if (!sp) {
            stream_refuse(c, frame->hd.stream_id);
            return 0;
        }
        auto& s = *sp;
        std::string method = s.hdrs[":method"];
        std::string path = s.hdrs[":path"];
        auto qq = path.find('?');
        std::string path_only = qq == std::string::npos ? path : path.substr(0, qq);
        if (method == "POST" && is_proxy_path(path_only)) {
            s.proxy = true;
            std::string status = "200", type = "application/octet-stream";
            nghttp2_nv hdrs[2];
            const std::string ns = ":status", nt = "content-type";
            hdrs[0] = {(uint8_t*)ns.data(), (uint8_t*)status.data(), ns.size(), status.size(), NGHTTP2_NV_FLAG_NONE};
            hdrs[1] = {(uint8_t*)nt.data(), (uint8_t*)type.data(), nt.size(), type.size(), NGHTTP2_NV_FLAG_NONE};
            nghttp2_data_provider2 prd;
            prd.source.ptr = c;
            prd.read_callback = h2_pull;
            nghttp2_submit_response2(c->session, frame->hd.stream_id, hdrs, 2, &prd);
        }
    }
    if ((frame->hd.type == NGHTTP2_DATA || frame->hd.type == NGHTTP2_HEADERS) && (frame->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
        auto it = c->streams.find(frame->hd.stream_id);
        if (it == c->streams.end()) return 0;  // поток уже закрыт/отказан
        auto& s = it->second;
        if (s.end_out) return 0;  // ответ уже отдан (например, 413)
        if (!s.proxy) {
            std::string headers;
            for (auto& kv : s.hdrs) headers += kv.first + ": " + kv.second + "\n";
            std::string path = s.hdrs[":path"];
            auto qq = path.find('?');
            std::string path_only = qq == std::string::npos ? path : path.substr(0, qq);
            if (redirect_on() && !served_locally(path_only)) {
                start_redirect_stream(c, frame->hd.stream_id);
            } else {
                auto t0 = std::chrono::steady_clock::now();
                HttpOut out = handle_http(s.hdrs[":method"], path, headers, std::string(s.in.begin(), s.in.end()));
                long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                   std::chrono::steady_clock::now() - t0).count();
                G->log_access(s.hdrs[":method"], path, out.status, ms, "h2");
                submit_buffered(c, frame->hd.stream_id, out);
            }
        }
    }
    return 0;
}

int h2_on_data(nghttp2_session*, uint8_t, int32_t stream_id, const uint8_t* data, size_t len, void* ud) {
    auto* c = static_cast<H2Conn*>(ud);
    if (c->refused.count(stream_id)) return 0;
    H2Stream* s = stream_create(c, stream_id);
    if (!s) {
        stream_refuse(c, stream_id);
        return 0;
    }
    if (!s->proxy && s->in.size() + len > kMaxHttpBody) {
        s->in.clear();
        HttpOut out;
        out.status = 413;
        out.type = "text/plain; charset=utf-8";
        out.body = "payload too large";
        submit_buffered(c, stream_id, out);
        return 0;
    }
    s->in.insert(s->in.end(), data, data + len);
    if (s->proxy) handle_proxy_bytes(c, stream_id);
    return 0;
}

// Закрытие H2-потока: освобождаем сокет в интернет, релейный канал и
// потоковый ответ. Иначе долгое мультиплексное соединение течёт fd.
int h2_on_stream_close(nghttp2_session*, int32_t stream_id, uint32_t, void* ud) {
    auto* c = static_cast<H2Conn*>(ud);
    auto it = c->streams.find(stream_id);
    if (it != c->streams.end()) {
        if (it->second.up >= 0) { ::close(it->second.up); it->second.up = -1; }
        if (it->second.udp_fd >= 0) { ::close(it->second.udp_fd); it->second.udp_fd = -1; }
        it->second.link.reset();
        it->second.upstream.reset();
        c->streams.erase(it);
    }
    c->refused.erase(stream_id);
    return 0;
}

// Сколько держать неполную TLS-запись, ожидая продолжения: это добавляет не
// больше 10 мс к первому байту, зато записи успевают набрать 12–16 КиБ.
constexpr long long kTailHoldMs = 10;
// Для «видео» даём потоку добрать запись естественным темпом: на медленном
// канале 12–16 КиБ набираются за десятки миллисекунд, и без этого окна
// каждый хвост пришлось бы добивать kPad — лишний трафик на проводе.
constexpr long long kPadHoldMs = 40;

// Вид TLS-записей задаёт профиль маскировки цепочки: у «видео» и обычных
// профилей — крупные записи 12–16 КиБ, у «сайта» — 1–4 КиБ.
TlsShaper::Mode shape_mode_for(const std::string& profile) {
    return profile == "http2_site" ? TlsShaper::kSite : TlsShaper::kLarge;
}
bool shape_pads(const std::string& profile) { return profile == "video"; }

// У «видео» недобранный хвост добиваем кадром kPad до крупной записи: живой
// видеострим не отдаёт по 2 КБ. kPad получатель выбрасывает, формат MPX1
// не меняется.
bool pad_stream_tail(H2Conn* c, TlsShaper& sh, const std::string& profile) {
    if (profile != "video" || sh.pending() == 0) return false;
    if (sh.pending() >= sh.target()) return false;
    int32_t sid = c->last_out_sid;
    if (sid < 0) return false;
    auto it = c->streams.find(sid);
    if (it == c->streams.end()) return false;
    H2Stream& s = it->second;
    if (!s.proxy || s.end_out) return false;
    size_t need = sh.target() - sh.pending();
    // 9 байт — заголовок DATA HTTP/2, 26 — заголовок кадра MPX1.
    if (need <= 9 + 26 + 64) return false;
    size_t fill = need - 9 - 26;
    if (fill > 16384) fill = 16384;
    Frame pad;
    pad.type = kPad;
    pad.payload.assign(fill, 0);
    Bytes enc;
    append_frame(enc, pad);
    s.out.insert(s.out.end(), enc.begin(), enc.end());
    c->last_out_sid = sid;
    nghttp2_session_resume_data(c->session, sid);
    return true;
}
}  // namespace

void serve_h2(SSL* ssl, int fd) {
    H2Conn conn;
    conn.ssl = ssl;
    conn.fd = fd;
    conn.peer = req_ip;
    nghttp2_session_callbacks* cb = nullptr;
    nghttp2_session_callbacks_new(&cb);
    nghttp2_session_callbacks_set_on_header_callback(cb, h2_on_header);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cb, h2_on_frame);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cb, h2_on_data);
    nghttp2_session_callbacks_set_on_stream_close_callback(cb, h2_on_stream_close);
    nghttp2_session_server_new(&conn.session, cb, &conn);
    nghttp2_session_callbacks_del(cb);
    nghttp2_settings_entry iv[] = {{NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 16u << 20},
                                   {NGHTTP2_SETTINGS_MAX_FRAME_SIZE, 1u << 20},
                                   {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, kMaxConcurrentStreams}};
    nghttp2_submit_settings(conn.session, NGHTTP2_FLAG_NONE, iv, 3);
    TlsShaper shaper(ssl);
    // Отдать в nghttp2 всё, что он сериализовал, и записать полные записи.
    auto send_pending = [&]() -> bool {
        const uint8_t* data = nullptr;
        nghttp2_ssize n;
        while ((n = nghttp2_session_mem_send2(conn.session, &data)) > 0) shaper.feed(data, (size_t)n);
        return shaper.pump_full() >= 0;
    };
    // Дослать хвост: у «видео» сначала добить его kPad-кадром до полной записи.
    auto flush_shaped_tail = [&]() -> bool {
        if (!shaper.pending()) return true;
        for (int i = 0; i < 4 && pad_stream_tail(&conn, shaper, conn.last_profile); i++)
            if (!send_pending()) return false;
        return shaper.flush_tail() >= 0;
    };
    while (true) {
        shaper.set_mode(shape_mode_for(conn.last_profile));
        shaper.set_padding(shape_pads(conn.last_profile));
        if (!send_pending()) break;
        if (shaper.pending()) {
            // «Видео» на медленном канале: сначала даём добрать запись хотя бы
            // до половины, и только потом добиваем kPad, иначе каждый хвост
            // превращается в лишние килобайты на проводе.
            long long hold = kTailHoldMs;
            if (shaper.wants_padding() && shaper.pending() >= shaper.target() / 2) hold = kPadHoldMs;
            if (shaper.age_ms() >= hold && !flush_shaped_tail()) break;
        }
        std::vector<pollfd> fds;
        fds.reserve(1 + 3 * conn.streams.size());
        fds.push_back({fd, POLLIN, 0});
        std::vector<std::pair<size_t, int32_t>> ups;
        std::vector<std::pair<size_t, int32_t>> downs;
        std::vector<std::pair<size_t, int32_t>> redirects;
        std::vector<std::pair<size_t, int32_t>> udps;
        for (auto& kv : conn.streams) {
            auto& s = kv.second;
            if (s.up >= 0) {
                ups.push_back({fds.size(), kv.first});
                fds.push_back({s.up, POLLIN, 0});
            }
            if (s.udp && s.udp_fd >= 0) {
                udps.push_back({fds.size(), kv.first});
                fds.push_back({s.udp_fd, POLLIN, 0});
            }
            if (s.link && s.link->ok && s.link->pipe.fd >= 0) {
                downs.push_back({fds.size(), kv.first});
                fds.push_back({s.link->pipe.fd, POLLIN, 0});
            }
            if (s.upstream && s.upstream->fd >= 0) {
                redirects.push_back({fds.size(), kv.first});
                fds.push_back({s.upstream->fd, POLLIN, 0});
            }
        }
        // Ожидание: пока в шейпере остался хвост, просыпаемся к сроку
        // удержания (чтобы не задерживать первый байт); недописанную запись к
        // следующему узлу досылаем через пару миллисекунд.
        int poll_ms = 200;
        if (shaper.pending()) {
            long long hold = kTailHoldMs;
            if (shaper.wants_padding() && shaper.pending() >= shaper.target() / 2) hold = kPadHoldMs;
            long long left = hold - shaper.age_ms();
            if (left < 1) left = 1;
            if (left < poll_ms) poll_ms = (int)left;
        }
        for (auto& kv : conn.streams) {
            if (!kv.second.link || !kv.second.link->pipe.has_pending()) continue;
            if (kv.second.link->pipe.pending_age_ms() >= 6) kv.second.link->pipe.flush_pending(false);
            else if (poll_ms > 6) poll_ms = 6;
        }
        if (poll(fds.data(), fds.size(), poll_ms) < 0) break;
        if (fds[0].revents & POLLIN) {
            uint8_t buf[16384];
            int r = SSL_read(ssl, buf, sizeof(buf));
            if (r <= 0) break;
            if (nghttp2_session_mem_recv2(conn.session, buf, (size_t)r) < 0) break;
        }
        for (auto& up : ups) {
            if (!(fds[up.first].revents & (POLLIN | POLLERR | POLLHUP))) continue;
            // Поток мог закрыться внутри mem_recv2 — тогда сокет уже закрыт.
            H2Stream* sp = stream_find(&conn, up.second);
            if (!sp || sp->up < 0) continue;
            auto& s = *sp;
            // Крупная порция из интернета сразу даёт кадр под TLS-запись
            // 12–16 КиБ; размер записи задаёт шейпер, а не этот буфер.
            uint8_t buf[16384];
            int r = (int)::recv(s.up, buf, sizeof(buf), 0);
            if (r <= 0) {
                ::close(s.up);
                s.up = -1;
                s.end_out = true;
                nghttp2_session_resume_data(conn.session, up.second);
                continue;
            }
            if (s.session.size() != 32) continue;
            uint8_t key[32];
            std::memcpy(key, s.session.data(), 32);
            Bytes ct = seal(key, s.chain.data(), 16, buf, (size_t)r);
            Frame f;
            f.type = kData;
            f.chain = s.chain;
            f.payload = ct;
            Bytes enc;
            append_frame(enc, f);
            s.out.insert(s.out.end(), enc.begin(), enc.end());
            conn.last_out_sid = up.second;
            note_traffic(hex_encode(s.chain.data(), 16), 0, (uint64_t)r);
            nghttp2_session_resume_data(conn.session, up.second);
        }
        for (auto& ud : udps) {
            if (!(fds[ud.first].revents & (POLLIN | POLLERR | POLLHUP))) continue;
            H2Stream* sp = stream_find(&conn, ud.second);
            if (!sp || sp->udp_fd < 0) continue;
            auto& s = *sp;
            // MSG_TRUNC: узнаём настоящий размер датаграммы, даже если она не
            // влезла в буфер, и молча выбрасываем такую.
            uint8_t buf[2048];
            sockaddr_storage from{};
            socklen_t fromlen = sizeof(from);
            ssize_t r = ::recvfrom(s.udp_fd, buf, sizeof(buf), MSG_TRUNC,
                                   reinterpret_cast<sockaddr*>(&from), &fromlen);
            if (r < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
                // ICMP port unreachable и подобное: target не отвечает.
                fail_udp_stream(&conn, ud.second, s, "udp unreachable");
                continue;
            }
            if (r == 0 || (size_t)r > kMaxUdpPayload || (size_t)r > sizeof(buf)) continue;
            // Чужие датаграммы (не с адреса назначения) не пересылаем.
            if (!same_udp_addr(s.udp_addr, s.udp_addrlen, reinterpret_cast<sockaddr*>(&from), fromlen)) continue;
            if (s.udp_bytes + (uint64_t)r > kMaxUdpBytes || s.udp_pkts + 1 > kMaxUdpPackets) {
                fail_udp_stream(&conn, ud.second, s, "udp limit");
                continue;
            }
            if (s.session.size() != 32) continue;
            uint8_t key[32];
            std::memcpy(key, s.session.data(), 32);
            Bytes ct = seal(key, s.chain.data(), 16, buf, (size_t)r);
            Frame f;
            f.type = kData;
            f.chain = s.chain;
            f.payload = ct;
            Bytes enc;
            append_frame(enc, f);
            s.out.insert(s.out.end(), enc.begin(), enc.end());
            conn.last_out_sid = ud.second;
            s.udp_last = std::chrono::steady_clock::now();
            s.udp_pkts++;
            s.udp_bytes += (uint64_t)r;
            note_traffic(hex_encode(s.chain.data(), 16), 0, (uint64_t)r);
            nghttp2_session_resume_data(conn.session, ud.second);
        }
        for (auto& dn : downs) {
            if (!(fds[dn.first].revents & (POLLIN | POLLERR | POLLHUP))) continue;
            pump_link(&conn, dn.second);
        }
        for (auto& rd : redirects) {
            if (!(fds[rd.first].revents & (POLLIN | POLLERR | POLLHUP))) continue;
            pump_redirect(&conn, rd.second);
        }
        // Недописанные записи к следующему узлу не должны ждать следующего
        // события: досылаем, как только истекло время удержания.
        for (auto& kv : conn.streams)
            if (kv.second.link) kv.second.link->pipe.flush_pending(false);
        // UDP-поток без датаграмм дольше kUdpIdleSecs закрываем: и сокет, и
        // H2-поток. Проверяем каждый виток poll (таймаут 200 мс).
        auto udp_now = std::chrono::steady_clock::now();
        for (auto& kv : conn.streams) {
            auto& s = kv.second;
            if (s.udp && s.udp_fd >= 0 && udp_now - s.udp_last > std::chrono::seconds(kUdpIdleSecs))
                close_udp_stream(&conn, kv.first, s);
        }
        if (nghttp2_session_want_read(conn.session) == 0 && nghttp2_session_want_write(conn.session) == 0) break;
    }
    release_conn(&conn);
    for (auto& kv : conn.streams) {
        if (kv.second.up >= 0) ::close(kv.second.up);
        if (kv.second.udp_fd >= 0) ::close(kv.second.udp_fd);
        kv.second.link.reset();
        kv.second.upstream.reset();
    }
    nghttp2_session_del(conn.session);
}

}  // namespace mpx
