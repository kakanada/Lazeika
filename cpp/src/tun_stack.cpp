// Userspace-стек IPv4/TCP/UDP для TUN-режима Windows-клиента «Лазейки».
//
// Устройство и ограничения описаны в tun_stack.hpp. Здесь — реализация поверх
// lwIP 2.2.0 (NO_SYS=1) с одним виртуальным netif:
//
//   input()  → pbuf → netif->input (ip4_input) → lwIP
//   netif->linkoutput → очередь outq → output() → TUN
//
// Правки lwIP (только в нашем вендоренном дереве, см.
// cpp/third_party/lwip/patches/0001-any-dest.patch):
//   * ip4_input_accept принимает IPv4 на любой адрес (LWIP_ANY_DEST_ACCEPT);
//   * listen-PCB с флагом any_dest принимает TCP на любой адрес/порт, target
//     берётся из IP-заголовка (LWIP_TCP_ANY_DEST);
//   * UDP-датаграммы, не совпавшие с PCB, уходят в колбэк (LWIP_UDP_ANY_DEST).
//
// Всё, что делает модуль внутри lwIP, сериализовано мьютексом: lwIP собран в
// однопоточном режиме, но input()/output() могут вызываться из разных потоков.

#include "tun_stack.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <deque>
#include <mutex>
#include <new>
#include <unordered_map>
#include <utility>
#include <vector>

// lwIP — C-код: подключаем заголовки с C-linkage, чтобы объявления функций
// (в т.ч. портовых в arch/cc.h) не расходились с определениями extern "C".
extern "C" {
#include "lwip/icmp.h"
#include "lwip/init.h"
#include "lwip/ip4.h"
#include "lwip/ip4_addr.h"
#include "lwip/ip4_frag.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/sys.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
#include "lwip/udp.h"
}

// --------------------------------------------------------------------------
// Порт lwIP в NO_SYS-режиме: время и случайные числа (см. arch/cc.h).
// --------------------------------------------------------------------------
namespace {

std::atomic<uint64_t> g_rand_state{0};

uint64_t splitmix64(uint64_t x)
{
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ull;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBull;
    x ^= x >> 31;
    return x;
}

}  // namespace

extern "C" u32_t sys_now(void)
{
    using namespace std::chrono;
    static const steady_clock::time_point epoch = steady_clock::now();
    return static_cast<u32_t>(
        duration_cast<milliseconds>(steady_clock::now() - epoch).count());
}

extern "C" u32_t sys_jiffies(void)
{
    return sys_now();
}

extern "C" unsigned int lwip_port_rand(void)
{
    using namespace std::chrono;
    uint64_t s = g_rand_state.load(std::memory_order_relaxed);
    if (s == 0) {
        const auto t = static_cast<uint64_t>(
            duration_cast<nanoseconds>(steady_clock::now().time_since_epoch())
                .count());
        s = splitmix64(t ^ 0x9E3779B97F4A7C15ull);
        if (s == 0) {
            s = 1;
        }
        g_rand_state.store(s, std::memory_order_relaxed);
    }
    s = splitmix64(g_rand_state.fetch_add(0x9E3779B97F4A7C15ull,
                                          std::memory_order_relaxed) +
                   s);
    return static_cast<unsigned int>(s >> 32);
}

namespace lazeyka_tun {
namespace {

using Clock = std::chrono::steady_clock;

// ---- лимиты модуля -------------------------------------------------------
constexpr int kMinMtu = 576;
constexpr int kMaxMtu = 1500;  // IP_FRAG_MAX_MTU по умолчанию
constexpr uint8_t kProtoIcmp = 1;
constexpr uint8_t kProtoTcp = 6;
constexpr uint8_t kProtoUdp = 17;

// Очередь пакетов в TUN: ограничена и по числу, и по байтам. При переполнении
// новые пакеты отбрасываются (лучше потерять, чем съесть память процесса).
constexpr size_t kMaxOutQueuePackets = 4096;
constexpr size_t kMaxOutQueueBytes = 4u * 1024u * 1024u;

// Буферы одного TCP-соединения.
constexpr size_t kMaxBufferedFromApp = 256u * 1024u;  // приложение → цепочка
constexpr size_t kMaxBufferedToApp = 256u * 1024u;    // цепочка → приложение
constexpr size_t kMaxDnsTcpBuffer = 64u * 1024u;

// Таймауты бездействия.
constexpr uint32_t kUdpIdleMs = 60u * 1000u;
constexpr uint32_t kDnsTcpIdleMs = 60u * 1000u;
constexpr uint32_t kTcpIdleMs = 60u * 60u * 1000u;

// Сколько байт буфера TCP у lwIP (tcp_sndbuf) считаем достаточным, чтобы
// забрать очередную порцию из цепочки.
constexpr int kTcpReadChunk = 8192;

uint16_t readBe16(const uint8_t* p)
{
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

std::string ip4ToString(const ip4_addr_t& addr)
{
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", ip4_addr1_16(&addr),
                  ip4_addr2_16(&addr), ip4_addr3_16(&addr), ip4_addr4_16(&addr));
    return std::string(buf);
}

ip4_addr_t ip4FromBytes(const uint8_t bytes[4])
{
    ip4_addr_t addr;
    IP4_ADDR(&addr, bytes[0], bytes[1], bytes[2], bytes[3]);
    return addr;
}

bool ipChecksumOk(const uint8_t* header, size_t len)
{
    uint32_t sum = 0;
    size_t i = 0;
    for (; i + 1 < len; i += 2) {
        sum += static_cast<uint32_t>((header[i] << 8) | header[i + 1]);
    }
    if (i < len) {
        sum += static_cast<uint32_t>(header[i] << 8);
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return sum == 0xFFFFu;
}

// Простое кольцо байт с «съеданием» с начала: не копирует данные при каждом
// чтении и ограничено по памяти вызывающим кодом.
struct ByteBuf {
    std::vector<uint8_t> data;
    size_t off = 0;

    size_t size() const { return data.size() - off; }
    bool empty() const { return off >= data.size(); }
    const uint8_t* ptr() const { return data.data() + off; }

    void append(const uint8_t* p, size_t n)
    {
        data.insert(data.end(), p, p + n);
    }

    void consume(size_t n)
    {
        off += n;
        if (off >= data.size()) {
            data.clear();
            off = 0;
        } else if (off >= 32768 && off * 2 >= data.size()) {
            data.erase(data.begin(), data.begin() + static_cast<ptrdiff_t>(off));
            off = 0;
        }
    }

    void clear()
    {
        data.clear();
        off = 0;
    }
};

}  // namespace

// --------------------------------------------------------------------------
// Impl
// --------------------------------------------------------------------------
struct Stack::Impl {
    enum class Kind : uint8_t { kChain, kDns };

    struct TcpConn {
        Impl* owner = nullptr;
        uint32_t id = 0;
        Kind kind = Kind::kChain;
        struct tcp_pcb* pcb = nullptr;
        TcpFlow* chain = nullptr;
        ByteBuf to_chain;              // данные приложения, ещё не в цепочке
        ByteBuf to_app;                // данные цепочки, ещё не в TCP
        std::vector<uint8_t> dns_rx;   // kDns: накопленный поток (2+len)
        uint32_t last_ms = 0;
        bool app_fin = false;          // приложение прислало FIN
        bool chain_eof = false;        // цепочка закрылась (tcpRead < 0)
    };

    struct UdpConn {
        uint32_t id = 0;
        uint64_t key = 0;
        UdpFlow* chain = nullptr;
        ip4_addr_t target_addr{};
        uint16_t target_port = 0;
        ip4_addr_t app_addr{};
        uint16_t app_port = 0;
        uint32_t last_ms = 0;
    };

    StackCallbacks* cb = nullptr;
    StackConfig cfg{};
    int mtu = 1280;
    bool up = false;

    mutable std::mutex mu;
    std::condition_variable cv;

    struct netif netif_storage{};
    bool netif_added = false;
    struct tcp_pcb* listener = nullptr;
    struct udp_pcb* udp_tx = nullptr;

    std::deque<std::vector<uint8_t>> outq;
    size_t outq_bytes = 0;

    std::unordered_map<uint32_t, TcpConn*> tcp;
    std::unordered_map<uint64_t, UdpConn*> udp;
    uint32_t next_id = 1;

    Stack::Stats stats;

    std::vector<uint8_t> scratch;     // датаграммы UDP, 64 КиБ
    std::vector<uint8_t> dns_answer;  // ответ DNS, 64 КиБ

    // ---- запуск/остановка ------------------------------------------------
    bool start(StackCallbacks* callbacks, int mtu_value,
               const StackConfig& config);
    void stop();

    // ---- вход/выход ------------------------------------------------------
    // selftest=true — пакет синтетический (selfTest): считается отдельно и не
    // попадает в статистику реального трафика.
    void inputLocked(const uint8_t* packet, int len, bool selftest = false);
    void enqueuePbuf(struct pbuf* p);
    void pumpLocked();

    // ---- TCP -------------------------------------------------------------
    err_t handleAccept(struct tcp_pcb* pcb, err_t err);

    static err_t onAccept(void* arg, struct tcp_pcb* pcb, err_t err)
    {
        return static_cast<Impl*>(arg)->handleAccept(pcb, err);
    }
    static err_t onRecv(void* arg, struct tcp_pcb* pcb, struct pbuf* p,
                        err_t err)
    {
        TcpConn* c = static_cast<TcpConn*>(arg);
        return c ? c->owner->handleRecv(c, pcb, p, err) : ERR_OK;
    }
    static err_t onSent(void* arg, struct tcp_pcb* pcb, u16_t len)
    {
        TcpConn* c = static_cast<TcpConn*>(arg);
        return c ? c->owner->handleSent(c, pcb, len) : ERR_OK;
    }
    static void onTcpErr(void* arg, err_t err)
    {
        TcpConn* c = static_cast<TcpConn*>(arg);
        if (c) {
            c->owner->handleTcpErr(c, err);
        }
    }

    err_t handleRecv(TcpConn* c, struct tcp_pcb* pcb, struct pbuf* p,
                     err_t err);
    err_t handleSent(TcpConn* c, struct tcp_pcb* pcb, u16_t len);
    void handleTcpErr(TcpConn* c, err_t err);
    void pumpTcpConn(TcpConn* c);
    bool pumpTcpRead(TcpConn* c);
    bool flushToApp(TcpConn* c);
    void flushToChain(TcpConn* c);
    bool processDnsTcp(TcpConn* c);
    void closeTcpFlow(TcpConn* c, bool abort);

    // ---- UDP -------------------------------------------------------------
    static void onUdpAnyDest(void* arg, const ip_addr_t* dst_ip,
                             u16_t dst_port, const ip_addr_t* src_ip,
                             u16_t src_port, struct pbuf* p)
    {
        static_cast<Impl*>(arg)->handleUdpDatagram(
            *dst_ip, dst_port, *src_ip, src_port, p);
    }
    void handleUdpDatagram(const ip_addr_t& dst_ip, uint16_t dst_port,
                           const ip_addr_t& src_ip, uint16_t src_port,
                           struct pbuf* p);
    void pumpUdp();
    void closeUdpFlow(UdpConn* c);
    void sendUdpFrom(const ip4_addr_t& src_addr, uint16_t src_port,
                     const ip4_addr_t& dst_addr, uint16_t dst_port,
                     const uint8_t* data, size_t len);

    // ---- DNS/ICMP --------------------------------------------------------
    void handleDnsUdp(const ip4_addr_t& dst_addr, uint16_t dst_port,
                      const ip4_addr_t& src_addr, uint16_t src_port,
                      const uint8_t* query, size_t len);
    void handleTtlExceeded(const uint8_t* packet, size_t len, uint8_t proto);

    // ---- netif -----------------------------------------------------------
    static err_t netifInit(struct netif* n)
    {
        Impl* impl = static_cast<Impl*>(n->state);
        n->name[0] = 't';
        n->name[1] = 'u';
        n->mtu = static_cast<u16_t>(impl->mtu);
        n->output = &Impl::netifOutput;
        n->linkoutput = &Impl::netifLinkOutput;
        n->flags |= NETIF_FLAG_UP | NETIF_FLAG_LINK_UP;
        return ERR_OK;
    }
    static err_t netifOutput(struct netif* n, struct pbuf* p,
                             const ip4_addr_t* ipaddr)
    {
        (void)ipaddr;
        return netifLinkOutput(n, p);
    }
    static err_t netifLinkOutput(struct netif* n, struct pbuf* p)
    {
        static_cast<Impl*>(n->state)->enqueuePbuf(p);
        return ERR_OK;
    }
};

namespace {

// lwIP инициализируется один раз на процесс: повторный lwip_init() сбросил бы
// пулы памяти, а Stack допускает только один активный экземпляр.
bool g_lwip_inited = false;
std::mutex g_lwip_init_mu;

bool ensureLwip()
{
    std::lock_guard<std::mutex> lock(g_lwip_init_mu);
    if (!g_lwip_inited) {
        lwip_init();
        g_lwip_inited = true;
    }
    return true;
}

}  // namespace

// --------------------------------------------------------------------------
// Жизненный цикл
// --------------------------------------------------------------------------
bool Stack::Impl::start(StackCallbacks* callbacks, int mtu_value,
                        const StackConfig& config)
{
    if (up || callbacks == nullptr) {
        return false;
    }
    if (mtu_value < kMinMtu || mtu_value > kMaxMtu) {
        return false;
    }
    if (config.max_tcp_connections < 1 || config.max_udp_flows < 1) {
        return false;
    }

    cb = callbacks;
    cfg = config;
    mtu = mtu_value;

    ensureLwip();

    const ip4_addr_t ip = ip4FromBytes(cfg.virtual_ip);
    ip4_addr_t mask;
    ip4_addr_t gw;
    // Маска /0: lwIP считает «своим» любой маршрут, поэтому ответы приложениям
    // (10.77.0.2) и любые сгенерированные пакеты уходят в наш netif.
    IP4_ADDR(&mask, 0, 0, 0, 0);
    IP4_ADDR(&gw, 0, 0, 0, 0);

    if (netif_add(&netif_storage, &ip, &mask, &gw, this, &Impl::netifInit,
                  ip4_input) == nullptr) {
        return false;
    }
    netif_added = true;
    netif_set_default(&netif_storage);

    scratch.resize(65536);
    dns_answer.resize(65536);

    listener = tcp_new();
    if (listener == nullptr) {
        stop();
        return false;
    }
    if (tcp_bind(listener, IP_ANY_TYPE, 0) != ERR_OK) {
        stop();
        return false;
    }
    listener = tcp_listen_with_backlog(listener, 16);
    if (listener == nullptr) {
        stop();
        return false;
    }
    tcp_listen_any_dest(listener);
    tcp_arg(listener, this);
    tcp_accept(listener, &Impl::onAccept);

    udp_tx = udp_new();
    if (udp_tx == nullptr) {
        stop();
        return false;
    }
    udp_any_dest_recv = &Impl::onUdpAnyDest;
    udp_any_dest_recv_arg = this;

    up = true;
    return true;
}

void Stack::Impl::stop()
{
    up = false;

    // UDP-потоки.
    for (auto& kv : udp) {
        UdpConn* c = kv.second;
        if (c->chain != nullptr) {
            cb->udpClose(c->chain);
            c->chain = nullptr;
        }
        delete c;
    }
    udp.clear();

    // TCP-соединения (включая DNS-over-TCP).
    for (auto& kv : tcp) {
        TcpConn* c = kv.second;
        if (c->pcb != nullptr) {
            tcp_arg(c->pcb, nullptr);
            tcp_recv(c->pcb, nullptr);
            tcp_sent(c->pcb, nullptr);
            tcp_err(c->pcb, nullptr);
            tcp_abort(c->pcb);
            c->pcb = nullptr;
        }
        if (c->chain != nullptr) {
            cb->tcpClose(c->chain);
            c->chain = nullptr;
        }
        delete c;
    }
    tcp.clear();

    if (listener != nullptr) {
        tcp_arg(listener, nullptr);
        tcp_accept(listener, nullptr);
        tcp_close(listener);
        listener = nullptr;
    }

    // После tcp_close() lwIP ещё держит PCB в FIN_WAIT/LAST_ACK/TIME_WAIT.
    // Между экземплярами Stack состояние должно быть пустым: иначе старый PCB
    // продолжит ретранслировать пакеты уже через netif нового экземпляра.
    // Все колбэки у этих PCB уже отцеплены, так что abort безопасен.
    while (tcp_active_pcbs != nullptr) {
        tcp_abort(tcp_active_pcbs);
    }
    while (tcp_tw_pcbs != nullptr) {
        tcp_abort(tcp_tw_pcbs);
    }

    if (udp_tx != nullptr) {
        udp_remove(udp_tx);
        udp_tx = nullptr;
    }
    if (udp_any_dest_recv == &Impl::onUdpAnyDest) {
        udp_any_dest_recv = nullptr;
        udp_any_dest_recv_arg = nullptr;
    }
    if (netif_added) {
        netif_remove(&netif_storage);
        netif_added = false;
    }

    outq.clear();
    outq_bytes = 0;
}

// --------------------------------------------------------------------------
// Вход/выход
// --------------------------------------------------------------------------
void Stack::Impl::enqueuePbuf(struct pbuf* p)
{
    if (p == nullptr || p->tot_len < 20) {
        ++stats.dropped_out;
        return;
    }
    if (outq.size() >= kMaxOutQueuePackets ||
        outq_bytes + p->tot_len > kMaxOutQueueBytes) {
        ++stats.dropped_out;
        return;
    }
    outq.emplace_back(static_cast<size_t>(p->tot_len));
    std::vector<uint8_t>& packet = outq.back();
    if (pbuf_copy_partial(p, packet.data(), p->tot_len, 0) != p->tot_len) {
        outq.pop_back();
        ++stats.dropped_out;
        return;
    }
    outq_bytes += packet.size();
    cv.notify_one();
}

void Stack::Impl::inputLocked(const uint8_t* packet, int len, bool selftest)
{
    if (!up) {
        return;
    }
    if (selftest) {
        ++stats.selftest_in;
    } else {
        ++stats.packets_in;
    }
    if (packet == nullptr || len < 20) {
        ++stats.dropped_in;
        if (!selftest) ++stats.dropped_bad;
        return;
    }

    const uint8_t version_ihl = packet[0];
    const uint8_t version = static_cast<uint8_t>(version_ihl >> 4);
    if (version != 4) {
        // IPv6 и прочий мусор: TUN-режим IPv6 не поддерживает. Считаем
        // отдельно — по журналу видно, что именно приходит из адаптера.
        ++stats.dropped_in;
        if (!selftest) {
            if (version == 6) {
                ++stats.ipv6_in;
            } else {
                ++stats.dropped_bad;
            }
        }
        return;
    }
    if (!selftest) {
        ++stats.ipv4_in;
        switch (packet[9]) {
        case kProtoTcp: ++stats.proto_tcp; break;
        case kProtoUdp: ++stats.proto_udp; break;
        case kProtoIcmp: ++stats.proto_icmp; break;
        default: ++stats.proto_other; break;
        }
    }
    const size_t ihl = static_cast<size_t>(version_ihl & 0x0F) * 4;
    if (ihl < 20 || ihl > static_cast<size_t>(len)) {
        ++stats.dropped_in;
        if (!selftest) ++stats.dropped_bad;
        return;
    }
    const uint16_t total_len = readBe16(packet + 2);
    if (total_len < ihl || total_len > len) {
        ++stats.dropped_in;
        if (!selftest) ++stats.dropped_bad;
        return;
    }
    if (!ipChecksumOk(packet, ihl)) {
        ++stats.dropped_in;
        if (!selftest) ++stats.dropped_bad;
        return;
    }

    const uint8_t ttl = packet[8];
    const uint8_t proto = packet[9];
    const bool to_us = std::memcmp(packet + 16, cfg.virtual_ip, 4) == 0;

    if (!selftest && proto == kProtoIcmp && total_len >= ihl + 8 &&
        packet[ihl] == 8) {
        ++stats.icmp_echo_requests;
    }

    // Заглушка traceroute: настоящего маршрута нет, на TTL<=1 отвечаем
    // ICMP time-exceeded от адреса виртуального стека (см. tun_stack.hpp).
    if (ttl <= 1 && !to_us) {
        handleTtlExceeded(packet, total_len, proto);
        return;
    }

    struct pbuf* p =
        pbuf_alloc(PBUF_RAW, static_cast<u16_t>(total_len), PBUF_POOL);
    if (p == nullptr) {
        p = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(total_len), PBUF_RAM);
    }
    if (p == nullptr) {
        ++stats.dropped_in;
        if (!selftest) ++stats.dropped_bad;
        return;
    }
    if (pbuf_take(p, packet, static_cast<u16_t>(total_len)) != ERR_OK) {
        pbuf_free(p);
        ++stats.dropped_in;
        if (!selftest) ++stats.dropped_bad;
        return;
    }
    netif_storage.input(p, &netif_storage);

    if (!outq.empty()) {
        cv.notify_one();
    }
}

void Stack::Impl::handleTtlExceeded(const uint8_t* packet, size_t len,
                                    uint8_t proto)
{
    if (proto == kProtoIcmp) {
        // На ICMP-ошибки не отвечаем ошибками; эхо-запрос (type 8) — отвечаем.
        if (len < 20 + 8 || packet[20] != 8) {
            ++stats.dropped_in;
            return;
        }
    }
    struct pbuf* p = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(len), PBUF_RAM);
    if (p == nullptr) {
        ++stats.dropped_in;
        return;
    }
    if (pbuf_take(p, packet, static_cast<u16_t>(len)) != ERR_OK) {
        pbuf_free(p);
        ++stats.dropped_in;
        return;
    }
    // lwIP сам соберёт ICMP time-exceeded: источник — адрес нашего netif
    // (cfg.virtual_ip), TTL ответа — ICMP_TTL (64).
    icmp_time_exceeded(p, ICMP_TE_TTL);
    pbuf_free(p);
    ++stats.icmp_ttl_exceeded;
}

// --------------------------------------------------------------------------
// TCP
// --------------------------------------------------------------------------
err_t Stack::Impl::handleAccept(struct tcp_pcb* pcb, err_t err)
{
    if (err != ERR_OK) {
        // lwIP не смог выделить PCB (pcb == NULL); приложение повторит SYN.
        return ERR_MEM;
    }
    if (pcb == nullptr || !up) {
        if (pcb != nullptr) {
            tcp_abort(pcb);
        }
        return ERR_ABRT;
    }
    if (tcp.size() >= static_cast<size_t>(cfg.max_tcp_connections)) {
        tcp_abort(pcb);
        return ERR_ABRT;
    }
    if (pcb->state != ESTABLISHED) {
        tcp_abort(pcb);
        return ERR_ABRT;
    }

    TcpConn* c = new (std::nothrow) TcpConn();
    if (c == nullptr) {
        tcp_abort(pcb);
        return ERR_ABRT;
    }
    c->id = next_id++;
    c->owner = this;
    c->last_ms = sys_now();
    c->pcb = pcb;

    const uint16_t target_port = pcb->local_port;
    if (target_port == 53) {
        c->kind = Kind::kDns;
    } else {
        c->kind = Kind::kChain;
        TcpFlow* chain = nullptr;
        const std::string host = ip4ToString(pcb->local_ip);
        ++stats.cb_open_tcp;
        if (!cb->openTcp(host, target_port, chain) || chain == nullptr) {
            delete c;
            tcp_abort(pcb);
            return ERR_ABRT;
        }
        ++stats.cb_open_tcp_ok;
        c->chain = chain;
    }

    tcp_arg(pcb, c);
    tcp_recv(pcb, &Impl::onRecv);
    tcp_sent(pcb, &Impl::onSent);
    tcp_err(pcb, &Impl::onTcpErr);
    tcp.insert({c->id, c});
    return ERR_OK;
}

err_t Stack::Impl::handleRecv(TcpConn* c, struct tcp_pcb* pcb,
                              struct pbuf* p, err_t err)
{
    if (c == nullptr || !up) {
        if (p != nullptr) {
            pbuf_free(p);
        }
        return ERR_OK;
    }
    c->last_ms = sys_now();

    if (err != ERR_OK) {
        if (p != nullptr) {
            pbuf_free(p);
        }
        closeTcpFlow(c, true);
        return ERR_ABRT;
    }

    if (p == nullptr) {
        // Приложение закрыло свою сторону (FIN). Half-close не поддерживаем:
        // дочитываем буфер цепочки, затем закрываем обе стороны.
        c->app_fin = true;
        if (c->kind == Kind::kChain && c->chain != nullptr) {
            flushToChain(c);
            if (c->to_chain.empty()) {
                TcpFlow* chain = c->chain;
                c->chain = nullptr;
                cb->tcpClose(chain);
            }
        }
        if (c->kind == Kind::kDns || c->chain == nullptr) {
            if (!flushToApp(c)) {
                return ERR_ABRT;  // поток уже закрыт с abort внутри flushToApp
            }
            closeTcpFlow(c, false);
        }
        return ERR_OK;
    }

    const size_t len = p->tot_len;

    if (c->kind == Kind::kDns) {
        if (c->dns_rx.size() + len > kMaxDnsTcpBuffer) {
            pbuf_free(p);
            closeTcpFlow(c, true);
            return ERR_ABRT;
        }
        const size_t old = c->dns_rx.size();
        c->dns_rx.resize(old + len);
        pbuf_copy_partial(p, c->dns_rx.data() + old,
                          static_cast<u16_t>(len), 0);
        pbuf_free(p);
        tcp_recved(pcb, static_cast<u16_t>(len));
        return processDnsTcp(c) ? ERR_OK : ERR_ABRT;
    }

    // Данные приложения → цепочка. tcp_recved не спешим вызывать: окно
    // откроется только после того, как цепочка примет байты (backpressure).
    if (c->to_chain.size() + len > kMaxBufferedFromApp) {
        pbuf_free(p);
        closeTcpFlow(c, true);
        return ERR_ABRT;
    }
    const size_t old = c->to_chain.data.size();
    c->to_chain.data.resize(old + len);
    pbuf_copy_partial(p, c->to_chain.data.data() + old,
                      static_cast<u16_t>(len), 0);
    pbuf_free(p);
    flushToChain(c);
    if (c->to_chain.size() > kMaxBufferedFromApp) {
        closeTcpFlow(c, true);
        return ERR_ABRT;
    }
    return ERR_OK;
}

err_t Stack::Impl::handleSent(TcpConn* c, struct tcp_pcb* pcb, u16_t len)
{
    (void)pcb;
    (void)len;
    if (c == nullptr || !up || c->pcb == nullptr) {
        return ERR_OK;
    }
    c->last_ms = sys_now();
    const uint32_t id = c->id;

    if (!flushToApp(c)) {
        return ERR_ABRT;
    }
    if (c->kind == Kind::kDns) {
        if (c->app_fin && c->to_app.empty() && tcp.count(id) != 0) {
            closeTcpFlow(c, false);
        }
        return ERR_OK;
    }
    if (!pumpTcpRead(c)) {
        return ERR_ABRT;
    }
    if (tcp.count(id) == 0) {
        return ERR_OK;
    }
    if (c->chain_eof && c->to_app.empty()) {
        closeTcpFlow(c, false);
    }
    return ERR_OK;
}

void Stack::Impl::handleTcpErr(TcpConn* c, err_t err)
{
    (void)err;
    if (c == nullptr) {
        return;
    }
    // PCB уже освобождён lwIP: трогать его нельзя.
    c->pcb = nullptr;
    closeTcpFlow(c, true);
}

void Stack::Impl::closeTcpFlow(TcpConn* c, bool abort)
{
    if (c == nullptr) {
        return;
    }
    const auto it = tcp.find(c->id);
    if (it != tcp.end()) {
        tcp.erase(it);
    }
    if (c->pcb != nullptr) {
        tcp_arg(c->pcb, nullptr);
        tcp_recv(c->pcb, nullptr);
        tcp_sent(c->pcb, nullptr);
        tcp_err(c->pcb, nullptr);
        if (abort) {
            tcp_abort(c->pcb);
        } else {
            tcp_close(c->pcb);
        }
        c->pcb = nullptr;
    }
    if (c->chain != nullptr) {
        cb->tcpClose(c->chain);
        c->chain = nullptr;
    }
    delete c;
}

bool Stack::Impl::flushToApp(TcpConn* c)
{
    if (c->pcb == nullptr || c->to_app.empty()) {
        return true;
    }
    bool wrote = false;
    while (!c->to_app.empty()) {
        const u16_t space = tcp_sndbuf(c->pcb);
        if (space == 0) {
            break;
        }
        size_t chunk = std::min<size_t>(c->to_app.size(), space);
        chunk = std::min<size_t>(chunk, 16384);
        const err_t err =
            tcp_write(c->pcb, c->to_app.ptr(), static_cast<u16_t>(chunk),
                      TCP_WRITE_FLAG_COPY);
        if (err == ERR_OK) {
            c->to_app.consume(chunk);
            c->last_ms = sys_now();
            wrote = true;
        } else if (err == ERR_MEM) {
            break;
        } else {
            closeTcpFlow(c, true);
            return false;
        }
    }
    if (wrote && c->pcb != nullptr) {
        tcp_output(c->pcb);
    }
    return true;
}

void Stack::Impl::flushToChain(TcpConn* c)
{
    if (c->pcb == nullptr || c->chain == nullptr || c->to_chain.empty()) {
        return;
    }
    uint32_t acked = 0;
    while (!c->to_chain.empty() && acked < 32768) {
        const size_t chunk = std::min<size_t>(c->to_chain.size(), 16384);
        if (!cb->tcpWrite(c->chain, c->to_chain.ptr(),
                          static_cast<int>(chunk))) {
            break;  // backpressure: окно приложению не откроем
        }
        c->to_chain.consume(chunk);
        acked += static_cast<uint32_t>(chunk);
        c->last_ms = sys_now();
    }
    if (acked > 0 && c->pcb != nullptr) {
        uint32_t left = acked;
        while (left > 0) {
            const u16_t part = static_cast<u16_t>(
                std::min<uint32_t>(left, 65535u));
            tcp_recved(c->pcb, part);
            left -= part;
        }
    }
}

bool Stack::Impl::pumpTcpRead(TcpConn* c)
{
    const uint32_t id = c->id;
    while (c->chain != nullptr && c->to_app.size() < kMaxBufferedToApp) {
        const size_t room = kMaxBufferedToApp - c->to_app.size();
        const int cap = static_cast<int>(std::min<size_t>(room, kTcpReadChunk));
        uint8_t buf[kTcpReadChunk];
        const int n = cb->tcpRead(c->chain, buf, cap);
        if (n == 0) {
            break;
        }
        if (n < 0) {
            // Цепочка закрылась: остаток данных дописываем и отправляем FIN.
            TcpFlow* chain = c->chain;
            c->chain = nullptr;
            c->chain_eof = true;
            cb->tcpClose(chain);
            return flushToApp(c);
        }
        const int got = std::min(n, cap);
        c->to_app.append(buf, static_cast<size_t>(got));
        c->last_ms = sys_now();
        if (!flushToApp(c)) {
            return false;
        }
        if (tcp.count(id) == 0) {
            return false;
        }
    }
    return flushToApp(c);
}

bool Stack::Impl::processDnsTcp(TcpConn* c)
{
    const uint32_t id = c->id;
    while (c->dns_rx.size() >= 2) {
        const size_t qlen =
            (static_cast<size_t>(c->dns_rx[0]) << 8) | c->dns_rx[1];
        if (qlen == 0) {
            c->dns_rx.erase(c->dns_rx.begin(), c->dns_rx.begin() + 2);
            continue;
        }
        if (c->dns_rx.size() < 2 + qlen) {
            break;  // запрос ещё не пришёл целиком
        }
        ++stats.dns_requests;
        const uint8_t* query = c->dns_rx.data() + 2;
        ++stats.cb_dns;
        int rc = cb->resolveDns(query, static_cast<int>(qlen),
                                dns_answer.data(),
                                static_cast<int>(dns_answer.size()));
        if (rc < 0 || rc > static_cast<int>(dns_answer.size())) {
            rc = 0;
        }
        if (rc > 0) ++stats.cb_dns_ok;

        std::vector<uint8_t> response;
        size_t resp_len = 0;
        if (rc > 0) {
            resp_len = static_cast<size_t>(rc);
            response.resize(resp_len);
            std::memcpy(response.data(), dns_answer.data(), resp_len);
        } else if (qlen >= 12) {
            // SERVFAIL, чтобы приложение не ждало таймаут впустую.
            resp_len = qlen;
            response.assign(query, query + qlen);
            response[2] = static_cast<uint8_t>(0x80 | (query[2] & 0x01));
            response[3] = static_cast<uint8_t>((query[3] & 0xF0) | 0x02);
            for (int i = 6; i < 12; ++i) {
                response[static_cast<size_t>(i)] = 0;
            }
        } else {
            c->dns_rx.erase(c->dns_rx.begin(),
                            c->dns_rx.begin() + static_cast<ptrdiff_t>(2 + qlen));
            continue;
        }

        const size_t frame_len = 2 + resp_len;
        std::vector<uint8_t> frame(frame_len);
        frame[0] = static_cast<uint8_t>((resp_len >> 8) & 0xFF);
        frame[1] = static_cast<uint8_t>(resp_len & 0xFF);
        std::memcpy(frame.data() + 2, response.data(), resp_len);
        c->to_app.append(frame.data(), frame.size());
        c->dns_rx.erase(c->dns_rx.begin(),
                        c->dns_rx.begin() + static_cast<ptrdiff_t>(2 + qlen));
        if (!flushToApp(c)) {
            return false;
        }
        if (tcp.count(id) == 0) {
            return false;
        }
    }
    return true;
}

void Stack::Impl::pumpTcpConn(TcpConn* c)
{
    const uint32_t id = c->id;
    if (c->pcb == nullptr) {
        return;
    }

    if (c->kind == Kind::kDns) {
        if (!flushToApp(c)) {
            return;
        }
        if (c->app_fin && c->to_app.empty()) {
            closeTcpFlow(c, false);
            return;
        }
        if (sys_now() - c->last_ms > kDnsTcpIdleMs) {
            closeTcpFlow(c, false);
        }
        return;
    }

    flushToChain(c);
    if (c->app_fin && c->chain != nullptr && c->to_chain.empty()) {
        TcpFlow* chain = c->chain;
        c->chain = nullptr;
        cb->tcpClose(chain);
    }
    if (c->chain != nullptr) {
        if (!pumpTcpRead(c) || tcp.count(id) == 0) {
            return;
        }
    }
    if (!flushToApp(c) || tcp.count(id) == 0) {
        return;
    }
    if (c->chain_eof && c->to_app.empty()) {
        closeTcpFlow(c, false);
        return;
    }
    if (c->app_fin && c->chain == nullptr && c->to_chain.empty()) {
        closeTcpFlow(c, false);
        return;
    }
    if (sys_now() - c->last_ms > kTcpIdleMs) {
        closeTcpFlow(c, true);
    }
}

// --------------------------------------------------------------------------
// UDP
// --------------------------------------------------------------------------
void Stack::Impl::closeUdpFlow(UdpConn* c)
{
    if (c == nullptr) {
        return;
    }
    udp.erase(c->key);
    if (c->chain != nullptr) {
        cb->udpClose(c->chain);
        c->chain = nullptr;
    }
    delete c;
}

void Stack::Impl::sendUdpFrom(const ip4_addr_t& src_addr, uint16_t src_port,
                              const ip4_addr_t& dst_addr, uint16_t dst_port,
                              const uint8_t* data, size_t len)
{
    if (udp_tx == nullptr || !up || len == 0 || len > 65507 || src_port == 0) {
        return;
    }
    struct pbuf* p = pbuf_alloc(PBUF_TRANSPORT, static_cast<u16_t>(len),
                                PBUF_RAM);
    if (p == nullptr) {
        return;
    }
    if (pbuf_take(p, data, static_cast<u16_t>(len)) != ERR_OK) {
        pbuf_free(p);
        return;
    }
    // Спуф источника: датаграмма приложению должна выглядеть пришедшей с
    // target-адреса/порта.
    udp_tx->local_port = src_port;
    udp_sendto_if_src(udp_tx, p, &dst_addr, dst_port, &netif_storage, &src_addr);
    pbuf_free(p);
}

void Stack::Impl::handleDnsUdp(const ip4_addr_t& dst_addr, uint16_t dst_port,
                               const ip4_addr_t& src_addr, uint16_t src_port,
                               const uint8_t* query, size_t len)
{
    ++stats.dns_requests;
    ++stats.cb_dns;
    int rc = cb->resolveDns(query, static_cast<int>(len), dns_answer.data(),
                            static_cast<int>(dns_answer.size()));
    if (rc < 0 || rc > static_cast<int>(dns_answer.size())) {
        rc = 0;
    }
    if (rc > 0) ++stats.cb_dns_ok;
    if (rc > 0) {
        sendUdpFrom(dst_addr, dst_port, src_addr, src_port, dns_answer.data(),
                    static_cast<size_t>(rc));
        return;
    }
    if (len < 12) {
        return;  // не DNS — молчим
    }
    // SERVFAIL: копируем заголовок и вопрос, обнуляем счётчики ответов.
    const size_t resp_len = std::min<size_t>(len, dns_answer.size());
    std::memcpy(dns_answer.data(), query, resp_len);
    dns_answer[2] = static_cast<uint8_t>(0x80 | (query[2] & 0x01));
    dns_answer[3] = static_cast<uint8_t>((query[3] & 0xF0) | 0x02);
    for (int i = 6; i < 12; ++i) {
        dns_answer[static_cast<size_t>(i)] = 0;
    }
    sendUdpFrom(dst_addr, dst_port, src_addr, src_port, dns_answer.data(),
                resp_len);
}

void Stack::Impl::handleUdpDatagram(const ip_addr_t& dst_ip, uint16_t dst_port,
                                    const ip_addr_t& src_ip, uint16_t src_port,
                                    struct pbuf* p)
{
    if (!up || p == nullptr) {
        return;
    }
    // Служебный широковещательный/мультикаст трафик в цепочку не ведём.
    // 255.255.255.255 и 0.0.0.0 сюда тоже не пускаем: у таких пакетов нет
    // осмысленного target-адреса для цепочки.
    const uint32_t dst_raw = ip4_addr_get_u32(&dst_ip);
    if (ip4_addr_isbroadcast(&dst_ip, &netif_storage) ||
        ip4_addr_ismulticast(&dst_ip) || dst_raw == 0xFFFFFFFFu ||
        dst_raw == 0u) {
        return;
    }
    const size_t len = p->tot_len;
    if (len > scratch.size()) {
        return;
    }
    pbuf_copy_partial(p, scratch.data(), static_cast<u16_t>(len), 0);

    if (dst_port == 53) {
        handleDnsUdp(dst_ip, dst_port, src_ip, src_port, scratch.data(), len);
        return;
    }

    const uint64_t key =
        (static_cast<uint64_t>(ip4_addr_get_u32(&dst_ip)) << 16) | dst_port;
    auto it = udp.find(key);
    if (it == udp.end()) {
        if (udp.size() >= static_cast<size_t>(cfg.max_udp_flows)) {
            UdpConn* victim = nullptr;
            for (auto& kv : udp) {
                if (victim == nullptr || kv.second->last_ms < victim->last_ms) {
                    victim = kv.second;
                }
            }
            if (victim == nullptr) {
                return;
            }
            closeUdpFlow(victim);
        }
        UdpFlow* chain = nullptr;
        ++stats.cb_open_udp;
        if (!cb->openUdp(ip4ToString(dst_ip), dst_port, chain) ||
            chain == nullptr) {
            return;
        }
        ++stats.cb_open_udp_ok;
        UdpConn* c = new (std::nothrow) UdpConn();
        if (c == nullptr) {
            cb->udpClose(chain);
            return;
        }
        c->id = next_id++;
        c->key = key;
        c->chain = chain;
        c->target_addr = dst_ip;
        c->target_port = dst_port;
        c->app_addr = src_ip;
        c->app_port = src_port;
        c->last_ms = sys_now();
        udp.emplace(key, c);
        it = udp.find(key);
    }
    UdpConn* c = it->second;
    c->app_addr = src_ip;
    c->app_port = src_port;
    c->last_ms = sys_now();
    if (!cb->udpWrite(c->chain, scratch.data(), static_cast<int>(len))) {
        // UDP-датаграммы не ретраим: потеря допустима.
        ++stats.dropped_in;
    }
}

void Stack::Impl::pumpUdp()
{
    if (udp.empty()) {
        return;
    }
    std::vector<uint64_t> keys;
    keys.reserve(udp.size());
    for (auto& kv : udp) {
        keys.push_back(kv.first);
    }
    for (uint64_t key : keys) {
        auto it = udp.find(key);
        if (it == udp.end()) {
            continue;
        }
        UdpConn* c = it->second;
        for (int i = 0; i < 32; ++i) {
            const int n =
                cb->udpRead(c->chain, scratch.data(),
                            static_cast<int>(scratch.size()));
            if (n == 0) {
                break;
            }
            if (n < 0) {
                closeUdpFlow(c);
                c = nullptr;
                break;
            }
            const size_t got = std::min<size_t>(static_cast<size_t>(n),
                                                scratch.size());
            sendUdpFrom(c->target_addr, c->target_port, c->app_addr,
                        c->app_port, scratch.data(), got);
            c->last_ms = sys_now();
        }
        if (c == nullptr) {
            continue;
        }
        it = udp.find(key);
        if (it != udp.end() && sys_now() - it->second->last_ms > kUdpIdleMs) {
            closeUdpFlow(it->second);
        }
    }
}

// --------------------------------------------------------------------------
// Общий насос: таймеры lwIP, цепочные чтения, таймауты, отправка ответов.
// --------------------------------------------------------------------------
void Stack::Impl::pumpLocked()
{
    if (!up) {
        return;
    }
    sys_check_timeouts();

    if (!tcp.empty()) {
        std::vector<uint32_t> ids;
        ids.reserve(tcp.size());
        for (auto& kv : tcp) {
            ids.push_back(kv.first);
        }
        for (uint32_t id : ids) {
            auto it = tcp.find(id);
            if (it == tcp.end()) {
                continue;
            }
            pumpTcpConn(it->second);
        }
    }
    pumpUdp();
}

// --------------------------------------------------------------------------
// Публичный API
// --------------------------------------------------------------------------
Stack::Stack() : impl_(nullptr) {}

Stack::~Stack()
{
    shutdown();
}

bool Stack::init(StackCallbacks* callbacks, int mtu,
                 const StackConfig& config)
{
    if (impl_ != nullptr) {
        return false;
    }
    Impl* impl = new (std::nothrow) Impl();
    if (impl == nullptr) {
        return false;
    }
    if (!impl->start(callbacks, mtu, config)) {
        delete impl;
        return false;
    }
    impl_ = impl;
    return true;
}

bool Stack::initialized() const
{
    return impl_ != nullptr && impl_->up;
}

void Stack::input(const uint8_t* ip_packet, int len)
{
    Impl* impl = impl_;
    if (impl == nullptr) {
        return;
    }
    std::lock_guard<std::mutex> lock(impl->mu);
    impl->inputLocked(ip_packet, len);
}

int Stack::output(uint8_t* buf, int cap, int timeout_ms)
{
    Impl* impl = impl_;
    if (impl == nullptr || buf == nullptr || cap <= 0) {
        return 0;
    }
    std::unique_lock<std::mutex> lock(impl->mu);
    if (!impl->up) {
        return 0;
    }
    const bool wait_forever = timeout_ms < 0;
    const Clock::time_point deadline =
        wait_forever ? Clock::time_point::max()
                     : Clock::now() +
                           std::chrono::milliseconds(std::max(timeout_ms, 0));

    for (;;) {
        impl->pumpLocked();

        while (!impl->outq.empty()) {
            std::vector<uint8_t>& packet = impl->outq.front();
            if (static_cast<int>(packet.size()) <= cap) {
                const int n = static_cast<int>(packet.size());
                std::memcpy(buf, packet.data(), static_cast<size_t>(n));
                impl->outq_bytes -= packet.size();
                impl->outq.pop_front();
                ++impl->stats.packets_out;
                return n;
            }
            impl->outq_bytes -= packet.size();
            impl->outq.pop_front();
            ++impl->stats.dropped_out;
        }

        if (timeout_ms == 0) {
            return 0;
        }
        const Clock::time_point now = Clock::now();
        if (!wait_forever && now >= deadline) {
            return 0;
        }
        auto slice = std::chrono::milliseconds(20);
        if (!wait_forever) {
            slice = std::min<std::chrono::milliseconds>(
                slice, std::chrono::duration_cast<std::chrono::milliseconds>(
                           deadline - now));
        }
        impl->cv.wait_for(lock, slice);
    }
}

void Stack::shutdown()
{
    Impl* impl = impl_;
    if (impl == nullptr) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(impl->mu);
        impl->stop();
        impl->cv.notify_all();
    }
    impl_ = nullptr;
    delete impl;
}

Stack::Stats Stack::stats() const
{
    Stats result;
    Impl* impl = impl_;
    if (impl == nullptr) {
        return result;
    }
    std::lock_guard<std::mutex> lock(impl->mu);
    result = impl->stats;
    result.tcp_flows = static_cast<uint32_t>(impl->tcp.size());
    result.udp_flows = static_cast<uint32_t>(impl->udp.size());
    return result;
}

// --------------------------------------------------------------------------
// Встроенная самодиагностика: синтетические пакеты в input()
// --------------------------------------------------------------------------
namespace {

// Адреса повторяют tun_helper.hpp: 10.77.0.2 — адрес TUN-адаптера (источник
// пакетов приложения), 10.77.0.1 — virtual_ip стека (DNS), 1.1.1.1 — target.
const uint8_t kSelfAppIp[4] = {10, 77, 0, 2};
const uint8_t kSelfDnsIp[4] = {10, 77, 0, 1};
const uint8_t kSelfTargetIp[4] = {1, 1, 1, 1};

void selfPut16(std::vector<uint8_t>& v, size_t off, uint16_t x)
{
    v[off] = static_cast<uint8_t>(x >> 8);
    v[off + 1] = static_cast<uint8_t>(x & 0xFF);
}

void selfPut32(std::vector<uint8_t>& v, size_t off, uint32_t x)
{
    v[off] = static_cast<uint8_t>(x >> 24);
    v[off + 1] = static_cast<uint8_t>((x >> 16) & 0xFF);
    v[off + 2] = static_cast<uint8_t>((x >> 8) & 0xFF);
    v[off + 3] = static_cast<uint8_t>(x & 0xFF);
}

uint32_t selfSum(const uint8_t* d, size_t n)
{
    uint32_t sum = 0;
    size_t i = 0;
    for (; i + 1 < n; i += 2) {
        sum += static_cast<uint32_t>((d[i] << 8) | d[i + 1]);
    }
    if (i < n) {
        sum += static_cast<uint32_t>(d[i] << 8);
    }
    return sum;
}

uint16_t selfFold(uint32_t sum)
{
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xFFFF);
}

void selfPseudo(const uint8_t src[4], const uint8_t dst[4], uint8_t proto,
                size_t seg_len, uint8_t out[12])
{
    std::copy(src, src + 4, out);
    std::copy(dst, dst + 4, out + 4);
    out[8] = 0;
    out[9] = proto;
    out[10] = static_cast<uint8_t>((seg_len >> 8) & 0xFF);
    out[11] = static_cast<uint8_t>(seg_len & 0xFF);
}

std::vector<uint8_t> selfIpv4(uint8_t proto, const uint8_t src[4],
                              const uint8_t dst[4],
                              const std::vector<uint8_t>& payload)
{
    std::vector<uint8_t> p(20, 0);
    p[0] = 0x45;  // IPv4, IHL=5
    selfPut16(p, 2, static_cast<uint16_t>(p.size() + payload.size()));
    selfPut16(p, 6, 0x4000);  // DF
    p[8] = 64;
    p[9] = proto;
    std::copy(src, src + 4, p.begin() + 12);
    std::copy(dst, dst + 4, p.begin() + 16);
    p.insert(p.end(), payload.begin(), payload.end());
    selfPut16(p, 10, selfFold(selfSum(p.data(), 20)));
    return p;
}

std::vector<uint8_t> selfUdp(const uint8_t src[4], uint16_t sport,
                             const uint8_t dst[4], uint16_t dport,
                             const std::vector<uint8_t>& data)
{
    std::vector<uint8_t> seg(8, 0);
    selfPut16(seg, 0, sport);
    selfPut16(seg, 2, dport);
    selfPut16(seg, 4, static_cast<uint16_t>(seg.size() + data.size()));
    seg.insert(seg.end(), data.begin(), data.end());
    uint8_t pseudo[12];
    selfPseudo(src, dst, 17, seg.size(), pseudo);
    uint32_t sum = selfSum(pseudo, sizeof(pseudo));
    sum = selfSum(seg.data(), seg.size()) + sum;
    uint16_t csum = selfFold(sum);
    if (csum == 0) csum = 0xFFFF;
    selfPut16(seg, 6, csum);
    return seg;
}

std::vector<uint8_t> selfTcp(const uint8_t src[4], uint16_t sport,
                             const uint8_t dst[4], uint16_t dport,
                             uint32_t seq, uint32_t ack, uint8_t flags,
                             const std::vector<uint8_t>& data)
{
    std::vector<uint8_t> seg(20, 0);
    selfPut16(seg, 0, sport);
    selfPut16(seg, 2, dport);
    selfPut32(seg, 4, seq);
    selfPut32(seg, 8, ack);
    seg[12] = 5 << 4;
    seg[13] = flags;
    selfPut16(seg, 14, 65535);
    seg.insert(seg.end(), data.begin(), data.end());
    uint8_t pseudo[12];
    selfPseudo(src, dst, 6, seg.size(), pseudo);
    uint32_t sum = selfSum(pseudo, sizeof(pseudo));
    sum = selfSum(seg.data(), seg.size()) + sum;
    uint16_t csum = selfFold(sum);
    if (csum == 0) csum = 0xFFFF;
    selfPut16(seg, 16, csum);
    return seg;
}

std::vector<uint8_t> selfIcmpEcho(uint16_t id, uint16_t seq)
{
    const char text[] = "lazeyka-selftest";
    std::vector<uint8_t> icmp(8, 0);
    icmp[0] = 8;  // echo request
    icmp[1] = 0;
    selfPut16(icmp, 4, id);
    selfPut16(icmp, 6, seq);
    icmp.insert(icmp.end(), text, text + sizeof(text) - 1);
    selfPut16(icmp, 2, selfFold(selfSum(icmp.data(), icmp.size())));
    return icmp;
}

std::vector<uint8_t> selfDnsQuery(uint16_t id)
{
    const char name[] = "example.com";
    std::vector<uint8_t> q(12, 0);
    selfPut16(q, 0, id);
    selfPut16(q, 2, 0x0100);  // RD
    selfPut16(q, 4, 1);       // QDCOUNT
    std::string n(name);
    size_t start = 0;
    while (start < n.size()) {
        size_t dot = n.find('.', start);
        if (dot == std::string::npos) dot = n.size();
        q.push_back(static_cast<uint8_t>(dot - start));
        q.insert(q.end(), n.begin() + static_cast<std::ptrdiff_t>(start),
                 n.begin() + static_cast<std::ptrdiff_t>(dot));
        start = dot + 1;
    }
    q.push_back(0);  // конец имени
    q.push_back(0);
    q.push_back(1);  // TYPE A
    q.push_back(0);
    q.push_back(1);  // CLASS IN
    return q;
}

}  // namespace

Stack::SelfTestReport Stack::selfTest()
{
    SelfTestReport report;
    Impl* impl = impl_;
    if (impl == nullptr || !impl->up) {
        report.detail = "стек не инициализирован";
        return report;
    }
    const int mtu = impl->mtu;
    auto feed = [impl](const std::vector<uint8_t>& packet) {
        std::lock_guard<std::mutex> lock(impl->mu);
        impl->inputLocked(packet.data(), static_cast<int>(packet.size()), true);
    };
    std::vector<std::vector<uint8_t>> outs;
    std::vector<uint8_t> buf(static_cast<size_t>(mtu) + 256);
    auto drain = [&]() {
        outs.clear();
        for (int i = 0; i < 32; ++i) {
            const int n = output(buf.data(), static_cast<int>(buf.size()), 0);
            if (n <= 0) break;
            outs.emplace_back(buf.begin(), buf.begin() + n);
        }
    };
    const auto tick = [] {
        return std::chrono::steady_clock::now();
    };
    const auto ms = [](std::chrono::steady_clock::time_point a,
                       std::chrono::steady_clock::time_point b) {
        return static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(b - a)
                .count());
    };
    auto addDetail = [&report](const std::string& text) {
        if (!report.detail.empty()) report.detail += "; ";
        report.detail += text;
    };

    // (а) UDP DNS к 10.77.0.1:53. Проверяет resolveDns (цепочку) И путь
    // ответа обратно в output(): приложение должно получить ответ с QR=1.
    {
        const auto statsBefore = stats();
        const int sport = 40153;
        const auto t0 = tick();
        feed(selfIpv4(17, kSelfAppIp, kSelfDnsIp,
                      selfUdp(kSelfAppIp, static_cast<uint16_t>(sport),
                              kSelfDnsIp, 53, selfDnsQuery(0x4C5A))));
        drain();
        const auto statsAfter = stats();
        report.dns_ms = ms(t0, tick());
        bool answered = false;
        for (const auto& raw : outs) {
            if (raw.size() < 28 || (raw[0] >> 4) != 4) continue;
            const size_t ihl = static_cast<size_t>(raw[0] & 0x0F) * 4;
            if (raw[9] != 17 || raw.size() < ihl + 8) continue;
            const uint16_t from = static_cast<uint16_t>((raw[ihl] << 8) | raw[ihl + 1]);
            const uint16_t to = static_cast<uint16_t>((raw[ihl + 2] << 8) | raw[ihl + 3]);
            if (from != 53 || to != sport) continue;
            if (raw.size() < ihl + 8 + 12) continue;
            const uint8_t* dns = raw.data() + ihl + 8;
            if ((dns[2] & 0x80) != 0 && (dns[3] & 0x0F) == 0) answered = true;
        }
        if (statsAfter.cb_dns <= statsBefore.cb_dns) {
            addDetail("DNS: resolveDns не вызывался");
        } else if (statsAfter.cb_dns_ok <= statsBefore.cb_dns_ok) {
            addDetail("DNS: resolveDns не вернул ответ (цепочка/SERVFAIL)");
        } else if (!answered) {
            addDetail("DNS: ответ не дошёл до output()");
        } else {
            report.dns = true;
        }
    }

    // (б) TCP SYN к 1.1.1.1:80. Стек должен ответить SYN-ACK, а после ACK —
    // вызвать openTcp(). Это проверяет any-dest слушатель и колбэк цепочки.
    {
        const auto statsBefore = stats();
        const uint16_t sport = 40180;
        const uint32_t cli_seq = 0x5A5A1234u;
        const auto t0 = tick();
        feed(selfIpv4(6, kSelfAppIp, kSelfTargetIp,
                      selfTcp(kSelfAppIp, sport, kSelfTargetIp, 80, cli_seq, 0,
                              0x02 /*SYN*/, {})));
        drain();
        uint32_t srv_seq = 0;
        bool synack = false;
        for (const auto& raw : outs) {
            if (raw.size() < 40 || (raw[0] >> 4) != 4) continue;
            const size_t ihl = static_cast<size_t>(raw[0] & 0x0F) * 4;
            if (raw[9] != 6 || raw.size() < ihl + 20) continue;
            const uint16_t from = static_cast<uint16_t>((raw[ihl] << 8) | raw[ihl + 1]);
            const uint16_t to = static_cast<uint16_t>((raw[ihl + 2] << 8) | raw[ihl + 3]);
            const uint8_t flags = raw[ihl + 13];
            if (from != 80 || to != sport || (flags & 0x12) != 0x12) continue;
            srv_seq = (static_cast<uint32_t>(raw[ihl + 4]) << 24) |
                      (static_cast<uint32_t>(raw[ihl + 5]) << 16) |
                      (static_cast<uint32_t>(raw[ihl + 6]) << 8) |
                      static_cast<uint32_t>(raw[ihl + 7]);
            synack = true;
        }
        if (!synack) {
            addDetail("TCP: нет SYN-ACK — any-dest слушатель не принял SYN");
        } else {
            feed(selfIpv4(6, kSelfAppIp, kSelfTargetIp,
                          selfTcp(kSelfAppIp, sport, kSelfTargetIp, 80,
                                  cli_seq + 1, srv_seq + 1, 0x10 /*ACK*/, {})));
            drain();
            const auto statsAfter = stats();
            if (statsAfter.cb_open_tcp <= statsBefore.cb_open_tcp) {
                addDetail("TCP: openTcp не вызывался после установления");
            } else if (statsAfter.cb_open_tcp_ok <= statsBefore.cb_open_tcp_ok) {
                addDetail("TCP: openTcp вернул ошибку (общее соединение цепочки)");
            } else {
                report.tcp = true;
            }
            // Закрываем тестовое соединение RST, чтобы оно не висело.
            feed(selfIpv4(6, kSelfAppIp, kSelfTargetIp,
                          selfTcp(kSelfAppIp, sport, kSelfTargetIp, 80,
                                  cli_seq + 1, srv_seq + 1, 0x14 /*RST|ACK*/,
                                  {})));
            drain();
        }
        report.tcp_ms = ms(t0, tick());
    }

    // (в) ICMP echo на 1.1.1.1. Стек отвечает локально; проверяем echo-reply
    // в output(). Это проверяет путь стек → TUN без участия цепочки.
    {
        const auto t0 = tick();
        feed(selfIpv4(1, kSelfAppIp, kSelfTargetIp, selfIcmpEcho(7, 1)));
        drain();
        report.icmp_ms = ms(t0, tick());
        bool reply = false;
        for (const auto& raw : outs) {
            if (raw.size() < 28 || (raw[0] >> 4) != 4) continue;
            const size_t ihl = static_cast<size_t>(raw[0] & 0x0F) * 4;
            if (raw[9] != 1 || raw.size() < ihl + 8) continue;
            if (raw[ihl] != 0) continue;  // echo-reply
            if (std::memcmp(raw.data() + 12, kSelfTargetIp, 4) != 0) continue;
            if (std::memcmp(raw.data() + 16, kSelfAppIp, 4) != 0) continue;
            reply = true;
        }
        if (!reply) {
            addDetail("ICMP: нет echo-reply в output()");
        } else {
            report.icmp = true;
        }
    }

    report.ok = report.dns && report.tcp && report.icmp;
    if (report.ok) {
        report.detail = "DNS через цепочку, TCP (openTcp) и ICMP — ок";
    }
    return report;
}

}  // namespace lazeyka_tun
