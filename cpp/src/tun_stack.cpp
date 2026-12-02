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
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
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

void writeBe16(uint8_t* p, uint16_t v)
{
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v & 0xFF);
}

// --------------------------------------------------------------------------
// DNS: разбор запроса/ответа и сборка короткого ответа
//
// Стек перехватывает DNS на уровне ответа (подробности — в tun_stack.hpp):
//   * AAAA (IPv6) — сразу NOERROR/0 записей, без похода в цепочку: иначе
//     Windows получает IPv6-адрес, пытается открыть IPv6-соединение, а этот
//     стек IPv6 не обслуживает — приложение висит до таймаута;
//   * A — как раньше, через цепочку; ответ проверяется по ID/QR/вопросу, а
//     «заглушки блокировки» (8.47.69.0/24, 8.6.112.0/24) превращаются в
//     быстрый SERVFAIL, чтобы приложение не ждало TLS на чужом адресе.
// --------------------------------------------------------------------------
constexpr size_t kDnsHeaderLen = 12;
constexpr uint16_t kDnsTypeA = 1;
constexpr uint16_t kDnsTypeAaaa = 28;
constexpr uint16_t kDnsTypeOpt = 41;
constexpr uint16_t kDnsClassIn = 1;
constexpr uint16_t kDnsRcodeNoError = 0;
constexpr uint16_t kDnsRcodeServFail = 2;
constexpr uint16_t kDnsFlagQr = 0x8000;
constexpr uint16_t kDnsFlagRa = 0x0080;
constexpr uint16_t kDnsMaskOpcode = 0x7800;  // opcode (4 бита)
constexpr uint16_t kDnsMaskRd = 0x0100;
constexpr uint16_t kDnsMaskRcode = 0x000F;

struct DnsHead {
    uint16_t id = 0;
    uint16_t flags = 0;
    uint16_t qd = 0;
    uint16_t an = 0;
    uint16_t ns = 0;
    uint16_t ar = 0;
};

bool dnsReadHead(const uint8_t* m, size_t n, DnsHead* h)
{
    if (m == nullptr || n < kDnsHeaderLen) return false;
    h->id = readBe16(m);
    h->flags = readBe16(m + 2);
    h->qd = readBe16(m + 4);
    h->an = readBe16(m + 6);
    h->ns = readBe16(m + 8);
    h->ar = readBe16(m + 10);
    return true;
}

// Пропустить DNS-имя. used_ptr=true — имя содержит указатель сжатия: такое
// имя нельзя копировать в другой пакет (указатель останется в старом).
bool dnsSkipName(const uint8_t* m, size_t n, size_t off, size_t* next,
                 bool* used_ptr = nullptr)
{
    if (used_ptr) *used_ptr = false;
    size_t pos = off;
    for (int guard = 0; guard < 128; ++guard) {
        if (pos >= n) return false;
        const uint8_t b = m[pos];
        if (b == 0) {
            *next = pos + 1;
            return true;
        }
        if ((b & 0xC0) == 0xC0) {
            if (pos + 1 >= n) return false;
            if (used_ptr) *used_ptr = true;
            *next = pos + 2;  // указатель сжатия — конец имени
            return true;
        }
        if ((b & 0xC0) != 0) return false;  // зарезервированные биты
        if (pos + 1 + static_cast<size_t>(b) > n) return false;
        pos += 1 + static_cast<size_t>(b);
    }
    return false;
}

// Пропустить RR (ответ/полномочия/дополнительные).
bool dnsSkipRecord(const uint8_t* m, size_t n, size_t* off,
                   uint16_t* type = nullptr, uint16_t* rclass = nullptr,
                   uint16_t* rdlen = nullptr, size_t* rdata = nullptr)
{
    size_t after_name = 0;
    if (!dnsSkipName(m, n, *off, &after_name)) return false;
    if (after_name + 10 > n) return false;
    const uint16_t t = readBe16(m + after_name);
    const uint16_t c = readBe16(m + after_name + 2);
    const uint16_t rl = readBe16(m + after_name + 8);
    if (after_name + 10 + static_cast<size_t>(rl) > n) return false;
    if (type) *type = t;
    if (rclass) *rclass = c;
    if (rdlen) *rdlen = rl;
    if (rdata) *rdata = after_name + 10;
    *off = after_name + 10 + static_cast<size_t>(rl);
    return true;
}

// Первый вопрос сообщения (QDCOUNT >= 1); qend — смещение сразу за вопросом.
bool dnsReadQuestion(const uint8_t* m, size_t n, const DnsHead& h,
                     uint16_t* qtype, uint16_t* qclass, size_t* qend,
                     bool* name_ptr = nullptr)
{
    if (m == nullptr || h.qd < 1) return false;
    size_t off = kDnsHeaderLen;
    if (!dnsSkipName(m, n, off, &off, name_ptr)) return false;
    if (off + 4 > n) return false;
    if (qtype) *qtype = readBe16(m + off);
    if (qclass) *qclass = readBe16(m + off + 2);
    if (qend) *qend = off + 4;
    return true;
}

// Был ли в запросе EDNS OPT. Нужен, чтобы ответ на EDNS-запрос выглядел
// ответом EDNS-сервера и Windows не переспрашивала.
bool dnsQueryHasOpt(const uint8_t* m, size_t n, const DnsHead& h)
{
    if (h.qd != 1) return false;
    size_t off = 0;
    if (!dnsReadQuestion(m, n, h, nullptr, nullptr, &off)) return false;
    for (unsigned i = 0; i < static_cast<unsigned>(h.an) + h.ns; ++i) {
        if (!dnsSkipRecord(m, n, &off)) return false;
    }
    for (unsigned i = 0; i < h.ar; ++i) {
        uint16_t type = 0;
        if (!dnsSkipRecord(m, n, &off, &type)) return false;
        if (type == kDnsTypeOpt) return true;
    }
    return false;
}

// Собрать короткий ответ: ID, opcode и RD — из запроса, QR=1, RA=1, ответ
// без записей; вопрос копируется, OPT (если был) — минимальный.
// 0 — запрос не годится для копирования (битый, сжатое имя, не один вопрос).
size_t dnsBuildReply(const uint8_t* q, size_t qlen, uint16_t rcode,
                     uint8_t* out, size_t cap)
{
    DnsHead h;
    uint16_t qtype = 0;
    uint16_t qclass = 0;
    size_t qend = 0;
    bool name_ptr = false;
    if (!dnsReadHead(q, qlen, &h) || h.qd != 1) return 0;
    if (!dnsReadQuestion(q, qlen, h, &qtype, &qclass, &qend, &name_ptr) ||
        name_ptr) {
        return 0;
    }
    const bool opt = dnsQueryHasOpt(q, qlen, h);
    const size_t need = qend + (opt ? 11 : 0);
    if (out == nullptr || need > cap || q == out) return 0;
    std::memcpy(out, q, qend);  // ID и вопрос — как в запросе
    // Флаги: QR=1, opcode и RD — из запроса, RA=1, RCODE — заданный.
    const uint16_t flags = static_cast<uint16_t>(
        kDnsFlagQr | (readBe16(q + 2) & (kDnsMaskOpcode | kDnsMaskRd)) |
        kDnsFlagRa | (rcode & kDnsMaskRcode));
    writeBe16(out + 2, flags);
    writeBe16(out + 4, 1);  // QDCOUNT
    writeBe16(out + 6, 0);  // ANCOUNT
    writeBe16(out + 8, 0);  // NSCOUNT
    writeBe16(out + 10, opt ? 1 : 0);
    if (opt) {
        // OPT: корневое имя, type=41, class=4096 (наш UDP-размер), TTL 0.
        uint8_t* p = out + qend;
        p[0] = 0;
        writeBe16(p + 1, kDnsTypeOpt);
        writeBe16(p + 3, 4096);
        writeBe16(p + 5, 0);
        writeBe16(p + 7, 0);
        writeBe16(p + 9, 0);
    }
    return need;
}

// Ответы, которые провайдер/DPI подставляет вместо настоящих («заглушка
// блокировки»). Сравнение по /24: в наблюдениях адрес менялся в последнем
// байте.
bool dnsIpLooksBlocked(const uint8_t ip[4])
{
    static const uint8_t kBlocked[][3] = {
        {8, 47, 69},   // 8.47.69.0/24
        {8, 6, 112},   // 8.6.112.0/24
    };
    for (const auto& b : kBlocked) {
        if (ip[0] == b[0] && ip[1] == b[1] && ip[2] == b[2]) return true;
    }
    return false;
}

enum class DnsAnswerState {
    kBad,      // не ответ на этот запрос (ID/QR/вопрос) — отдавать нельзя
    kOk,       // ответ годный
    kPoisoned, // ответ годный по форме, но содержит заглушку блокировки
};

DnsAnswerState dnsValidateAnswer(const uint8_t* q, size_t qlen,
                                 const uint8_t* a, size_t alen)
{
    DnsHead qh;
    DnsHead ah;
    if (!dnsReadHead(q, qlen, &qh) || !dnsReadHead(a, alen, &ah)) {
        return DnsAnswerState::kBad;
    }
    if (qh.id != ah.id) return DnsAnswerState::kBad;
    if ((ah.flags & kDnsFlagQr) == 0) return DnsAnswerState::kBad;  // не ответ
    if ((ah.flags & kDnsMaskOpcode) != (qh.flags & kDnsMaskOpcode)) {
        return DnsAnswerState::kBad;
    }
    if (ah.qd != 1) return DnsAnswerState::kBad;
    uint16_t qtype = 0;
    uint16_t qclass = 0;
    uint16_t atype = 0;
    uint16_t aclass = 0;
    if (!dnsReadQuestion(q, qlen, qh, &qtype, &qclass, nullptr) ||
        !dnsReadQuestion(a, alen, ah, &atype, &aclass, nullptr)) {
        return DnsAnswerState::kBad;
    }
    if (qtype != atype || qclass != aclass) return DnsAnswerState::kBad;
    // Дальше смотрим A-записи только у успешного ответа на A-запрос:
    // NXDOMAIN и ответы других типов отдаём как есть.
    if ((ah.flags & kDnsMaskRcode) != kDnsRcodeNoError) {
        return DnsAnswerState::kOk;
    }
    if (qtype != kDnsTypeA) return DnsAnswerState::kOk;

    size_t off = kDnsHeaderLen;
    if (!dnsSkipName(a, alen, off, &off)) return DnsAnswerState::kOk;
    off += 4;  // QTYPE + QCLASS
    for (uint16_t i = 0; i < ah.an; ++i) {
        uint16_t type = 0;
        uint16_t rclass = 0;
        uint16_t rdlen = 0;
        size_t rdata = 0;
        if (!dnsSkipRecord(a, alen, &off, &type, &rclass, &rdlen, &rdata)) {
            break;  // хвост не разобрали — форма уже проверена, отдаём
        }
        if (type == kDnsTypeA && rclass == kDnsClassIn && rdlen == 4 &&
            dnsIpLooksBlocked(a + rdata)) {
            return DnsAnswerState::kPoisoned;
        }
    }
    return DnsAnswerState::kOk;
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
        // Счётчики для трассы LZ_TUN_TRACE=1 (в обычной работе только растут).
        uint64_t app_bytes = 0;        // приложение → цепочка
        uint64_t chain_bytes = 0;      // цепочка → приложение
        uint32_t app_segs = 0;         // сегментов данных от приложения
        uint32_t chain_reads = 0;      // вызовов tcpRead, вернувших данные
        uint32_t sndbuf_zero = 0;      // раз, когда у lwIP не было места в sndbuf
        uint32_t write_chunks = 0;     // удачных tcp_write кусков
        uint32_t err_mem = 0;          // ERR_MEM от tcp_write
        uint32_t chain_writes = 0;     // передач данных в цепочку
        uint32_t chain_bp = 0;         // отказов tcpWrite (backpressure)
        uint64_t created_ms = 0;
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

    // ---- трасса LZ_TUN_TRACE=1 -------------------------------------------
    bool trace_on = false;
    uint32_t trace_tcp_in = 0;   // сколько TCP-пакетов уже попало в трассу
    uint32_t trace_tcp_out = 0;
    uint32_t trace_udp_in = 0;
    uint32_t trace_dropped = 0;
    uint32_t trace_state_ms = 0;  // время последней сводки состояний TCP
    void tracef(const char* fmt, ...);
    // Строка о TCP-пакете (dir="in"/"out"): адреса/порты, флаги, seq/ack,
    // окно, длина полезной нагрузки. Не-TCP пакеты не печатает.
    void tracePacket(const char* dir, const uint8_t* packet, int len);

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
    // Локальный перехват DNS: AAAA → пустой NOERROR без цепочки. true —
    // ответ собран в dns_answer (длина в *out_len); false — запрос надо
    // резолвить через resolveDns().
    bool dnsMakeLocalReply(const uint8_t* query, size_t len, size_t* out_len);
    // Проверка ответа цепочки (ID/QR/вопрос/подмена A). false — ответ
    // отдавать нельзя; счётчики dns_bad_answer/dns_poisoned ведутся здесь.
    bool dnsCheckChainReply(const uint8_t* query, size_t len, int answer_len);
    // Быстрый SERVFAIL в dns_answer. 0 — запрос настолько битый, что даже
    // заголовок скопировать нельзя (молчим, как и раньше).
    size_t dnsMakeFailureReply(const uint8_t* query, size_t len);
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
// Трасса LZ_TUN_TRACE=1
// --------------------------------------------------------------------------
void Stack::Impl::tracef(const char* fmt, ...)
{
    if (!trace_on || cb == nullptr) {
        return;
    }
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    cb->trace(buf);
}

void Stack::Impl::tracePacket(const char* dir, const uint8_t* packet, int len)
{
    if (!trace_on || cb == nullptr || packet == nullptr || len < 20) return;
    if ((packet[0] >> 4) != 4 || packet[9] != kProtoTcp) return;
    const size_t ihl = static_cast<size_t>(packet[0] & 0x0F) * 4;
    if (ihl < 20 || len < static_cast<int>(ihl + 20)) return;
    const uint16_t total_len = readBe16(packet + 2);
    const uint16_t sport = readBe16(packet + ihl);
    const uint16_t dport = readBe16(packet + ihl + 2);
    const uint32_t seq = (static_cast<uint32_t>(packet[ihl + 4]) << 24) |
                         (static_cast<uint32_t>(packet[ihl + 5]) << 16) |
                         (static_cast<uint32_t>(packet[ihl + 6]) << 8) |
                         static_cast<uint32_t>(packet[ihl + 7]);
    const uint32_t ack = (static_cast<uint32_t>(packet[ihl + 8]) << 24) |
                         (static_cast<uint32_t>(packet[ihl + 9]) << 16) |
                         (static_cast<uint32_t>(packet[ihl + 10]) << 8) |
                         static_cast<uint32_t>(packet[ihl + 11]);
    const uint8_t flags = packet[ihl + 13];
    const uint16_t wnd = readBe16(packet + ihl + 14);
    const size_t doff = static_cast<size_t>(packet[ihl + 12] >> 4) * 4;
    const size_t dlen =
        (total_len >= ihl + doff && total_len <= static_cast<uint16_t>(len))
            ? static_cast<size_t>(total_len) - ihl - doff
            : 0;
    char fl[9];
    std::snprintf(fl, sizeof(fl), "%s%s%s%s",
                  (flags & 0x02) ? "S" : "", (flags & 0x10) ? "A" : "",
                  (flags & 0x01) ? "F" : "", (flags & 0x04) ? "R" : "");
    // Не спамим: первые 240 пакетов каждого направления — целиком, дальше
    // только управляющие (SYN/FIN/RST), по ним видно ретрансмиты/закрытие.
    uint32_t& counter = (dir[0] == 'i') ? trace_tcp_in : trace_tcp_out;
    const bool control = (flags & 0x07) != 0;
    if (++counter > 240 && !control) return;
    char src[16];
    char dst[16];
    std::snprintf(src, sizeof(src), "%u.%u.%u.%u", packet[12], packet[13],
                  packet[14], packet[15]);
    std::snprintf(dst, sizeof(dst), "%u.%u.%u.%u", packet[16], packet[17],
                  packet[18], packet[19]);
    tracef("tcp %s %s:%u>%s:%u flags=%s seq=%u ack=%u wnd=%u len=%u",
           dir, src, static_cast<unsigned>(sport), dst,
           static_cast<unsigned>(dport), fl, static_cast<unsigned>(seq),
           static_cast<unsigned>(ack), static_cast<unsigned>(wnd),
           static_cast<unsigned>(dlen));
}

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
    trace_on = std::getenv("LZ_TUN_TRACE") != nullptr;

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
    tracef("stack init mtu=%d (TCP_MSS=%d TCP_WND=%d TCP_SND_BUF=%d "
           "IP_FRAG=%d)",
           mtu, TCP_MSS, TCP_WND, TCP_SND_BUF, IP_FRAG);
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
        if (trace_on && ++trace_dropped <= 60) {
            tracef("drop out: очередь TUN переполнена (пакетов %u, %u байт)",
                   static_cast<unsigned>(outq.size()),
                   static_cast<unsigned>(outq_bytes));
        }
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
    if (trace_on) {
        tracePacket("out", packet.data(), static_cast<int>(packet.size()));
    }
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
        if (trace_on && ++trace_dropped <= 60) {
            tracef("drop in: битый total_len %u (len %d)", total_len, len);
        }
        ++stats.dropped_in;
        if (!selftest) ++stats.dropped_bad;
        return;
    }
    if (trace_on) tracePacket("in", packet, total_len);
    if (!ipChecksumOk(packet, ihl)) {
        if (trace_on && ++trace_dropped <= 60) {
            tracef("drop in: неверная IP-контрольная сумма (протокол %u, %d б)",
                   packet[9], total_len);
        }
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
    c->created_ms = sys_now();
    c->last_ms = c->created_ms;
    c->pcb = pcb;

    const uint16_t target_port = pcb->local_port;
    if (trace_on) {
        tracef("accept id=%u target=%s:%u state=%d mss=%u rcv_wnd=%u "
               "snd_wnd=%u",
               c->id, ip4ToString(pcb->local_ip).c_str(),
               static_cast<unsigned>(target_port), static_cast<int>(pcb->state),
               static_cast<unsigned>(pcb->mss),
               static_cast<unsigned>(pcb->rcv_wnd),
               static_cast<unsigned>(pcb->snd_wnd));
    }
    if (target_port == 53) {
        c->kind = Kind::kDns;
    } else {
        c->kind = Kind::kChain;
        TcpFlow* chain = nullptr;
        const std::string host = ip4ToString(pcb->local_ip);
        // Приложение в TUN — это удалённая сторона соединения (10.77.0.2:port).
        // По этой паре клиент находит процесс и применяет правила по программам.
        const uint32_t app_ip = ip4_addr_get_u32(ip_2_ip4(&pcb->remote_ip));
        const uint16_t app_port = pcb->remote_port;
        ++stats.cb_open_tcp;
        if (!cb->openTcpFrom(host, target_port, app_ip, app_port, chain) ||
            chain == nullptr) {
            if (trace_on) {
                tracef("accept id=%u: openTcp не открыл поток — RST", c->id);
            }
            delete c;
            tcp_abort(pcb);
            return ERR_ABRT;
        }
        ++stats.cb_open_tcp_ok;
        c->chain = chain;
        if (trace_on) {
            tracef("accept id=%u: цепочка открыта за %u мс", c->id,
                   static_cast<unsigned>(sys_now() - c->created_ms));
        }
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
        if (trace_on) {
            tracef("recv id=%u FIN от приложения (to_chain=%u, chain_eof=%d)",
                   c->id, static_cast<unsigned>(c->to_chain.size()),
                   c->chain_eof ? 1 : 0);
        }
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
        if (trace_on) {
            tracef("recv id=%u: буфер приложение→цепочка переполнен (%u+%u) — "
                   "RST", c->id, static_cast<unsigned>(c->to_chain.size()),
                   static_cast<unsigned>(len));
        }
        pbuf_free(p);
        closeTcpFlow(c, true);
        return ERR_ABRT;
    }
    ++c->app_segs;
    c->app_bytes += len;
    if (trace_on && (c->app_segs <= 24 || c->app_segs % 16 == 0)) {
        tracef("recv id=%u app→chain %u байт (сегм #%u, rcv_wnd=%u)",
               c->id, static_cast<unsigned>(len),
               static_cast<unsigned>(c->app_segs),
               static_cast<unsigned>(pcb->rcv_wnd));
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
    if (trace_on && !c->to_chain.empty() && c->app_segs % 16 == 1) {
        tracef("recv id=%u: цепочка не приняла всё, в буфере %u байт "
               "(backpressure)", c->id,
               static_cast<unsigned>(c->to_chain.size()));
    }
    return ERR_OK;
}

err_t Stack::Impl::handleSent(TcpConn* c, struct tcp_pcb* pcb, u16_t len)
{
    (void)pcb;
    if (c == nullptr || !up || c->pcb == nullptr) {
        return ERR_OK;
    }
    c->last_ms = sys_now();
    const uint32_t id = c->id;
    if (trace_on) {
        tracef("sent id=%u: приложение подтвердило %u байт (to_app=%u, "
               "snd_wnd=%u)", c->id, static_cast<unsigned>(len),
               static_cast<unsigned>(c->to_app.size()),
               static_cast<unsigned>(c->pcb->snd_wnd));
    }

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
    // PCB уже освобождён lwIP: трогать его нельзя.
    if (c == nullptr) {
        return;
    }
    c->pcb = nullptr;
    if (trace_on) {
        tracef("tcp_err id=%u: ошибка lwIP %d — закрываю поток", c->id,
               static_cast<int>(err));
    }
    closeTcpFlow(c, true);
}

void Stack::Impl::closeTcpFlow(TcpConn* c, bool abort)
{
    if (c == nullptr) {
        return;
    }
    if (trace_on) {
        tracef("close id=%u (%s): app→chain %llu б, chain→app %llu б, "
               "сегм %u, sndbuf0 %u, err_mem %u, backpressure %u, "
               "app_fin=%d chain_eof=%d, жил %u мс",
               c->id, abort ? "RST" : "FIN",
               static_cast<unsigned long long>(c->app_bytes),
               static_cast<unsigned long long>(c->chain_bytes),
               static_cast<unsigned>(c->app_segs),
               static_cast<unsigned>(c->sndbuf_zero),
               static_cast<unsigned>(c->err_mem),
               static_cast<unsigned>(c->chain_bp), c->app_fin ? 1 : 0,
               c->chain_eof ? 1 : 0,
               static_cast<unsigned>(sys_now() - c->created_ms));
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
            ++c->sndbuf_zero;
            if (trace_on && c->sndbuf_zero <= 8) {
                tracef("flush id=%u: sndbuf=0 (to_app=%u, snd_wnd=%u, mss=%u) — "
                       "ждём ACK", c->id,
                       static_cast<unsigned>(c->to_app.size()),
                       static_cast<unsigned>(c->pcb->snd_wnd),
                       static_cast<unsigned>(c->pcb->mss));
            }
            break;
        }
        size_t chunk = std::min<size_t>(c->to_app.size(), space);
        chunk = std::min<size_t>(chunk, 16384);
        const err_t err =
            tcp_write(c->pcb, c->to_app.ptr(), static_cast<u16_t>(chunk),
                      TCP_WRITE_FLAG_COPY);
        if (err == ERR_OK) {
            ++c->write_chunks;
            c->to_app.consume(chunk);
            c->chain_bytes += chunk;
            c->last_ms = sys_now();
            wrote = true;
            if (trace_on && (c->write_chunks <= 12 ||
                             c->write_chunks % 32 == 0 || chunk > 1024)) {
                tracef("flush id=%u: tcp_write %u байт (кусок #%u, "
                       "to_app=%u, snd_wnd=%u)",
                       c->id, static_cast<unsigned>(chunk),
                       static_cast<unsigned>(c->write_chunks),
                       static_cast<unsigned>(c->to_app.size()),
                       static_cast<unsigned>(c->pcb->snd_wnd));
            }
        } else if (err == ERR_MEM) {
            ++c->err_mem;
            if (trace_on && c->err_mem <= 8) {
                tracef("flush id=%u: tcp_write ERR_MEM (chunk=%u, to_app=%u)",
                       c->id, static_cast<unsigned>(chunk),
                       static_cast<unsigned>(c->to_app.size()));
            }
            break;
        } else {
            if (trace_on) {
                tracef("flush id=%u: tcp_write ошибка %d — RST", c->id,
                       static_cast<int>(err));
            }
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
            ++c->chain_bp;
            if (trace_on && c->chain_bp <= 8) {
                tracef("chain id=%u: tcpWrite не принял %u байт (в буфере %u) "
                       "— ждём", c->id, static_cast<unsigned>(chunk),
                       static_cast<unsigned>(c->to_chain.size()));
            }
            break;  // backpressure: окно приложению не откроем
        }
        ++c->chain_writes;
        c->to_chain.consume(chunk);
        acked += static_cast<uint32_t>(chunk);
        c->last_ms = sys_now();
    }
    if (acked > 0) {
        if (trace_on && c->chain_writes <= 12) {
            tracef("chain id=%u: в цепочку %u байт (передача #%u)",
                   c->id, acked, static_cast<unsigned>(c->chain_writes));
        }
        if (c->pcb != nullptr) {
            uint32_t left = acked;
            while (left > 0) {
                const u16_t part = static_cast<u16_t>(
                    std::min<uint32_t>(left, 65535u));
                tcp_recved(c->pcb, part);
                left -= part;
            }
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
            if (trace_on) {
                tracef("chain id=%u: EOF цепочки (to_app=%u)", c->id,
                       static_cast<unsigned>(c->to_app.size()));
            }
            TcpFlow* chain = c->chain;
            c->chain = nullptr;
            c->chain_eof = true;
            cb->tcpClose(chain);
            return flushToApp(c);
        }
        const int got = std::min(n, cap);
        ++c->chain_reads;
        c->chain_bytes += static_cast<uint64_t>(got);
        if (trace_on && (c->chain_reads <= 12 || c->chain_reads % 64 == 0 ||
                         got > 1024)) {
            tracef("chain id=%u: tcpRead %d байт (чтение #%u, to_app=%u)",
                   c->id, got, static_cast<unsigned>(c->chain_reads),
                   static_cast<unsigned>(c->to_app.size()));
        }
        c->to_app.append(buf, static_cast<size_t>(got));
        c->last_ms = sys_now();
        if (!flushToApp(c)) {
            return false;
        }
        if (tcp.count(id) == 0) {
            return false;
        }
    }
    if (trace_on && c->to_app.size() >= kMaxBufferedToApp) {
        tracef("chain id=%u: буфер цепочка→приложение полон (%u) — "
               "не читаем цепочку", c->id,
               static_cast<unsigned>(c->to_app.size()));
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
        size_t resp_len = 0;
        size_t local_len = 0;
        if (trace_on) {
            tracef("dns tcp id=%u: запрос %u байт", c->id,
                   static_cast<unsigned>(qlen));
        }
        if (dnsMakeLocalReply(query, qlen, &local_len)) {
            // AAAA: пустой NOERROR, в цепочку не ходим (см. блок «DNS»).
            ++stats.dns_aaaa_empty;
            resp_len = local_len;
        } else {
            ++stats.cb_dns;
            int rc = cb->resolveDns(query, static_cast<int>(qlen),
                                    dns_answer.data(),
                                    static_cast<int>(dns_answer.size()));
            if (rc < 0 || rc > static_cast<int>(dns_answer.size())) {
                rc = 0;
            }
            if (rc > 0 && dnsCheckChainReply(query, qlen, rc)) {
                ++stats.cb_dns_ok;
                resp_len = static_cast<size_t>(rc);
            } else {
                if (rc > 0) ++stats.dns_bad_answer;
                resp_len = dnsMakeFailureReply(query, qlen);
                if (resp_len > 0) ++stats.dns_servfail;
            }
        }
        if (resp_len == 0) {
            c->dns_rx.erase(c->dns_rx.begin(),
                            c->dns_rx.begin() + static_cast<ptrdiff_t>(2 + qlen));
            continue;
        }

        // Ответ в TCP-DNS идёт с двухбайтовым префиксом длины (RFC 1035 4.2.2).
        std::vector<uint8_t> frame(2 + resp_len);
        frame[0] = static_cast<uint8_t>((resp_len >> 8) & 0xFF);
        frame[1] = static_cast<uint8_t>(resp_len & 0xFF);
        std::memcpy(frame.data() + 2, dns_answer.data(), resp_len);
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
        if (trace_on && ++trace_dropped <= 60) {
            tracef("drop udp: нельзя отправить %u байт от %s:%u",
                   static_cast<unsigned>(len),
                   ip4ToString(src_addr).c_str(),
                   static_cast<unsigned>(src_port));
        }
        return;
    }
    struct pbuf* p = pbuf_alloc(PBUF_TRANSPORT, static_cast<u16_t>(len),
                                PBUF_RAM);
    if (p == nullptr) {
        if (trace_on && ++trace_dropped <= 60) {
            tracef("drop udp: pbuf_alloc(%u) не удался",
                   static_cast<unsigned>(len));
        }
        return;
    }
    if (pbuf_take(p, data, static_cast<u16_t>(len)) != ERR_OK) {
        pbuf_free(p);
        return;
    }
    // Спуф источника: датаграмма приложению должна выглядеть пришедшей с
    // target-адреса/порта.
    udp_tx->local_port = src_port;
    const err_t err =
        udp_sendto_if_src(udp_tx, p, &dst_addr, dst_port, &netif_storage,
                          &src_addr);
    if (trace_on && err != ERR_OK && ++trace_dropped <= 60) {
        tracef("drop udp: udp_sendto_if_src(%s:%u>%s:%u) ошибка %d",
               ip4ToString(src_addr).c_str(), static_cast<unsigned>(src_port),
               ip4ToString(dst_addr).c_str(), static_cast<unsigned>(dst_port),
               static_cast<int>(err));
    }
    pbuf_free(p);
}

// AAAA → пустой NOERROR без цепочки. Всё остальное (A, прочие типы, ответы,
// нестандартные opcode) уходит в resolveDns, как раньше.
bool Stack::Impl::dnsMakeLocalReply(const uint8_t* query, size_t len,
                                    size_t* out_len)
{
    if (out_len) *out_len = 0;
    DnsHead h;
    if (!dnsReadHead(query, len, &h)) return false;
    if ((h.flags & kDnsFlagQr) != 0) return false;         // это ответ, не запрос
    if ((h.flags & kDnsMaskOpcode) != 0) return false;     // только обычный query
    if (h.qd != 1) return false;
    uint16_t qtype = 0;
    uint16_t qclass = 0;
    if (!dnsReadQuestion(query, len, h, &qtype, &qclass, nullptr)) return false;
    if (qtype != kDnsTypeAaaa) return false;
    const size_t n = dnsBuildReply(query, len, kDnsRcodeNoError,
                                   dns_answer.data(), dns_answer.size());
    if (n == 0) return false;
    if (out_len) *out_len = n;
    return true;
}

bool Stack::Impl::dnsCheckChainReply(const uint8_t* query, size_t len,
                                     int answer_len)
{
    if (answer_len <= 0) return false;
    const DnsAnswerState st =
        dnsValidateAnswer(query, len, dns_answer.data(),
                          static_cast<size_t>(answer_len));
    if (st == DnsAnswerState::kOk) return true;
    if (st == DnsAnswerState::kPoisoned) ++stats.dns_poisoned;
    return false;
}

size_t Stack::Impl::dnsMakeFailureReply(const uint8_t* query, size_t len)
{
    return dnsBuildReply(query, len, kDnsRcodeServFail, dns_answer.data(),
                         dns_answer.size());
}

void Stack::Impl::handleDnsUdp(const ip4_addr_t& dst_addr, uint16_t dst_port,
                               const ip4_addr_t& src_addr, uint16_t src_port,
                               const uint8_t* query, size_t len)
{
    ++stats.dns_requests;
    if (trace_on) {
        tracef("dns query от %s:%u, %u байт, id=0x%04x",
               ip4ToString(src_addr).c_str(), static_cast<unsigned>(src_port),
               static_cast<unsigned>(len),
               len >= 2 ? static_cast<unsigned>(readBe16(query)) : 0u);
    }
    size_t local_len = 0;
    if (dnsMakeLocalReply(query, len, &local_len)) {
        // AAAA: IPv6 стек не обслуживает — сразу пустой NOERROR, без цепочки
        // (иначе Windows берёт IPv6-адрес и виснет на соединении).
        ++stats.dns_aaaa_empty;
        if (trace_on) {
            tracef("dns AAAA локальный ответ %u байт → %s:%u",
                   static_cast<unsigned>(local_len),
                   ip4ToString(src_addr).c_str(),
                   static_cast<unsigned>(src_port));
        }
        sendUdpFrom(dst_addr, dst_port, src_addr, src_port, dns_answer.data(),
                    local_len);
        return;
    }
    ++stats.cb_dns;
    int rc = cb->resolveDns(query, static_cast<int>(len), dns_answer.data(),
                            static_cast<int>(dns_answer.size()));
    if (rc < 0 || rc > static_cast<int>(dns_answer.size())) {
        rc = 0;
    }
    if (rc > 0 && dnsCheckChainReply(query, len, rc)) {
        ++stats.cb_dns_ok;
        if (trace_on) {
            tracef("dns ответ цепочки %d байт → %s:%u",
                   rc, ip4ToString(src_addr).c_str(),
                   static_cast<unsigned>(src_port));
        }
        sendUdpFrom(dst_addr, dst_port, src_addr, src_port, dns_answer.data(),
                    static_cast<size_t>(rc));
        return;
    }
    if (rc > 0) ++stats.dns_bad_answer;
    // SERVFAIL: и когда цепочка не ответила, и когда её ответ не прошёл
    // проверку (чужой ID/вопрос или подмена-заглушка). Приложение получает
    // ошибку сразу и не ждёт таймаут/чужой адрес.
    const size_t resp_len = dnsMakeFailureReply(query, len);
    if (resp_len == 0) {
        if (trace_on) {
            tracef("dns: битый запрос (%u байт) — молчу",
                   static_cast<unsigned>(len));
        }
        return;  // совсем битый запрос — молчим, как и раньше
    }
    ++stats.dns_servfail;
    if (trace_on) {
        tracef("dns SERVFAIL %u байт → %s:%u (цепочка: rc=%d)", 
               static_cast<unsigned>(resp_len),
               ip4ToString(src_addr).c_str(),
               static_cast<unsigned>(src_port), rc);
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

    if (trace_on && ++trace_udp_in <= 240) {
        tracef("udp in %s:%u>%s:%u len=%u",
               ip4ToString(src_ip).c_str(), static_cast<unsigned>(src_port),
               ip4ToString(dst_ip).c_str(), static_cast<unsigned>(dst_port),
               static_cast<unsigned>(len));
    }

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
        // Как и для TCP, отдаём адрес приложения: по нему клиент находит
        // программу-отправителя для правил обхода.
        if (!cb->openUdpFrom(ip4ToString(dst_ip), dst_port,
                             ip4_addr_get_u32(&src_ip), src_port, chain) ||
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

    if (trace_on && sys_now() - trace_state_ms >= 1000) {
        trace_state_ms = sys_now();
        tracef("state: tcp=%u udp=%u pkt_in=%llu pkt_out=%llu drop_in=%llu "
               "drop_out=%llu",
               static_cast<unsigned>(tcp.size()),
               static_cast<unsigned>(udp.size()),
               static_cast<unsigned long long>(stats.packets_in),
               static_cast<unsigned long long>(stats.packets_out),
               static_cast<unsigned long long>(stats.dropped_in),
               static_cast<unsigned long long>(stats.dropped_out));
        int shown = 0;
        for (auto& kv : tcp) {
            TcpConn* c = kv.second;
            if (c->pcb == nullptr) continue;
            tracef("state id=%u target=%s:%u lwip_state=%d to_app=%u "
                   "to_chain=%u sndbuf=%u snd_wnd=%u rcv_wnd=%u "
                   "app→chain=%llu chain→app=%llu",
                   c->id, ip4ToString(c->pcb->local_ip).c_str(),
                   static_cast<unsigned>(c->pcb->local_port),
                   static_cast<int>(c->pcb->state),
                   static_cast<unsigned>(c->to_app.size()),
                   static_cast<unsigned>(c->to_chain.size()),
                   static_cast<unsigned>(tcp_sndbuf(c->pcb)),
                   static_cast<unsigned>(c->pcb->snd_wnd),
                   static_cast<unsigned>(c->pcb->rcv_wnd),
                   static_cast<unsigned long long>(c->app_bytes),
                   static_cast<unsigned long long>(c->chain_bytes));
            if (++shown >= 8) break;
        }
        if (shown == 0) tracef("state: активных TCP-потоков нет");
    }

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
