// Лазейка: точка входа сервера узла.
//
// Сам монолит разложен по модулям (см. docs/РАЗРАБОТКА.md):
//   app        — общее состояние процесса и журнал;
//   util       — строки, время, JSON-буфер;
//   logging    — уровни и записи журнала;
//   sysinfo    — сведения об узле и гео;
//   net        — адреса, сокеты, обратный прокси;
//   sessions   — cookie-сессии и ограничение входов;
//   filters    — списки фильтра адресов;
//   profiles   — профили маскировки и паддинг;
//   cover      — маскировочные ответы без ключа;
//   tls_shaper — шейпер TLS-записей;
//   chains     — цепочки, слоты, счётчики;
//   http_server — HTTP/1.1, маршрутизация, управляющий порт;
//   admin_api  — админ-API и история;
//   portal     — страницы кабинета и QR;
//   update     — версия, выпуск и самообновление;
//   proxy_h2   — HTTP/2-сервер цепочек.
//
// Здесь остаются только приём соединений на двух портах, TLS-рукопожатие и
// запуск службы: всё остальное живёт в своих модулях.
#include "admin_api.hpp"
#include "app.hpp"
#include "chains.hpp"
#include "cover.hpp"
#include "crypto.hpp"
#include "filters.hpp"
#include "http_server.hpp"
#include "logging.hpp"
#include "net.hpp"
#include "portal.hpp"
#include "profiles.hpp"
#include "proxy_h2.hpp"
#include "sessions.hpp"
#include "store.hpp"
#include "sysinfo.hpp"
#include "tls_shaper.hpp"
#include "update.hpp"
#include "util.hpp"

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>

namespace mpx {
namespace {

std::string ssl_error_text() {
    unsigned long e = ERR_get_error();
    if (!e) return "соединение закрыто";
    char buf[256] = {};
    ERR_error_string_n(e, buf, sizeof(buf));
    return trim(buf);
}

// Одно TLS-соединение: рукопожатие, выбор h2/http1.1 по ALPN и передача в
// соответствующий обработчик. Поток создаётся на каждое соединение.
//
// Перед TLS сервер ведёт себя как обычный HTTPS-веб-сервер: сначала смотрит
// первые байты, и только если это ClientHello — зовёт SSL_accept. Так на
// TCP-пробы без TLS (сканеры, случайные клиенты) не уходит 7-байтный
// TLS-алерт, который сразу выдаёт сервер с TLS на нестандартном порту.
constexpr int kHandshakeTimeoutSec = 10;

std::string http_date_utc() {
    const std::time_t now = std::time(nullptr);
    std::tm tm{};
    gmtime_r(&now, &tm);
    char buf[64] = {};
    std::strftime(buf, sizeof(buf), "%a, %d %b %Y %H:%M:%S GMT", &tm);
    return buf;
}

// Слить необработанные байты перед close: иначе ядро отвечает RST, а не FIN.
void drain_input(int fd) {
    char tmp[4096];
    for (int i = 0; i < 64; i++) {
        const ssize_t n = ::recv(fd, tmp, sizeof(tmp), MSG_DONTWAIT);
        if (n <= 0) break;
    }
}

// Ответ на обычный HTTP-запрос, пришедший на TLS-порт: так же, как nginx
// отвечает на «плоский» HTTP на HTTPS-порту — 400 в открытом виде.
void send_plain_http_400(int fd) {
    const std::string body =
        "<html>\r\n<head><title>400 Bad Request</title></head>\r\n<body>\r\n"
        "<center><h1>400 Bad Request</h1></center>\r\n"
        "<center>The plain HTTP request was sent to HTTPS port</center>\r\n"
        "<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n";
    const std::string resp = "HTTP/1.1 400 Bad Request\r\nServer: nginx\r\nDate: " + http_date_utc() +
                             "\r\nContent-Type: text/html\r\nContent-Length: " +
                             std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
    size_t off = 0;
    while (off < resp.size()) {
        const ssize_t n = ::send(fd, resp.data() + off, resp.size() - off, MSG_NOSIGNAL);
        if (n <= 0) break;
        off += (size_t)n;
    }
    ::shutdown(fd, SHUT_WR);
}

// Начинается ли открытый запрос с метода HTTP.
bool starts_with_http_method(const unsigned char* b, int n) {
    static const char* const kMethods[] = {"GET ",     "POST ",  "HEAD ", "PUT ",    "DELETE ",
                                           "OPTIONS ", "PATCH ", "TRACE ", "CONNECT "};
    for (const char* m : kMethods) {
        const size_t len = std::strlen(m);
        if ((size_t)n >= len && std::memcmp(b, m, len) == 0) return true;
    }
    return false;
}

// Похоже ли начало на TLS ClientHello: заголовок записи и заголовок
// сообщения согласованы. Мусор от сканера до SSL_accept не доходит.
bool looks_like_client_hello(const unsigned char* b, int n) {
    if (n < 9) return false;
    if (b[0] != 0x16 || b[1] != 0x03 || b[2] > 0x04) return false;
    if (b[5] != 0x01) return false;  // handshake type = client_hello
    const int rec = (b[3] << 8) | b[4];
    const int hs = (b[6] << 16) | (b[7] << 8) | b[8];
    return rec >= 41 && rec <= 18432 && hs >= 41 && hs + 4 <= rec;
}

// Имя сервера (SNI) из ClientHello. Пустая строка — расширения нет или
// заголовок пришёл не целиком. Нужно фильтру заглушки: по имени решается,
// отвечать ли вообще.
std::string client_hello_sni(const unsigned char* b, int n) {
    size_t i = 5;  // заголовок записи TLS (5 байт)
    if (n < 9 || b[i] != 0x01) return {};
    const size_t hs_len = ((size_t)b[i + 1] << 16) | ((size_t)b[i + 2] << 8) | b[i + 3];
    i += 4;
    const size_t hs_end = std::min((size_t)n, i + hs_len);
    i += 2 + 32;  // версия клиента и случайные 32 байта
    if (i >= hs_end) return {};
    i += 1 + (size_t)b[i];  // идентификатор сессии
    if (i + 2 > hs_end) return {};
    i += 2 + (((size_t)b[i] << 8) | b[i + 1]);  // наборы шифров
    if (i + 1 > hs_end) return {};
    i += 1 + (size_t)b[i];  // методы сжатия
    if (i + 2 > hs_end) return {};
    const size_t ext_end = std::min(hs_end, i + 2 + (((size_t)b[i] << 8) | b[i + 1]));
    i += 2;
    while (i + 4 <= ext_end) {
        const unsigned type = ((unsigned)b[i] << 8) | b[i + 1];
        const size_t len = ((size_t)b[i + 2] << 8) | b[i + 3];
        i += 4;
        if (i + len > ext_end) return {};
        if (type == 0x0000 && len >= 5) {
            // server_name: список, тип записи 0 — имя хоста.
            const size_t name_len = ((size_t)b[i + 3] << 8) | b[i + 4];
            if (b[i + 2] != 0 || 5 + name_len > len) return {};
            return std::string((const char*)b + i + 5, name_len);
        }
        i += len;
    }
    return {};
}

// Ждём первые байты и решаем, звать ли SSL_accept. Не-TLS данные
// обрабатываем здесь же. false — соединение уже закрыто.
bool tls_preface_ok(int fd, std::string* sni) {
    // Буфера хватает на обычный ClientHello: имя сервера лежит в первых
    // расширениях, а весь заголовок записи читать не нужно.
    unsigned char buf[2048] = {};
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(kHandshakeTimeoutSec);
    int n = 0;
    for (;;) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                              deadline - std::chrono::steady_clock::now()).count();
        if (left <= 0) return false;  // тишина — закрываем молча, как веб-сервер
        pollfd p{fd, POLLIN, 0};
        const int r = ::poll(&p, 1, (int)left);
        if (r == 0) return false;
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        const int peeked = (int)::recv(fd, buf, sizeof(buf), MSG_PEEK);
        if (peeked <= 0) return false;  // клиент закрыл соединение
        if (buf[0] != 0x16) {
            n = peeked;
            break;  // это не TLS
        }
        // Ждём запись целиком (или сколько влезло в буфер): обрывок
        // ClientHello не даёт разобрать ни SNI, ни согласованность заголовков.
        int want = 9;
        if (peeked >= 5) {
            want = ((int)buf[3] << 8 | buf[4]) + 5;
            if (want > (int)sizeof(buf)) want = (int)sizeof(buf);
        }
        if (peeked >= want) {
            n = peeked;
            break;
        }
        // Пришла часть заголовка записи. Байты уже в очереди, poll не уснёт,
        // поэтому ждём остаток малыми шагами, а не крутимся вхолостую.
        if (peeked == n) std::this_thread::sleep_for(std::chrono::milliseconds(5));
        n = peeked;
    }
    if (buf[0] != 0x16) {
        if (starts_with_http_method(buf, n)) {
            send_plain_http_400(fd);
            G->log_debug("TLS: HTTP-запрос в открытом виде с " + req_ip + ", ответ 400");
        } else {
            G->log_debug("TLS: проба без TLS с " + req_ip + ", соединение закрыто");
        }
        drain_input(fd);
        return false;
    }
    if (!looks_like_client_hello(buf, n)) {
        G->log_debug("TLS: не ClientHello с " + req_ip + ", соединение закрыто");
        drain_input(fd);
        return false;
    }
    if (sni) *sni = client_hello_sni(buf, n);
    return true;
}

void tls_client(SSL_CTX* ctx, int fd) {
    refresh_cookie.clear();
    req_ip = peer_ip(fd);
    // Фильтр заглушки, первая половина: адрес клиента (IP, CIDR, страна).
    // Не прошёл — молчим, как закрытый порт: не отдаём сертификат, ничего не
    // отправляем. Недренированная очередь заставляет ядро ответить RST — то,
    // что и делает порт, на котором никто не слушает.
    std::string why;
    if (!cover_filter_pass_ip(req_ip, &why)) {
        G->log_debug("Фильтр заглушки: " + why + ", соединение закрыто (" + req_ip + ")");
        ::close(fd);
        return;
    }
    std::string sni;
    if (!tls_preface_ok(fd, &sni)) {
        ::close(fd);
        return;
    }
    // Вторая половина: доменное имя из SNI.
    if (!cover_filter_pass_name(sni, &why)) {
        G->log_debug("Фильтр заглушки: " + why + ", соединение закрыто (" + req_ip + ")");
        ::close(fd);
        return;
    }
    // Рукопожатие тоже с ограничением по времени: медленный или молчащий
    // клиент не держит поток вечно.
    struct timeval tv{};
    tv.tv_sec = kHandshakeTimeoutSec;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    SSL* ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    if (SSL_accept(ssl) != 1) {
        // Сканеры и оборванные клиенты — обычное дело; это подробность, не сбой.
        G->log_debug("TLS: рукопожатие не удалось с " + req_ip + ": " + ssl_error_text());
        ERR_clear_error();
        SSL_free(ssl);
        ::close(fd);
        return;
    }
    ERR_clear_error();
    // Снимаем таймауты: дальше соединение живёт, пока клиент шлёт данные.
    tv = timeval{};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    const unsigned char* alpn = nullptr;
    unsigned int alpnlen = 0;
    SSL_get0_alpn_selected(ssl, &alpn, &alpnlen);
    const bool h2 = alpn && alpnlen == 2 && std::memcmp(alpn, "h2", 2) == 0;
    G->log_debug("TLS-соединение с " + req_ip + ": " + SSL_get_version(ssl) + ", " +
                 (h2 ? "h2" : "http/1.1"));
    if (h2) serve_h2(ssl, fd);
    else serve_h1(ssl);
    SSL_shutdown(ssl);
    SSL_free(ssl);
    ::close(fd);
}

// Единый TLS-профиль узла. По настройкам это обычный HTTPS-сервер: TLS 1.3
// и 1.2, только современные ECDHE-шифры в браузерном порядке, сессионные
// тикеты (resumption) и без renegotiation. Отдельного «туннельного» профиля
// нет — панель, кабинет, цепочки и обновления идут через один контекст.
SSL_CTX* make_tls_context(const std::string& data, std::string* error) {
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) {
        *error = "SSL_CTX_new: " + ssl_error_text();
        return nullptr;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_cipher_list(ctx,
                            "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
                            "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
                            "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305");
    SSL_CTX_set_ciphersuites(ctx,
                             "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:"
                             "TLS_CHACHA20_POLY1305_SHA256");
    SSL_CTX_set_options(ctx, SSL_OP_CIPHER_SERVER_PREFERENCE | SSL_OP_NO_RENEGOTIATION);
    // Возобновление сессий: TLS 1.3 — тикеты, TLS 1.2 — тикеты и кэш.
    // Браузер продолжает соединения без полного рукопожатия; сервер без
    // resumption — заметный признак не-веб-сервера.
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);
    SSL_CTX_set_session_id_context(ctx, (const unsigned char*)"myproxy-node", 12);
    SSL_CTX_set_timeout(ctx, 3600);
    SSL_CTX_sess_set_cache_size(ctx, 4096);
    SSL_CTX_set_num_tickets(ctx, 2);
    // ALPN: рекламируем только h2 — это протокол цепочек
    // (docs/протокол-общения.txt). Если клиент h2 не предложил, расширение
    // не выбираем, и клиент остаётся на HTTP/1.1 — так работают панель и
    // служебные проверки через curl; в ALPN http/1.1 при этом не значится.
    SSL_CTX_set_alpn_select_cb(
        ctx,
        [](SSL*, const unsigned char** out, unsigned char* outlen, const unsigned char* in,
           unsigned int inlen, void*) -> int {
            static const unsigned char kAlpn[] = "\x02h2";
            if (SSL_select_next_proto((unsigned char**)out, outlen, kAlpn,
                                      (unsigned int)sizeof(kAlpn) - 1, in, inlen) ==
                OPENSSL_NPN_NEGOTIATED)
                return SSL_TLSEXT_ERR_OK;
            return SSL_TLSEXT_ERR_NOACK;
        },
        nullptr);
    if (SSL_CTX_use_certificate_chain_file(ctx, (data + "/certs/server.crt").c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, (data + "/certs/server.key").c_str(), SSL_FILETYPE_PEM) !=
            1) {
        *error = "не удалось загрузить сертификат TLS из " + data + "/certs/";
        SSL_CTX_free(ctx);
        return nullptr;
    }
    return ctx;
}

// Слушающий сокет: "порт" или "адрес:порт".
int listen_on(const std::string& addr) {
    std::string host = "0.0.0.0";
    std::string port = addr;
    auto c = addr.rfind(':');
    if (c != std::string::npos) {
        host = addr.substr(0, c);
        port = addr.substr(c + 1);
        if (host.empty()) host = "0.0.0.0";
    }
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    sockaddr_in in{};
    in.sin_family = AF_INET;
    in.sin_port = htons((uint16_t)std::atoi(port.c_str()));
    inet_pton(AF_INET, host.c_str(), &in.sin_addr);
    if (bind(fd, (sockaddr*)&in, sizeof(in)) != 0 || listen(fd, 64) != 0) {
        if (G) G->add_log("critical", "Не удалось открыть порт " + addr + ": " + std::strerror(errno));
        else std::perror("listen");
        return -1;
    }
    return fd;
}

}  // namespace
}  // namespace mpx

int main(int argc, char** argv) {
    std::string data = "server-data", listen = ":18443", manage = "127.0.0.1:19090", web = "web", peer = "18443";
    std::string domain_flag, ip_flag;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if (a == "-data" && i + 1 < argc) data = argv[++i];
        else if (a == "-listen" && i + 1 < argc) listen = argv[++i];
        else if (a == "-manage" && i + 1 < argc) manage = argv[++i];
        else if (a == "-web" && i + 1 < argc) web = argv[++i];
        else if (a == "-peer-port" && i + 1 < argc) peer = argv[++i];
        else if (a == "-domain" && i + 1 < argc) domain_flag = argv[++i];
        else if (a == "-ip" && i + 1 < argc) ip_flag = argv[++i];
    }
    SSL_library_init();
    OpenSSL_add_ssl_algorithms();
    // Оборванный клиент не должен гасить процесс SIGPIPE во время SSL_write:
    // пишем в закрытый сокет часто, а служба должна переживать это.
    std::signal(SIGPIPE, SIG_IGN);
    static mpx::App app;
    mpx::G = &app;
    app.data_dir = data;
    app.web_root = web;
    app.peer_port = peer;
    if (!app.store.open(data + "/node.db")) {
        app.log_critical("Не удалось открыть базу узла " + data + "/node.db");
        return 1;
    }
    mpx::load_sessions();
    {
        std::string profiles = app.store.get("profiles", "http2_site,background_sync");
        if (profiles.find("background_sync") == std::string::npos) {
            if (profiles.find("http2_site") == std::string::npos) profiles = "http2_site,background_sync";
            else profiles += ",background_sync";
            app.store.set("profiles", profiles);
        }
    }
    if (app.store.get("server_id").empty()) {
        mpx::Bytes id = mpx::random_bytes(8);
        app.store.set("server_id", mpx::hex_encode(id.data(), id.size()));
    }
    if (app.store.get("domains").empty() && !domain_flag.empty()) app.store.set("domains", domain_flag);
    if (app.store.get("ips").empty() && !ip_flag.empty()) app.store.set("ips", ip_flag);
    if (app.store.get("public_port").empty()) app.store.set("public_port", peer);
    if (app.store.get("allow_relay").empty()) app.store.set("allow_relay", "1");
    if (app.store.get("allow_exit").empty()) app.store.set("allow_exit", "1");
    mpx::reload_filters();
    if (app.store.get("display_name").empty()) app.store.set("display_name", domain_flag.empty() ? "node" : domain_flag);
    // Первая строка журнала: имя узла, его адреса и время UTC — по ней в
    // journalctl видно, какой именно сервер пишет, даже если hostname машины
    // ничего не говорит.
    app.log_info(std::string("Сервер запущен: myproxy-server ") + mpx::kServerVersion +
                 ", имя " + mpx::trim(app.store.get("display_name", "node")) +
                 ", домены [" + mpx::trim(app.store.get("domains")) + "]" +
                 ", IP [" + mpx::trim(app.store.get("ips")) + "]" +
                 ", TLS " + listen + ", управление " + manage + ", данные " + data);
    // Один раз в журнал: как узел отвечает на трафик без ключа. На каждый
    // запрос не пишем, чтобы не засорять журнал.
    mpx::log_cover_config();
    if (app.store.get("admin_hash").empty()) {
        static const char* alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        mpx::Bytes raw = mpx::random_bytes(18);
        std::string pass;
        for (uint8_t b : raw) pass.push_back(alphabet[b % 57]);
        app.store.set_admin_password(pass);
        // Пароль печатаем только здесь: он одноразовый и нужен, чтобы войти
        // в только что поставленный узел. В кольцо журнала секрет не пишем.
        std::cerr << "admin password shown once: " << pass << "\n";
        app.log_warn("Пароль администратора не был задан; сгенерирован новый (показан один раз в консоли службы)");
    }
    std::string key = mpx::trim(mpx::read_file(data + "/management.key"));
    if (key.empty()) {
        key = mpx::hex_encode(mpx::random_bytes(24).data(), 24);
        std::ofstream out(data + "/management.key", std::ios::binary | std::ios::trunc);
        out << key;
    }
    app.mgmt_key = key;
    std::string tls_error;
    SSL_CTX* ctx = mpx::make_tls_context(data, &tls_error);
    if (!ctx) {
        app.log_critical("Не удалось подготовить TLS: " + tls_error);
        return 1;
    }
    int lfd = mpx::listen_on(listen);
    int mfd = mpx::listen_on(manage);
    if (lfd < 0 || mfd < 0) return 1;
    std::thread([mfd] {
        while (true) {
            int c = accept(mfd, nullptr, nullptr);
            if (c < 0) {
                if (errno != EINTR) mpx::G->add_log("error", std::string("Ошибка accept на порту управления: ") + std::strerror(errno));
                continue;
            }
            std::thread(mpx::plain_client, c).detach();
        }
    }).detach();
    std::thread([] {
        {
            QMutexLocker lock(&mpx::G->mu);
            mpx::G->rate_at = std::chrono::steady_clock::now();
            mpx::G->snap_up = mpx::G->total_up;
            mpx::G->snap_down = mpx::G->total_down;
        }
        while (true) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
            mpx::sample_rates();
        }
    }).detach();
    std::thread([] {
        while (true) {
            std::this_thread::sleep_for(std::chrono::seconds(15));
            auto now = std::chrono::steady_clock::now();
            size_t removed = 0;
            {
                QMutexLocker lock(&mpx::G->mu);
                for (auto it = mpx::G->chains.begin(); it != mpx::G->chains.end();) {
                    if (now - it->second.seen > std::chrono::seconds(150)) {
                        it = mpx::G->chains.erase(it);
                        removed++;
                    } else ++it;
                }
            }
            // Штатная уборка: пишем в подробный журнал только если что-то
            // действительно удалили, иначе каждые 15 секунд был бы шум.
            if (removed) mpx::G->log_debug("Чистка цепочек: удалено " + std::to_string(removed));
        }
    }).detach();
    while (true) {
        int c = accept(lfd, nullptr, nullptr);
        if (c < 0) {
            if (errno != EINTR) app.log_error(std::string("Ошибка accept на TLS-порту: ") + std::strerror(errno));
            continue;
        }
        std::thread(mpx::tls_client, ctx, c).detach();
    }
}
