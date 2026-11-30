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
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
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
void tls_client(SSL_CTX* ctx, int fd) {
    refresh_cookie.clear();
    req_ip = peer_ip(fd);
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
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    const unsigned char alpn[] = "\x02h2\x08http/1.1";
    SSL_CTX_set_alpn_select_cb(ctx, [](SSL*, const unsigned char** out, unsigned char* outlen, const unsigned char* in, unsigned int inlen, void*) -> int {
        if (SSL_select_next_proto((unsigned char**)out, outlen, (const unsigned char*)"\x02h2\x08http/1.1", 12, in, inlen) == OPENSSL_NPN_NEGOTIATED) return SSL_TLSEXT_ERR_OK;
        return SSL_TLSEXT_ERR_NOACK;
    }, nullptr);
    if (SSL_CTX_use_certificate_chain_file(ctx, (data + "/certs/server.crt").c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, (data + "/certs/server.key").c_str(), SSL_FILETYPE_PEM) != 1) {
        app.log_critical("Не удалось загрузить сертификат TLS из " + data + "/certs/");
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
