#pragma once
// HTTP/2-сервер цепочек: один поток — один проксируемый поток клиента.
#include <openssl/ssl.h>

namespace mpx {

// Цикл обслуживания одного TLS/HTTP2-соединения. Завершается по EOF, ошибке
// или когда nghttp2 больше не хочет ни читать, ни писать.
void serve_h2(SSL* ssl, int fd);

}  // namespace mpx
