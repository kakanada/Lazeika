#pragma once
// Портал клиента и статические страницы панели.
#include "http_server.hpp"

#include <string>

namespace mpx {

// Обрабатывает /portal/api/*, /admin, /admin/, /portal, /portal/ и /panel/*.
// Возвращает false, если путь не наш.
bool portal_handle(HttpCtx& q);

// QR-код ключа слота в SVG (страницы кабинета и админки).
std::string qr_svg(const std::string& text);

}  // namespace mpx
