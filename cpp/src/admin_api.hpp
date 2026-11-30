#pragma once
// Админ-API узла: настройки, клиенты, слоты, журнал, дашборд, QR.
#include "http_server.hpp"

namespace mpx {

// Обрабатывает /admin/api/* (кроме version/update — они в update.cpp).
// Возвращает false, если путь не админский.
bool admin_api_handle(HttpCtx& q);

}  // namespace mpx
