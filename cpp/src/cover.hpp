#pragma once
// Маскировка трафика без ключа: что узел отвечает и куда перенаправляет.
#include "net.hpp"

#include <string>

namespace mpx {

std::string cover_kind();
bool cover_kind_ok(const std::string& k);
std::string cover_name();
bool redirect_on();

// Говорить ли с маскировочным сервисом по TLS. Настройка redirect_scheme
// («http»/«https»); пусто — угадываем по порту (443 и подобные — TLS).
// Без этого nginx на 443 отвечает на обычный HTTP 400 «plain HTTP request
// was sent to HTTPS port», и вместо сайта посетитель видит эту ошибку.
bool redirect_tls();

// Пути, которые узел обслуживает сам и никогда не отдаёт в redirect:
// админка, портал, панель, версия и релиз. Цепочки на POST /api/v1/*
// разбираются в HTTP/2-потоке до этой развилки.
bool served_locally(const std::string& path);

// Один раз при старте и при смене настроек, а не на каждый запрос.
void log_cover_config();

// Заглушка для трафика без ключа, когда redirect_host не задан.
// Набор ответов детерминированный и правдоподобный; слов myproxy/not found
// в теле нет, кроме режима off (это прежнее поведение).
HttpOut cover_response(const std::string& path);

}  // namespace mpx
