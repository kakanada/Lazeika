#pragma once
// Журнал: уровни и JSON-записи. Debug-уровень пишется не чаще раза в минуту
// на одинаковый запрос.
#include "app.hpp"

#include <cstdint>
#include <string>

namespace mpx {

struct LoginGate {
    int fails = 0;
    std::chrono::steady_clock::time_point banned_until{};
};

enum class Gate { Ok, Bad, Banned };

// Ограничение попыток входа: 10 неудач с одного IP — блокировка на 10 минут.
Gate login_gate(bool password_ok);

// Сообщение для 429. Хранится строкой, чтобы не дублировать текст в двух API.
extern const char* kBanned;

std::string cookie_header(const std::string& tok);

// Обновляющая cookie для ответа в этом потоке (ставится в session_live).
extern thread_local std::string refresh_cookie;

void remember_cookie(const std::string& tok, const std::string& role);
void load_sessions();
bool session_live(const std::string& tok);

// Записать cookie-сессию: роль в G->cookies и время в cookie_seen.
// Нужна входам в админку и кабинет, чтобы не трогать внутренние карты напрямую.
void set_session(const std::string& tok, const std::string& role);

std::string first_domain();
std::string format_key(const std::string& pub, const uint8_t sec[32]);

std::string role_of(const std::string& cookie);
std::string cookie_token(const std::string& headers);
bool admin_ok(const std::string& headers, const std::string& api_key);

}  // namespace mpx
