#pragma once
// Журнал узла: уровни, кольцо записей, JSON для /admin/api/log.
#include "util.hpp"

#include <cstdint>
#include <string>

namespace mpx {

// Одна запись журнала: уровень, текст и время записи (unix, UTC).
struct LogEntry {
    std::string level;
    std::string msg;
    int64_t at = 0;
};

// Уровни журнала. В JSON и фильтрах — полные имена (warning, critical),
// в журнале службы — короткие стабильные маркеры: по ним удобно искать
// `journalctl -u myproxy | grep '\[ERROR\]'`.
const char* log_marker(const std::string& level);
int log_rank(const std::string& level);

// Короткие и старые имена уровней понимаются наравне с полными:
// ?level=warn,err,dbg — то же, что ?level=warning,error,debug.
std::string log_level_canon(const std::string& raw);

// Одна запись журнала в JSON: level, t (UTC ISO-8601 с Z), ts, msg.
void write_log_entry(JsonBuf& o, const LogEntry& e);

}  // namespace mpx
