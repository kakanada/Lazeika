#include "logging.hpp"

#include <QByteArray>
#include <QString>

namespace mpx {

// Уровни журнала. В JSON и фильтрах — полные имена (warning, critical),
// в журнале службы — короткие стабильные маркеры: по ним удобно искать
// `journalctl -u myproxy | grep '\[ERROR\]'`.
const char* log_marker(const std::string& level) {
    if (level == "debug") return "DEBUG";
    if (level == "warning") return "WARN";
    if (level == "error") return "ERROR";
    if (level == "critical") return "CRIT";
    return "INFO";
}

int log_rank(const std::string& level) {
    if (level == "debug") return 10;
    if (level == "info") return 20;
    if (level == "warning") return 30;
    if (level == "error") return 40;
    if (level == "critical") return 50;
    return 20;
}

std::string log_level_canon(const std::string& raw) {
    const QString v = QString::fromStdString(lower_copy(trim(raw)));
    if (v == "warn" || v == "warning") return "warning";
    if (v == "err" || v == "error") return "error";
    if (v == "dbg" || v == "debug") return "debug";
    if (v == "crit" || v == "critical") return "critical";
    if (v == "info") return "info";
    if (v == "all" || v == "*") return "all";
    return {};
}

// Одна запись журнала в JSON: level (debug/info/warning/error/critical),
// t — UTC ISO-8601 с Z, ts — unix time, msg — текст без секретов.
// Такую же форму отдают /admin/api/log и последние записи в /admin/api/dashboard.
void write_log_entry(JsonBuf& o, const LogEntry& e) {
    o << "{\"level\":" << jstr(e.level)
      << ",\"t\":" << jstr(iso_utc(e.at))
      << ",\"ts\":" << e.at
      << ",\"msg\":" << jstr(e.msg) << '}';
}

}  // namespace mpx
