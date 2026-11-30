#include "util.hpp"

#include <QDateTime>
#include <QFile>
#include <QTimeZone>

#include <cctype>
#include <cstdint>

namespace mpx {

std::string read_file(const std::string& path) {
    QFile in(QString::fromStdString(path));
    if (!in.open(QIODevice::ReadOnly)) return {};
    return in.readAll().toStdString();
}

std::string trim(std::string s) {
    QByteArray b = QByteArray::fromStdString(s);
    while (!b.isEmpty() && (b.back() == '\n' || b.back() == '\r' || b.back() == ' ')) b.chop(1);
    int i = 0;
    while (i < b.size() && b[i] == ' ') i++;
    return b.mid(i).toStdString();
}

// Время серверной стороны всегда UTC, без местного пояса. В API отдаём
// ISO-8601 с Z, чтобы клиент однозначно понял, как перевести его к себе.
std::string iso_utc(int64_t at) {
    if (at <= 0) return {};
    const QDateTime dt = QDateTime::fromSecsSinceEpoch((qint64)at, Qt::UTC);
    return dt.toString(QStringLiteral("yyyy-MM-dd'T'HH:mm:ss'Z'")).toStdString();
}

int64_t now_unix() {
    return (int64_t)QDateTime::currentSecsSinceEpoch();
}

bool is_proxy_path(const std::string& path) {
    const QByteArray p = QByteArray::fromStdString(path);
    return p.startsWith("/static/js/chunk-") || p.startsWith("/api/v1/") ||
           p.startsWith("/video/") || p.startsWith("/cdn/v2/") || p.startsWith("/audio/");
}

std::string ctype_for(const std::string& path) {
    const QByteArray p = QByteArray::fromStdString(path);
    if (p.endsWith(".html")) return "text/html; charset=utf-8";
    if (p.endsWith(".css")) return "text/css";
    if (p.endsWith(".js")) return "text/javascript";
    if (p.endsWith(".png")) return "image/png";
    return "application/octet-stream";
}

std::string lower_copy(std::string s) {
    QByteArray b = QByteArray::fromStdString(s);
    for (char& c : b) c = (char)std::tolower((unsigned char)c);
    return b.toStdString();
}

// Значение параметра запроса: %XX и + раскодировать, чтобы `level=warning%2Cerror`
// и `level=warning,error` понимались одинаково.
std::string url_decode(std::string s) {
    const QByteArray in = QByteArray::fromStdString(s);
    QByteArray out;
    out.reserve(in.size());
    auto hex = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (int i = 0; i < in.size(); i++) {
        if (in[i] == '+') {
            out.append(' ');
            continue;
        }
        if (in[i] == '%' && i + 2 < in.size()) {
            const int a = hex(in[i + 1]), b = hex(in[i + 2]);
            if (a >= 0 && b >= 0) {
                out.append((char)(a * 16 + b));
                i += 2;
                continue;
            }
        }
        out.append(in[i]);
    }
    return out.toStdString();
}

std::string one_line(std::string s) {
    QByteArray b = QByteArray::fromStdString(s);
    b.replace('\n', "");
    b.replace('\r', "");
    return b.toStdString();
}

// Обрезка по границам UTF-8: max_chars — это символы, а не байты, иначе
// кириллица рвётся посередине последовательности и в JSON уходит битый UTF-8.
std::string utf8_truncate(std::string s, size_t max_chars) {
    const QByteArray b = QByteArray::fromStdString(s);
    const int n = b.size();
    int i = 0;
    size_t chars = 0;
    while (i < n && chars < max_chars) {
        const unsigned char c = (unsigned char)b[i];
        int len = 1;
        if (c >= 0xF0) len = 4;
        else if (c >= 0xE0) len = 3;
        else if (c >= 0xC0) len = 2;
        if (i + len > n) break;
        bool good = true;
        for (int k = 1; k < len; k++) {
            if (((unsigned char)b[i + k] & 0xC0) != 0x80) {
                good = false;
                break;
            }
        }
        if (!good) {
            i++;
            chars++;
            continue;
        }
        i += len;
        chars++;
    }
    return b.left(i).toStdString();
}

// Имя подключения — одна строка без переводов строк, обрезанная по символам.
std::string clean_label(std::string s, size_t max_len) {
    s = one_line(trim(s));
    return utf8_truncate(s, max_len);
}

std::string json_str_list(const std::vector<std::string>& items) {
    JsonBuf o;
    o << '[';
    for (size_t i = 0; i < items.size(); i++) {
        if (i) o << ',';
        o << jstr(items[i]);
    }
    o << ']';
    return o.take().toStdString();
}

std::vector<std::string> split_csv(const std::string& text) {
    QVector<QString> parts = QString::fromStdString(text).split(',', Qt::KeepEmptyParts);
    std::vector<std::string> out;
    out.reserve((size_t)parts.size());
    for (const QString& one : parts) {
        const std::string t = trim(one.toStdString());
        if (!t.empty()) out.push_back(t);
    }
    return out;
}

std::string html_escape(const std::string& s) {
    QByteArray o;
    for (char c : s) {
        switch (c) {
            case '<': o += "&lt;"; break;
            case '>': o += "&gt;"; break;
            case '&': o += "&amp;"; break;
            case '"': o += "&quot;"; break;
            default: o += c; break;
        }
    }
    return o.toStdString();
}

}  // namespace mpx
