#pragma once
// Мелкие утилиты без состояния: строки, время, JSON-буфер, текст страниц.
// Снаружи (на границе со store/wire/crypto) держим std::string, внутри — Qt.
#include "json.hpp"

#include <QByteArray>
#include <QString>
#include <QVector>

#include <cstdint>
#include <string>
#include <type_traits>
#include <vector>

namespace mpx {

// Ручная сборка JSON в QByteArray: заменяет std::ostringstream в API и панели.
// Формат чисел тот же, что был у ostream (6 значащих цифр для double).
class JsonBuf {
public:
    JsonBuf& operator<<(const char* v) { b_ += v; return *this; }
    JsonBuf& operator<<(char v) { b_ += v; return *this; }
    JsonBuf& operator<<(const QByteArray& v) { b_ += v; return *this; }
    JsonBuf& operator<<(const QString& v) { b_ += v.toUtf8(); return *this; }
    JsonBuf& operator<<(const std::string& v) { b_ += QByteArray::fromStdString(v); return *this; }
    JsonBuf& operator<<(const J& v) { b_ += QByteArray::fromStdString(v.dump()); return *this; }
    JsonBuf& operator<<(bool v) { b_ += v ? "true" : "false"; return *this; }
    JsonBuf& operator<<(double v) { b_ += QByteArray::number(v, 'g', 6); return *this; }

    template <typename T, typename std::enable_if<std::is_integral<T>::value &&
                                                       !std::is_same<T, bool>::value,
                                                   int>::type = 0>
    JsonBuf& operator<<(T v) {
        if constexpr (std::is_signed<T>::value) b_ += QByteArray::number(static_cast<qlonglong>(v));
        else b_ += QByteArray::number(static_cast<qulonglong>(v));
        return *this;
    }

    const QByteArray& bytes() const { return b_; }
    QByteArray take() { return std::move(b_); }
    bool empty() const { return b_.isEmpty(); }

private:
    QByteArray b_;
};

std::string read_file(const std::string& path);
std::string trim(std::string s);
std::string iso_utc(int64_t at);
int64_t now_unix();
bool is_proxy_path(const std::string& path);
std::string ctype_for(const std::string& path);
std::string lower_copy(std::string s);
std::string url_decode(std::string s);
std::string one_line(std::string s);
std::string utf8_truncate(std::string s, size_t max_chars);
std::string clean_label(std::string s, size_t max_len);
std::string json_str_list(const std::vector<std::string>& items);
std::vector<std::string> split_csv(const std::string& text);
std::string html_escape(const std::string& s);

}  // namespace mpx
