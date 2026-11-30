#include "filters.hpp"

#include <QMutexLocker>
#include <QString>

#include <arpa/inet.h>
#include <netinet/in.h>

#include <cctype>
#include <cstdint>
#include <string>

namespace mpx {

std::string filter_token(std::string s) {
    if (!s.empty() && s.back() == '\r') s.pop_back();
    QByteArray b = QByteArray::fromStdString(trim(s));
    const int hash = b.indexOf('#');
    if (hash >= 0) b.truncate(hash);
    b = QByteArray::fromStdString(trim(b.toStdString()));
    if (b.size() >= 2 && b.at(0) == '*' && b.at(1) == '.') b = b.mid(2);
    while (!b.isEmpty() && b.back() == '.') b.chop(1);
    // Нижний регистр только по ASCII: UTF-8-байты не трогаем.
    for (char& c : b) c = (char)std::tolower((unsigned char)c);
    return b.toStdString();
}

App::NetFilter parse_filter(const std::string& domains, const std::string& ips) {
    App::NetFilter f;
    auto take = [](const std::string& text, QVector<QString>& into) {
        const QList<QString> lines = QString::fromStdString(text).split('\n', Qt::KeepEmptyParts);
        for (const QString& line : lines) {
            const std::string t = filter_token(line.toStdString());
            if (!t.empty()) into.push_back(QString::fromStdString(t));
        }
    };
    take(domains, f.domains);
    take(ips, f.ips);
    return f;
}

bool looks_ip(const std::string& s) {
    const QByteArray addr =
        QString::fromStdString(s).section(QLatin1Char('/'), 0, 0).toLatin1();
    in_addr v4{};
    in6_addr v6{};
    return inet_pton(AF_INET, addr.constData(), &v4) == 1 ||
           inet_pton(AF_INET6, addr.constData(), &v6) == 1;
}

bool ip_match(const std::string& host, const std::string& rule) {
    const QByteArray rule_b = QByteArray::fromStdString(rule);
    const int slash = rule_b.indexOf('/');
    const QByteArray addr = slash < 0 ? rule_b : rule_b.left(slash);
    in_addr hip{}, rip{};
    if (inet_pton(AF_INET, host.c_str(), &hip) == 1 &&
        inet_pton(AF_INET, addr.constData(), &rip) == 1) {
        int bits = 32;
        if (slash >= 0) {
            bits = rule_b.mid(slash + 1).toInt();
            if (bits < 0 || bits > 32) return false;
        }
        const uint32_t mask = bits == 0 ? 0u : (0xFFFFFFFFu << (32 - bits));
        return (ntohl(hip.s_addr) & mask) == (ntohl(rip.s_addr) & mask);
    }
    in6_addr h6{}, r6{};
    if (slash < 0 && inet_pton(AF_INET6, host.c_str(), &h6) == 1 &&
        inet_pton(AF_INET6, addr.constData(), &r6) == 1)
        return std::memcmp(&h6, &r6, sizeof(h6)) == 0;
    return false;
}

bool domain_hit(const std::string& host, const std::string& rule) {
    if (host.empty() || rule.empty()) return false;
    if (host == rule) return true;
    return host.size() > rule.size() && host[host.size() - rule.size() - 1] == '.' &&
           host.compare(host.size() - rule.size(), rule.size(), rule) == 0;
}

bool host_listed(const std::string& host_raw, const App::NetFilter& f) {
    const std::string host = filter_token(host_raw);
    if (host.empty()) return false;
    for (const QString& d : f.domains) {
        const std::string rule = d.toStdString();
        if (looks_ip(rule)) {
            if (ip_match(host, rule)) return true;
            continue;
        }
        if (domain_hit(host, rule)) return true;
    }
    for (const QString& ip : f.ips)
        if (ip_match(host, ip.toStdString())) return true;
    return false;
}

bool addr_listed(const std::string& ip, const App::NetFilter& f) {
    for (const QString& d : f.domains)
        if (looks_ip(d.toStdString()) && ip_match(ip, d.toStdString())) return true;
    for (const QString& x : f.ips)
        if (ip_match(ip, x.toStdString())) return true;
    return false;
}

std::string host_of_target(const std::string& target) {
    if (target.empty()) return {};
    if (target.front() == '[') {
        const auto end = target.find(']');
        if (end != std::string::npos) return target.substr(1, end - 1);
    }
    const auto colon = target.rfind(':');
    if (colon != std::string::npos && colon > 0) {
        const QByteArray port = QByteArray::fromStdString(target.substr(colon + 1));
        bool digits = !port.isEmpty();
        for (char c : port)
            if (!std::isdigit((unsigned char)c)) digits = false;
        if (digits) return target.substr(0, colon);
    }
    return target;
}

void reload_filters() {
    const App::NetFilter pass =
        parse_filter(G->store.get("filter_pass_domains"), G->store.get("filter_pass_ips"));
    const App::NetFilter exit =
        parse_filter(G->store.get("filter_exit_domains"), G->store.get("filter_exit_ips"));
    QMutexLocker lock(&G->mu);
    G->pass_filter = pass;
    G->exit_filter = exit;
}

bool filter_hit(const std::string& host, bool exit_side) {
    App::NetFilter f;
    {
        QMutexLocker lock(&G->mu);
        f = exit_side ? G->exit_filter : G->pass_filter;
    }
    if (!host_listed(host, f)) return false;
    QMutexLocker lock(&G->mu);
    if (exit_side) G->exit_blocked++;
    else G->pass_blocked++;
    return true;
}

}  // namespace mpx
