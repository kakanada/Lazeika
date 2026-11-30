#pragma once
// Фильтр адресов: списки домена/подсети из настроек узла, проверка хоста.
#include "app.hpp"

#include <string>

namespace mpx {

std::string filter_token(std::string s);
App::NetFilter parse_filter(const std::string& domains, const std::string& ips);

bool looks_ip(const std::string& s);
bool ip_match(const std::string& host, const std::string& rule);
bool domain_hit(const std::string& host, const std::string& rule);
bool host_listed(const std::string& host_raw, const App::NetFilter& f);
bool addr_listed(const std::string& ip, const App::NetFilter& f);

std::string host_of_target(const std::string& target);

void reload_filters();
bool filter_hit(const std::string& host, bool exit_side);

}  // namespace mpx
