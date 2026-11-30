#pragma once
// Сведения об узле и гео подключений: /proc, интерфейсы, ipwho.is/ip-api.
#include <cstdint>
#include <string>
#include <vector>

namespace mpx {

// IPv4-адреса интерфейсов узла, кроме петли: админке нужны все, а не только
// connect_ip (по нему клиенты подключаются, у узла их может быть больше).
std::vector<std::string> local_ips();
std::string os_name();
int64_t uptime_seconds();
// Swap в килобайтах: total и used (total - free).
void read_swap_kb(long long& total, long long& used);
std::string load_avg_text();

bool public_v4(const std::string& ip);

// Гео по публичному IP спрашиваем в фоне: панель не должна ждать внешний API.
void queue_geo(const std::string& ip);

}  // namespace mpx
