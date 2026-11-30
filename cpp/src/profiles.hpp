#pragma once
// Профили маскировки: диапазон добивки, путь и тип исходящего POST.
#include "app.hpp"
#include "wire.hpp"

#include <array>
#include <string>
#include <vector>

namespace mpx {

struct ProfileSpec {
    const char* name;
    int pad_min;  // байт, вместе с 26-байтовыми заголовками кадров
    int pad_max;
    const char* path_kind;
    const char* ctype;
};

const ProfileSpec* profile_spec(const std::string& name);
std::vector<std::string> profile_list();
bool profile_allowed(const std::string& name);
std::string pick_profile();
std::string camouflage_path(const std::string& profile);
std::string camouflage_type(const std::string& profile);
void pad_for_profile(Bytes& out, const std::array<uint8_t, 16>& chain, const std::string& profile);

}  // namespace mpx
