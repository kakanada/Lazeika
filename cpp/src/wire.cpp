#include "wire.hpp"
#include <cstring>
#include <string>

namespace mpx {

void append_frame(Bytes& out, const Frame& f) {
    uint8_t hdr[26];
    std::memcpy(hdr, "MPX1", 4);
    hdr[4] = 1;
    hdr[5] = f.type;
    std::memcpy(hdr + 6, f.chain.data(), 16);
    uint32_t n = (uint32_t)f.payload.size();
    hdr[22] = (uint8_t)(n >> 24);
    hdr[23] = (uint8_t)(n >> 16);
    hdr[24] = (uint8_t)(n >> 8);
    hdr[25] = (uint8_t)n;
    out.insert(out.end(), hdr, hdr + 26);
    out.insert(out.end(), f.payload.begin(), f.payload.end());
}

bool take_frame(Bytes& buf, Frame& f) {
    if (buf.size() < 26) return false;
    if (std::memcmp(buf.data(), "MPX1", 4) != 0 || buf[4] != 1) {
        buf.clear();
        return false;
    }
    uint32_t n = ((uint32_t)buf[22] << 24) | ((uint32_t)buf[23] << 16) | ((uint32_t)buf[24] << 8) | buf[25];
    if (n > (8u << 20) || buf.size() < 26u + n) return false;
    f.type = buf[5];
    std::memcpy(f.chain.data(), buf.data() + 6, 16);
    f.payload.assign(buf.begin() + 26, buf.begin() + 26 + n);
    buf.erase(buf.begin(), buf.begin() + 26 + n);
    return true;
}

size_t profile_bytes(const std::string& profile) {
    if (profile == "video") return 1350;
    if (profile == "api_chat") return 240;
    if (profile == "background_sync") return 520;
    if (profile == "http3_site") return 1200;
    return 980;
}

void pad_to_profile(Bytes& out, const std::array<uint8_t, 16>& chain, const std::string& profile) {
    size_t target = profile_bytes(profile);
    if (out.size() + 26 >= target) return;
    Frame pad;
    pad.type = kPad;
    pad.chain = chain;
    pad.payload.assign(target - out.size() - 26, 0);
    append_frame(out, pad);
}

}  // namespace mpx
