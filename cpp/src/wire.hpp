#pragma once
#include "crypto.hpp"
#include <array>
#include <cstdint>
#include <string>

namespace mpx {

enum FrameType : uint8_t { kAnnounce = 1, kAnnounceAck = 2, kData = 3, kKeepalive = 4, kError = 5, kControl = 6, kPad = 7 };

size_t profile_bytes(const std::string& profile);
void pad_to_profile(Bytes& out, const std::array<uint8_t, 16>& chain, const std::string& profile);

struct Frame {
    uint8_t type = 0;
    std::array<uint8_t, 16> chain{};
    Bytes payload;
};

void append_frame(Bytes& out, const Frame& f);
bool take_frame(Bytes& buf, Frame& f);

}  // namespace mpx
