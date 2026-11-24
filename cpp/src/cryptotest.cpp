#include "crypto.hpp"
#include <cstdio>
#include <cstring>
int main() {
    std::printf("poly %d\n", mpx::poly1305_rfc_ok() ? 1 : 0);
    auto empty = mpx::sha3_256(nullptr, 0);
    std::printf("sha3 %s\n", mpx::hex_encode(empty.data(), empty.size()).c_str());
    uint8_t key[32];
    std::memset(key, 0x11, 32);
    auto hk = mpx::hkdf_sha3(key, 32, "auth");
    std::printf("hkdf %s\n", mpx::hex_encode(hk.data(), hk.size()).c_str());
    uint8_t nonce[12];
    std::memset(nonce, 0x22, 12);
    const char* plain = "hello-myproxy";
    const char* ad = "ad";
    auto ct = mpx::seal_nonce(key, nonce, (const uint8_t*)ad, 2, (const uint8_t*)plain, std::strlen(plain));
    std::printf("ct %s\n", mpx::hex_encode(ct.data(), ct.size()).c_str());
    auto opened = mpx::open_aead(key, (const uint8_t*)ad, 2, ct.data(), ct.size());
    std::printf("open %.*s\n", (int)opened.size(), (char*)opened.data());
    return opened.size() == std::strlen(plain) ? 0 : 1;
}
