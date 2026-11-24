#pragma once
#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace mpx {

using Bytes = std::vector<uint8_t>;

Bytes random_bytes(size_t n);
Bytes sha256(const uint8_t* data, size_t n);
Bytes sha3_256(const uint8_t* data, size_t n);
Bytes hkdf_sha3(const uint8_t* key, size_t key_len, const std::string& info);
Bytes seal(const uint8_t key[32], const uint8_t* ad, size_t ad_len, const uint8_t* plain, size_t plain_len);
Bytes seal_nonce(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* ad, size_t ad_len,
                 const uint8_t* plain, size_t plain_len);
Bytes open_aead(const uint8_t key[32], const uint8_t* ad, size_t ad_len, const uint8_t* blob, size_t blob_len);

std::string b64_encode(const uint8_t* p, size_t n, bool pad);
Bytes b64_decode(const std::string& s);
std::string b32_encode(const uint8_t* p, size_t n);
Bytes b32_decode(const std::string& s);
std::string hex_encode(const uint8_t* p, size_t n);
Bytes hex_decode(const std::string& s);

bool poly1305_rfc_ok();
std::string encode_key(const uint8_t raw[32]);
bool decode_key(const std::string& text, uint8_t raw[32]);

}  // namespace mpx
