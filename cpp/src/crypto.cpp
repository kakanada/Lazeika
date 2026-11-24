#include "crypto.hpp"

#include <cstring>
#include <fstream>
#include <stdexcept>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#else
#include <unistd.h>
#include <sys/random.h>
#endif

namespace mpx {
namespace {

uint32_t rotl32(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }
uint64_t rotl64(uint64_t v, int n) { return (v << n) | (v >> (64 - n)); }

void qr(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
    a += b; d ^= a; d = rotl32(d, 16);
    c += d; b ^= c; b = rotl32(b, 12);
    a += b; d ^= a; d = rotl32(d, 8);
    c += d; b ^= c; b = rotl32(b, 7);
}

void chacha_block(uint32_t out[16], const uint32_t in[16]) {
    uint32_t x[16];
    std::memcpy(x, in, 64);
    for (int i = 0; i < 10; i++) {
        qr(x[0], x[4], x[8], x[12]);
        qr(x[1], x[5], x[9], x[13]);
        qr(x[2], x[6], x[10], x[14]);
        qr(x[3], x[7], x[11], x[15]);
        qr(x[0], x[5], x[10], x[15]);
        qr(x[1], x[6], x[11], x[12]);
        qr(x[2], x[7], x[8], x[13]);
        qr(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; i++) out[i] = x[i] + in[i];
}

void load32(uint32_t& d, const uint8_t* p) {
    d = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

void store32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

void chacha_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                const uint8_t* in, uint8_t* out, size_t n) {
    uint32_t st[16] = {
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
        0, 0, 0, 0, 0, 0, 0, 0, counter, 0, 0, 0};
    for (int i = 0; i < 8; i++) load32(st[4 + i], key + 4 * i);
    for (int i = 0; i < 3; i++) load32(st[13 + i], nonce + 4 * i);
    uint8_t block[64];
    size_t off = 0;
    while (off < n) {
        uint32_t raw[16];
        chacha_block(raw, st);
        for (int i = 0; i < 16; i++) store32(block + 4 * i, raw[i]);
        size_t take = n - off;
        if (take > 64) take = 64;
        for (size_t i = 0; i < take; i++) out[off + i] = in[off + i] ^ block[i];
        off += take;
        st[12]++;
    }
}

void poly1305_mac(const uint8_t key[32], const uint8_t* msg, size_t len, uint8_t out[16]) {
    auto u8to32 = [](const uint8_t* p) -> uint32_t {
        return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    };
    uint32_t t0 = u8to32(key);
    uint32_t t1 = u8to32(key + 4);
    uint32_t t2 = u8to32(key + 8);
    uint32_t t3 = u8to32(key + 12);
    uint32_t r0 = t0 & 0x3ffffff;
    uint32_t r1 = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03;
    uint32_t r2 = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff;
    uint32_t r3 = ((t2 >> 14) | (t3 << 18)) & 0x3f03fff;
    uint32_t r4 = (t3 >> 8) & 0x00fffff;
    uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;
    while (len > 0) {
        uint8_t block[16] = {};
        size_t take = len < 16 ? len : 16;
        std::memcpy(block, msg, take);
        msg += take;
        len -= take;
        if (take < 16) block[take] = 1;
        h0 += u8to32(block) & 0x3ffffff;
        h1 += (u8to32(block + 3) >> 2) & 0x3ffffff;
        h2 += (u8to32(block + 6) >> 4) & 0x3ffffff;
        h3 += (u8to32(block + 9) >> 6) & 0x3ffffff;
        h4 += (u8to32(block + 12) >> 8) | ((take == 16 ? 1u : 0u) << 24);
        uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;
        uint64_t c;
        c = d0 >> 26; h0 = (uint32_t)d0 & 0x3ffffff;
        d1 += c; c = d1 >> 26; h1 = (uint32_t)d1 & 0x3ffffff;
        d2 += c; c = d2 >> 26; h2 = (uint32_t)d2 & 0x3ffffff;
        d3 += c; c = d3 >> 26; h3 = (uint32_t)d3 & 0x3ffffff;
        d4 += c; c = d4 >> 26; h4 = (uint32_t)d4 & 0x3ffffff;
        h0 += (uint32_t)c * 5; c = h0 >> 26; h0 &= 0x3ffffff; h1 += (uint32_t)c;
    }
    uint32_t c = h1 >> 26; h1 &= 0x3ffffff; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffff; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffff; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffff; h0 += c * 5;
    c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;
    uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
    uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    uint32_t g4 = h4 + c - (1u << 26);
    uint32_t mask = (g4 >> 31) - 1u;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1; h2 = (h2 & mask) | g2; h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;
    uint32_t p0 = (h0 | (h1 << 26)) & 0xffffffffu;
    uint32_t p1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffffu;
    uint32_t p2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffffu;
    uint32_t p3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffffu;
    uint64_t f = (uint64_t)p0 + u8to32(key + 16);
    p0 = (uint32_t)f;
    f = (uint64_t)p1 + u8to32(key + 20) + (f >> 32);
    p1 = (uint32_t)f;
    f = (uint64_t)p2 + u8to32(key + 24) + (f >> 32);
    p2 = (uint32_t)f;
    f = (uint64_t)p3 + u8to32(key + 28) + (f >> 32);
    p3 = (uint32_t)f;
    store32(out, p0);
    store32(out + 4, p1);
    store32(out + 8, p2);
    store32(out + 12, p3);
}

void aead_mac(const uint8_t* otk, const uint8_t* ad, size_t ad_len, const uint8_t* ct, size_t ct_len, uint8_t tag[16]) {
    Bytes msg;
    msg.insert(msg.end(), ad, ad + ad_len);
    while (msg.size() % 16) msg.push_back(0);
    msg.insert(msg.end(), ct, ct + ct_len);
    while (msg.size() % 16) msg.push_back(0);
    for (int i = 0; i < 8; i++) msg.push_back((uint8_t)((ad_len >> (8 * i)) & 0xff));
    for (int i = 0; i < 8; i++) msg.push_back((uint8_t)((ct_len >> (8 * i)) & 0xff));
    poly1305_mac(otk, msg.data(), msg.size(), tag);
}

void keccakf(uint64_t st[25]) {
    static const uint64_t RC[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
    static const int rotc[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
    static const int piln[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};
    for (int round = 0; round < 24; round++) {
        uint64_t bc[5];
        for (int i = 0; i < 5; i++) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; i++) {
            uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        uint64_t t = st[1];
        for (int i = 0; i < 24; i++) {
            int j = piln[i];
            bc[0] = st[j];
            st[j] = rotl64(t, rotc[i]);
            t = bc[0];
        }
        for (int j = 0; j < 25; j += 5) {
            uint64_t b[5];
            for (int i = 0; i < 5; i++) b[i] = st[j + i];
            for (int i = 0; i < 5; i++) st[j + i] ^= (~b[(i + 1) % 5]) & b[(i + 2) % 5];
        }
        st[0] ^= RC[round];
    }
}

Bytes sha3_pad(const uint8_t* data, size_t n, int rate, uint8_t domain, size_t out_len) {
    uint64_t st[25] = {};
    Bytes msg(data, data + n);
    msg.push_back(domain);
    if ((msg.size() % (size_t)rate) != 0) {
        while ((msg.size() % (size_t)rate) != 0) msg.push_back(0);
    }
    msg.back() = (uint8_t)(msg.back() | 0x80);
    for (size_t off = 0; off < msg.size(); off += rate) {
        for (int i = 0; i < rate / 8; i++) {
            uint64_t lane = 0;
            std::memcpy(&lane, msg.data() + off + i * 8, 8);
            st[i] ^= lane;
        }
        keccakf(st);
    }
    Bytes out(out_len);
    size_t produced = 0;
    while (produced < out_len) {
        size_t take = rate;
        if (take > out_len - produced) take = out_len - produced;
        std::memcpy(out.data() + produced, st, take);
        produced += take;
        if (produced < out_len) keccakf(st);
    }
    return out;
}

void sha256_raw(const uint8_t* data, size_t n, uint8_t out[32]) {
    static const uint32_t K[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    Bytes msg(data, data + n);
    uint64_t bitlen = (uint64_t)n * 8;
    msg.push_back(0x80);
    while ((msg.size() % 64) != 56) msg.push_back(0);
    for (int i = 7; i >= 0; i--) msg.push_back((uint8_t)((bitlen >> (i * 8)) & 0xff));
    for (size_t off = 0; off < msg.size(); off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++) {
            w[i] = ((uint32_t)msg[off + 4 * i] << 24) | ((uint32_t)msg[off + 4 * i + 1] << 16) |
                   ((uint32_t)msg[off + 4 * i + 2] << 8) | msg[off + 4 * i + 3];
        }
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = rotl32(w[i - 15], 25) ^ rotl32(w[i - 15], 14) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotl32(w[i - 2], 15) ^ rotl32(w[i - 2], 13) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = rotl32(e, 26) ^ rotl32(e, 21) ^ rotl32(e, 7);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotl32(a, 30) ^ rotl32(a, 19) ^ rotl32(a, 10);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    for (int i = 0; i < 8; i++) {
        out[4*i] = (uint8_t)(h[i] >> 24); out[4*i+1] = (uint8_t)(h[i] >> 16);
        out[4*i+2] = (uint8_t)(h[i] >> 8); out[4*i+3] = (uint8_t)h[i];
    }
}

Bytes hmac_sha3(const uint8_t* key, size_t key_len, const uint8_t* msg, size_t msg_len) {
    const size_t B = 136;
    uint8_t kpad[136];
    std::memset(kpad, 0, B);
    if (key_len > B) {
        Bytes kh = sha3_256(key, key_len);
        std::memcpy(kpad, kh.data(), kh.size());
    } else {
        std::memcpy(kpad, key, key_len);
    }
    Bytes ipad(B + msg_len), opad(B + 32);
    for (size_t i = 0; i < B; i++) {
        ipad[i] = kpad[i] ^ 0x36;
        opad[i] = kpad[i] ^ 0x5c;
    }
    std::memcpy(ipad.data() + B, msg, msg_len);
    Bytes inner = sha3_256(ipad.data(), ipad.size());
    std::memcpy(opad.data() + B, inner.data(), 32);
    return sha3_256(opad.data(), opad.size());
}

int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

}  // namespace

Bytes random_bytes(size_t n) {
    Bytes out(n);
#ifdef _WIN32
    if (BCryptGenRandom(nullptr, out.data(), (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        throw std::runtime_error("rng");
#else
    size_t off = 0;
    while (off < n) {
        ssize_t r = getrandom(out.data() + off, n - off, 0);
        if (r < 0) {
            std::ifstream f("/dev/urandom", std::ios::binary);
            f.read((char*)out.data(), (std::streamsize)n);
            break;
        }
        off += (size_t)r;
    }
#endif
    return out;
}

Bytes sha256(const uint8_t* data, size_t n) {
    Bytes out(32);
    sha256_raw(data, n, out.data());
    return out;
}

Bytes sha3_256(const uint8_t* data, size_t n) { return sha3_pad(data, n, 136, 0x06, 32); }

Bytes hkdf_sha3(const uint8_t* key, size_t key_len, const std::string& info) {
    uint8_t salt[32] = {};
    Bytes prk = hmac_sha3(salt, 32, key, key_len);
    Bytes msg(info.begin(), info.end());
    msg.push_back(1);
    Bytes okm = hmac_sha3(prk.data(), prk.size(), msg.data(), msg.size());
    okm.resize(32);
    return okm;
}

Bytes seal_nonce(const uint8_t key[32], const uint8_t nonce[12], const uint8_t* ad, size_t ad_len,
                 const uint8_t* plain, size_t plain_len) {
    uint8_t zeros[64] = {};
    uint8_t block[64];
    chacha_xor(key, nonce, 0, zeros, block, 64);
    Bytes ct(plain_len);
    if (plain_len) chacha_xor(key, nonce, 1, plain, ct.data(), plain_len);
    uint8_t tag[16];
    aead_mac(block, ad, ad_len, ct.data(), ct.size(), tag);
    Bytes out(12 + ct.size() + 16);
    std::memcpy(out.data(), nonce, 12);
    if (!ct.empty()) std::memcpy(out.data() + 12, ct.data(), ct.size());
    std::memcpy(out.data() + 12 + ct.size(), tag, 16);
    return out;
}

Bytes seal(const uint8_t key[32], const uint8_t* ad, size_t ad_len, const uint8_t* plain, size_t plain_len) {
    Bytes nonce = random_bytes(12);
    return seal_nonce(key, nonce.data(), ad, ad_len, plain, plain_len);
}

Bytes open_aead(const uint8_t key[32], const uint8_t* ad, size_t ad_len, const uint8_t* blob, size_t blob_len) {
    if (blob_len < 12 + 16) return {};
    const uint8_t* nonce = blob;
    const uint8_t* ct = blob + 12;
    size_t ct_len = blob_len - 12 - 16;
    const uint8_t* tag = blob + 12 + ct_len;
    uint8_t zeros[64] = {};
    uint8_t block[64];
    chacha_xor(key, nonce, 0, zeros, block, 64);
    uint8_t expect[16];
    aead_mac(block, ad, ad_len, ct, ct_len, expect);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= (uint8_t)(expect[i] ^ tag[i]);
    if (diff) return {};
    Bytes plain(ct_len);
    if (ct_len) chacha_xor(key, nonce, 1, ct, plain.data(), ct_len);
    return plain;
}

std::string b64_encode(const uint8_t* p, size_t n, bool pad) {
    static const char* A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string o;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)p[i] << 16;
        if (i + 1 < n) v |= (uint32_t)p[i + 1] << 8;
        if (i + 2 < n) v |= p[i + 2];
        o.push_back(A[(v >> 18) & 63]);
        o.push_back(A[(v >> 12) & 63]);
        if (i + 1 < n) o.push_back(A[(v >> 6) & 63]);
        else if (pad) o.push_back('=');
        if (i + 2 < n) o.push_back(A[v & 63]);
        else if (pad) o.push_back('=');
    }
    return o;
}

Bytes b64_decode(const std::string& s) {
    Bytes out;
    uint32_t buf = 0;
    int bits = 0;
    for (char c : s) {
        if (c == '=' || c == '\n' || c == '\r') continue;
        int v = b64_val(c);
        if (v < 0) continue;
        buf = (buf << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back((uint8_t)((buf >> bits) & 0xff));
        }
    }
    return out;
}

std::string b32_encode(const uint8_t* p, size_t n) {
    static const char* A = "abcdefghijklmnopqrstuvwxyz234567";
    std::string o;
    uint32_t buf = 0;
    int bits = 0;
    for (size_t i = 0; i < n; i++) {
        buf = (buf << 8) | p[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            o.push_back(A[(buf >> bits) & 31]);
        }
    }
    if (bits) o.push_back(A[(buf << (5 - bits)) & 31]);
    return o;
}

Bytes b32_decode(const std::string& in) {
    Bytes out;
    uint32_t buf = 0;
    int bits = 0;
    for (char ch : in) {
        if (ch == '=' || ch == ' ' || ch == '\n') continue;
        char c = ch;
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        int v = -1;
        if (c >= 'a' && c <= 'z') v = c - 'a';
        else if (c >= '2' && c <= '7') v = c - '2' + 26;
        if (v < 0) continue;
        buf = (buf << 5) | (uint32_t)v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out.push_back((uint8_t)((buf >> bits) & 0xff));
        }
    }
    return out;
}

std::string hex_encode(const uint8_t* p, size_t n) {
    static const char* H = "0123456789abcdef";
    std::string o(n * 2, '0');
    for (size_t i = 0; i < n; i++) {
        o[2 * i] = H[p[i] >> 4];
        o[2 * i + 1] = H[p[i] & 0xf];
    }
    return o;
}

Bytes hex_decode(const std::string& s) {
    auto nyb = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    Bytes o;
    for (size_t i = 0; i + 1 < s.size(); i += 2) {
        int a = nyb(s[i]), b = nyb(s[i + 1]);
        if (a < 0 || b < 0) break;
        o.push_back((uint8_t)((a << 4) | b));
    }
    return o;
}

bool poly1305_rfc_ok() {
    uint8_t key[32];
    const char* kh = "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b";
    Bytes k = hex_decode(kh);
    std::memcpy(key, k.data(), 32);
    const char* m = "Cryptographic Forum Research Group";
    uint8_t tag[16];
    poly1305_mac(key, (const uint8_t*)m, std::strlen(m), tag);
    return hex_encode(tag, 16) == "a8061dc1305136c6c22b8baf0c0127a9";
}

std::string encode_key(const uint8_t raw[32]) { return "mpk1." + b32_encode(raw, 32); }

bool decode_key(const std::string& text, uint8_t raw[32]) {
    std::string s = text;
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
    size_t i = 0;
    while (i < s.size() && s[i] == ' ') i++;
    s = s.substr(i);
    if (s.rfind("mpk1.", 0) != 0) return false;
    Bytes d = b32_decode(s.substr(5));
    if (d.size() != 32) return false;
    std::memcpy(raw, d.data(), 32);
    return true;
}

}  // namespace mpx
