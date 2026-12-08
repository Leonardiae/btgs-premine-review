// Los meetprogramma (4 dec 2026), niet in de Makefile: wie tekende de uitgaven van de multisig?
// Bouwen en draaien vanuit code/:
//   g++ -std=c++20 -O2 -Wall -Wextra -Isrc los/multisig.cpp -o /tmp/multisig
//   /tmp/multisig --selftest
//   /tmp/multisig ../data/17721/blk00000.dat ../data/17721/xor.dat 17721 [descriptor-bestand]
//
// Zonder descriptor: elke uitgave van een P2WSH-multisig op de chain, met het script (m-van-n, de sleutels,
// gesorteerd of niet) en per handtekening welke sleutel tekende. Dat laatste is een eigen ECDSA-controle:
// de sighash volgens BIP143 nagerekend en de handtekening getoetst tegen elk van de sleutels.
// Met een descriptor (alleen xpubs, met hun fingerprint ervoor, bijvoorbeeld de export van BlueWallet):
// de sleutels afgeleid voor de takken /0/i en /1/i (en direct /i), en per sleutel op de chain de fingerprint.
// Ook voor adressen die nooit uitgaven (hun script staat niet op de chain): hoort het adres bij de descriptor?
//
// Wat dit niet kan: de fingerprint in een descriptor is een label dat de maker erbij zet. Dat een xpub van
// een bepaalde persoon is, blijft een verklaring.
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "chain.hpp"
#include "graph.hpp"

using namespace btgs;
__extension__ typedef unsigned __int128 u128;
using Bytes = std::vector<uint8_t>;

// ---------- hulpjes ----------
static U256 hexu(const char* h) {
    U256 r;
    for (const char* p = h; *p; ++p) {
        const char ch = *p;
        const uint64_t d = ch <= '9' ? ch - '0' : (ch | 0x20) - 'a' + 10;
        r = r.shl1().shl1().shl1().shl1();
        r.w[0] |= d;
    }
    return r;
}
static U256 from_be(const uint8_t* p, size_t n) {  // n <= 32
    U256 r;
    for (size_t i = 0; i < n; ++i) {
        r = r.shl1().shl1().shl1().shl1().shl1().shl1().shl1().shl1();
        r.w[0] |= p[i];
    }
    return r;
}
static void to_be(const U256& a, uint8_t* out) {
    for (int i = 0; i < 32; ++i) out[i] = static_cast<uint8_t>(a.w[(31 - i) / 8] >> (8 * ((31 - i) % 8)));
}
static U256 shr1(const U256& a) {
    U256 r;
    for (int i = 0; i < 4; ++i) r.w[i] = (a.w[i] >> 1) | (i < 3 ? (a.w[i + 1] << 63) : 0);
    return r;
}
static std::string hexs(const Bytes& b) { return hex_of(b.data(), b.size()); }
static std::string sats(uint64_t v) {
    char buf[40];
    std::snprintf(buf, sizeof buf, "%llu.%08llu", static_cast<unsigned long long>(v / 100000000ULL),
                  static_cast<unsigned long long>(v % 100000000ULL));
    return buf;
}

// ---------- SHA-512 en HMAC-SHA512 ----------
struct Sha512 {
    uint64_t h[8];
    uint8_t buf[128];
    size_t buflen = 0;
    uint64_t len = 0;
    static constexpr uint64_t K[80] = {
        0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL,
        0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL, 0x12835b0145706fbeULL,
        0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL, 0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
        0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
        0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL, 0x983e5152ee66dfabULL,
        0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
        0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL,
        0x53380d139d95b3dfULL, 0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
        0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
        0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL, 0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL,
        0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL,
        0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
        0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL, 0xca273eceea26619cULL,
        0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL,
        0x113f9804bef90daeULL, 0x1b710b35131c471bULL, 0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
        0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL};
    Sha512() {
        const uint64_t init[8] = {0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
                                  0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};
        std::memcpy(h, init, sizeof h);
    }
    static uint64_t rotr(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }
    void compress(const uint8_t* p) {
        uint64_t w[80];
        for (int i = 0; i < 16; ++i) {
            w[i] = 0;
            for (int j = 0; j < 8; ++j) w[i] = (w[i] << 8) | p[8 * i + j];
        }
        for (int i = 16; i < 80; ++i) {
            const uint64_t s0 = rotr(w[i - 15], 1) ^ rotr(w[i - 15], 8) ^ (w[i - 15] >> 7);
            const uint64_t s1 = rotr(w[i - 2], 19) ^ rotr(w[i - 2], 61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint64_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 80; ++i) {
            const uint64_t S1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41);
            const uint64_t ch = (e & f) ^ (~e & g);
            const uint64_t t1 = hh + S1 + ch + K[i] + w[i];
            const uint64_t S0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39);
            const uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint64_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    void update(const uint8_t* p, size_t n) {
        len += n;
        while (n > 0) {
            const size_t take = std::min(n, size_t{128} - buflen);
            std::memcpy(buf + buflen, p, take);
            buflen += take; p += take; n -= take;
            if (buflen == 128) { compress(buf); buflen = 0; }
        }
    }
    std::array<uint8_t, 64> final() {
        const uint64_t bits = len * 8;
        const uint64_t hibits = len >> 61;
        uint8_t pad = 0x80;
        update(&pad, 1);
        const uint8_t zero = 0;
        while (buflen != 112) update(&zero, 1);
        uint8_t l[16];
        for (int i = 0; i < 8; ++i) { l[i] = static_cast<uint8_t>(hibits >> (56 - 8 * i)); l[8 + i] = static_cast<uint8_t>(bits >> (56 - 8 * i)); }
        update(l, 16);
        std::array<uint8_t, 64> out{};
        for (int i = 0; i < 8; ++i)
            for (int j = 0; j < 8; ++j) out[8 * i + j] = static_cast<uint8_t>(h[i] >> (56 - 8 * j));
        return out;
    }
};
static std::array<uint8_t, 64> sha512(const Bytes& d) { Sha512 s; s.update(d.data(), d.size()); return s.final(); }
static std::array<uint8_t, 64> hmac512(const Bytes& key, const Bytes& msg) {
    Bytes k = key;
    if (k.size() > 128) { auto hk = sha512(k); k.assign(hk.begin(), hk.end()); }
    k.resize(128, 0);
    Bytes in(128), out(128);
    for (int i = 0; i < 128; ++i) { in[i] = k[i] ^ 0x36; out[i] = k[i] ^ 0x5c; }
    Sha512 a; a.update(in.data(), 128); a.update(msg.data(), msg.size());
    auto ih = a.final();
    Sha512 b; b.update(out.data(), 128); b.update(ih.data(), 64);
    return b.final();
}

// ---------- secp256k1 ----------
static const U256 P = hexu("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F");
static const U256 N = hexu("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
static const U256 ONE = U256::from_u64(1);

static U256 addm(const U256& a, const U256& b, const U256& m) {
    U256 s = a + b;
    if (s < a || s >= m) s = s - m;
    return s;
}
static U256 subm(const U256& a, const U256& b, const U256& m) { return a >= b ? a - b : (a - b) + m; }

// a*b mod p, met 2^256 = 0x1000003D1 (mod p).
static U256 mulp(const U256& a, const U256& b) {
    uint64_t t[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    for (int i = 0; i < 4; ++i) {
        u128 carry = 0;
        for (int j = 0; j < 4; ++j) {
            const u128 cur = static_cast<u128>(a.w[i]) * b.w[j] + t[i + j] + carry;
            t[i + j] = static_cast<uint64_t>(cur);
            carry = cur >> 64;
        }
        t[i + 4] = static_cast<uint64_t>(carry);
    }
    const uint64_t C = 0x1000003D1ULL;
    uint64_t r[5];
    u128 carry = 0;
    for (int k = 0; k < 4; ++k) {
        const u128 cur = static_cast<u128>(t[4 + k]) * C + t[k] + carry;
        r[k] = static_cast<uint64_t>(cur);
        carry = cur >> 64;
    }
    r[4] = static_cast<uint64_t>(carry);
    u128 cur = static_cast<u128>(r[0]) + static_cast<u128>(r[4]) * C;
    U256 out;
    out.w[0] = static_cast<uint64_t>(cur);
    carry = cur >> 64;
    for (int k = 1; k < 4; ++k) {
        cur = static_cast<u128>(r[k]) + carry;
        out.w[k] = static_cast<uint64_t>(cur);
        carry = cur >> 64;
    }
    if (carry) out = out + U256::from_u64(C);  // 2^256 = C (mod p); de rest is dan klein
    if (out >= P) out = out - P;
    return out;
}
// a*b mod m voor willekeurige m (traag, alleen voor de paar bewerkingen mod n).
static U256 mulslow(const U256& a, const U256& b, const U256& m) {
    U256 r;
    for (int i = 255; i >= 0; --i) {
        r = addm(r, r, m);
        if (b.bit(i)) r = addm(r, a, m);
    }
    return r;
}
static U256 muln(const U256& a, const U256& b) { return mulslow(a, b, N); }
template <class F>
static U256 powm(const U256& a, const U256& e, F mul) {
    U256 r = ONE;
    for (int i = 255; i >= 0; --i) {
        r = mul(r, r);
        if (e.bit(i)) r = mul(r, a);
    }
    return r;
}
static U256 invp(const U256& a) { return powm(a, P - U256::from_u64(2), mulp); }
static U256 invn(const U256& a) { return powm(a, N - U256::from_u64(2), muln); }

struct J { U256 X, Y, Z; };  // Jacobiaans; Z == 0 is het punt op oneindig
static const J INF{};
static J dbl(const J& p) {
    if (p.Z.is_zero() || p.Y.is_zero()) return INF;
    const U256 YY = mulp(p.Y, p.Y);
    U256 S = mulp(p.X, YY); S = addm(S, S, P); S = addm(S, S, P);
    const U256 XX = mulp(p.X, p.X);
    const U256 M = addm(addm(XX, XX, P), XX, P);
    const U256 X3 = subm(mulp(M, M), addm(S, S, P), P);
    U256 Y8 = mulp(YY, YY); Y8 = addm(Y8, Y8, P); Y8 = addm(Y8, Y8, P); Y8 = addm(Y8, Y8, P);
    const U256 Y3 = subm(mulp(M, subm(S, X3, P)), Y8, P);
    const U256 Z3 = mulp(addm(p.Y, p.Y, P), p.Z);
    return {X3, Y3, Z3};
}
static J add(const J& a, const J& b) {
    if (a.Z.is_zero()) return b;
    if (b.Z.is_zero()) return a;
    const U256 Z1Z1 = mulp(a.Z, a.Z), Z2Z2 = mulp(b.Z, b.Z);
    const U256 U1 = mulp(a.X, Z2Z2), U2 = mulp(b.X, Z1Z1);
    const U256 S1 = mulp(a.Y, mulp(b.Z, Z2Z2)), S2 = mulp(b.Y, mulp(a.Z, Z1Z1));
    if (U1 == U2) return S1 == S2 ? dbl(a) : INF;
    const U256 H = subm(U2, U1, P), R = subm(S2, S1, P);
    const U256 HH = mulp(H, H), HHH = mulp(H, HH), U1HH = mulp(U1, HH);
    const U256 X3 = subm(subm(mulp(R, R), HHH, P), addm(U1HH, U1HH, P), P);
    const U256 Y3 = subm(mulp(R, subm(U1HH, X3, P)), mulp(S1, HHH), P);
    const U256 Z3 = mulp(H, mulp(a.Z, b.Z));
    return {X3, Y3, Z3};
}
static J mulpt(const J& p, const U256& k) {
    J r = INF;
    for (int i = 255; i >= 0; --i) {
        r = dbl(r);
        if (k.bit(i)) r = add(r, p);
    }
    return r;
}
static const J G{hexu("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"),
                 hexu("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8"), ONE};
static void affine(const J& p, U256& x, U256& y) {
    const U256 zi = invp(p.Z), zi2 = mulp(zi, zi);
    x = mulp(p.X, zi2);
    y = mulp(p.Y, mulp(zi2, zi));
}
static bool on_curve(const U256& x, const U256& y) {
    return mulp(y, y) == addm(mulp(mulp(x, x), x), U256::from_u64(7), P);
}
// Publieke sleutel (33 of 65 bytes) naar een punt; false als hij ongeldig is.
static bool parse_pub(const Bytes& k, J& out) {
    if (k.size() == 33 && (k[0] == 2 || k[0] == 3)) {
        const U256 x = from_be(k.data() + 1, 32);
        if (x >= P) return false;
        const U256 y2 = addm(mulp(mulp(x, x), x), U256::from_u64(7), P);
        static const U256 e = shr1(shr1(P + ONE));
        U256 y = powm(y2, e, mulp);
        if (mulp(y, y) != y2) return false;
        if ((y.w[0] & 1) != (k[0] & 1u)) y = P - y;
        out = {x, y, ONE};
        return true;
    }
    if (k.size() == 65 && k[0] == 4) {
        const U256 x = from_be(k.data() + 1, 32), y = from_be(k.data() + 33, 32);
        if (x >= P || y >= P || !on_curve(x, y)) return false;
        out = {x, y, ONE};
        return true;
    }
    return false;
}
static Bytes compress(const J& p) {
    U256 x, y;
    affine(p, x, y);
    Bytes out(33);
    out[0] = (y.w[0] & 1) ? 3 : 2;
    to_be(x, out.data() + 1);
    return out;
}
static bool ecdsa_verify(const J& Q, const Hash& msg, const U256& r, const U256& s) {
    if (r.is_zero() || r >= N || s.is_zero() || s >= N) return false;
    U256 z = from_be(msg.data(), 32);
    if (z >= N) z = z - N;
    const U256 w = invn(s);
    const J R = add(mulpt(G, muln(z, w)), mulpt(Q, muln(r, w)));
    if (R.Z.is_zero()) return false;
    U256 x, y;
    affine(R, x, y);
    if (x >= N) x = x - N;
    return x == r;
}
// Strikte DER (BIP66), zonder het sighash-byte.
static bool parse_der(const Bytes& sig, U256& r, U256& s) {
    if (sig.size() < 8 || sig[0] != 0x30 || sig[1] != sig.size() - 2 || sig[2] != 0x02) return false;
    const size_t lr = sig[3];
    if (lr == 0 || 4 + lr + 2 > sig.size() || sig[4 + lr] != 0x02) return false;
    const size_t ls = sig[5 + lr];
    if (ls == 0 || 6 + lr + ls != sig.size()) return false;
    const uint8_t* pr = sig.data() + 4;
    const uint8_t* ps = sig.data() + 6 + lr;
    size_t nr = lr, ns = ls;
    while (nr > 0 && *pr == 0) { ++pr; --nr; }
    while (ns > 0 && *ps == 0) { ++ps; --ns; }
    if (nr > 32 || ns > 32) return false;
    r = from_be(pr, nr);
    s = from_be(ps, ns);
    return true;
}

// ---------- BIP143 ----------
static void put32(Bytes& v, uint32_t x) { for (int i = 0; i < 4; ++i) v.push_back(static_cast<uint8_t>(x >> (8 * i))); }
static void put64(Bytes& v, uint64_t x) { for (int i = 0; i < 8; ++i) v.push_back(static_cast<uint8_t>(x >> (8 * i))); }
static void putcs(Bytes& v, uint64_t n) {
    if (n < 0xfd) v.push_back(static_cast<uint8_t>(n));
    else if (n <= 0xffff) { v.push_back(0xfd); v.push_back(static_cast<uint8_t>(n)); v.push_back(static_cast<uint8_t>(n >> 8)); }
    else { v.push_back(0xfe); put32(v, static_cast<uint32_t>(n)); }
}
static Hash sighash143(const Tx& tx, size_t in, const Bytes& script_code, uint64_t amount, uint32_t ht) {
    const bool acp = ht & 0x80;
    const uint32_t base = ht & 0x1f;
    Hash zero{};
    Hash hp = zero, hs = zero, ho = zero;
    if (!acp) {
        Bytes v;
        for (const auto& i : tx.vin) { v.insert(v.end(), i.prev_txid.begin(), i.prev_txid.end()); put32(v, i.prev_n); }
        hp = sha256d(v);
    }
    if (!acp && base != 2 && base != 3) {
        Bytes v;
        for (const auto& i : tx.vin) put32(v, i.sequence);
        hs = sha256d(v);
    }
    if (base != 2 && base != 3) {
        Bytes v;
        for (const auto& o : tx.vout) { put64(v, o.value); putcs(v, o.script.size()); v.insert(v.end(), o.script.begin(), o.script.end()); }
        ho = sha256d(v);
    } else if (base == 3 && in < tx.vout.size()) {
        Bytes v;
        const auto& o = tx.vout[in];
        put64(v, o.value); putcs(v, o.script.size()); v.insert(v.end(), o.script.begin(), o.script.end());
        ho = sha256d(v);
    }
    Bytes pre;
    put32(pre, static_cast<uint32_t>(tx.version));
    pre.insert(pre.end(), hp.begin(), hp.end());
    pre.insert(pre.end(), hs.begin(), hs.end());
    pre.insert(pre.end(), tx.vin[in].prev_txid.begin(), tx.vin[in].prev_txid.end());
    put32(pre, tx.vin[in].prev_n);
    putcs(pre, script_code.size());
    pre.insert(pre.end(), script_code.begin(), script_code.end());
    put64(pre, amount);
    put32(pre, tx.vin[in].sequence);
    pre.insert(pre.end(), ho.begin(), ho.end());
    put32(pre, tx.locktime);
    put32(pre, ht);
    return sha256d(pre);
}

// ---------- multisig-script ----------
struct Multisig { int m = 0; std::vector<Bytes> keys; };
static bool parse_multisig(const Bytes& s, Multisig& ms) {
    if (s.size() < 3 || s.back() != 0xae || s[0] < 0x51 || s[0] > 0x60) return false;
    ms.m = s[0] - 0x50;
    size_t i = 1;
    while (i < s.size() - 2) {
        const uint8_t l = s[i];
        if (l != 33 && l != 65) return false;
        if (i + 1 + l > s.size() - 2) return false;
        ms.keys.emplace_back(s.begin() + static_cast<std::ptrdiff_t>(i + 1), s.begin() + static_cast<std::ptrdiff_t>(i + 1 + l));
        i += 1 + l;
    }
    if (i != s.size() - 2) return false;
    const int n = s[s.size() - 2] - 0x50;
    return n == static_cast<int>(ms.keys.size()) && ms.m >= 1 && ms.m <= n;
}
static Bytes multisig_script(int m, std::vector<Bytes> keys) {
    std::sort(keys.begin(), keys.end());
    Bytes s{static_cast<uint8_t>(0x50 + m)};
    for (const auto& k : keys) { s.push_back(static_cast<uint8_t>(k.size())); s.insert(s.end(), k.begin(), k.end()); }
    s.push_back(static_cast<uint8_t>(0x50 + keys.size()));
    s.push_back(0xae);
    return s;
}
static std::string p2wsh_address(const Bytes& script) {
    const Hash h = sha256(script);
    return bech32_address(kHrp, 0, std::span<const uint8_t>(h.data(), 32));
}

// ---------- base58 en BIP32 (alleen publieke afleiding) ----------
static bool b58check_decode(const std::string& s, Bytes& out) {
    static const char* alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    Bytes num;  // big-endian
    for (char ch : s) {
        const char* p = std::strchr(alphabet, ch);
        if (!p || ch == 0) return false;
        uint32_t carry = static_cast<uint32_t>(p - alphabet);
        for (auto it = num.rbegin(); it != num.rend(); ++it) {
            const uint32_t cur = *it * 58u + carry;
            *it = static_cast<uint8_t>(cur);
            carry = cur >> 8;
        }
        while (carry) { num.insert(num.begin(), static_cast<uint8_t>(carry)); carry >>= 8; }
    }
    size_t zeros = 0;
    while (zeros < s.size() && s[zeros] == '1') ++zeros;
    Bytes d(zeros, 0);
    d.insert(d.end(), num.begin(), num.end());
    if (d.size() < 5) return false;
    const Bytes body(d.begin(), d.end() - 4);
    const Hash c = sha256d(body);
    if (!std::equal(c.begin(), c.begin() + 4, d.end() - 4)) return false;
    out = body;
    return true;
}
struct XPub { std::string fp; Bytes key; Bytes chain; uint8_t depth = 0; uint32_t child = 0; };
static bool parse_xpub(const std::string& s, XPub& x) {
    Bytes d;
    if (!b58check_decode(s, d) || d.size() != 78) return false;
    x.depth = d[4];
    x.child = (uint32_t{d[9]} << 24) | (uint32_t{d[10]} << 16) | (uint32_t{d[11]} << 8) | d[12];
    x.chain.assign(d.begin() + 13, d.begin() + 45);
    x.key.assign(d.begin() + 45, d.end());
    J tmp;
    return parse_pub(x.key, tmp) && x.key.size() == 33;
}
static bool ckd_pub(const Bytes& K, const Bytes& c, uint32_t i, Bytes& Ki, Bytes& ci) {
    if (i & 0x80000000u) return false;
    Bytes data = K;
    for (int s = 24; s >= 0; s -= 8) data.push_back(static_cast<uint8_t>(i >> s));
    const auto I = hmac512(c, data);
    const U256 k = from_be(I.data(), 32);
    if (k >= N) return false;
    J pk;
    if (!parse_pub(K, pk)) return false;
    const J r = add(mulpt(G, k), pk);
    if (r.Z.is_zero()) return false;
    Ki = compress(r);
    ci.assign(I.begin() + 32, I.end());
    return true;
}

// ---------- zelftest ----------
static int selftest() {
    int fail = 0;
    auto check = [&](bool ok, const char* what) { std::printf("%s %s\n", ok ? "ok  " : "FOUT", what); if (!ok) ++fail; };
    const std::string abc = "abc";
    const auto h = sha512(Bytes(abc.begin(), abc.end()));
    std::printf("sha512(abc) = %s\n", hex_of(h.data(), 64).c_str());
    const std::string longmsg(1000, 'a');
    const auto h2 = sha512(Bytes(longmsg.begin(), longmsg.end()));
    std::printf("sha512(1000x a) = %s\n", hex_of(h2.data(), 64).c_str());
    const std::string key = "key", msg = "The quick brown fox jumps over the lazy dog";
    const auto hm = hmac512(Bytes(key.begin(), key.end()), Bytes(msg.begin(), msg.end()));
    std::printf("hmac512(key, fox) = %s\n", hex_of(hm.data(), 64).c_str());
    check(on_curve(G.X, G.Y), "G ligt op de curve");
    check(mulpt(G, N).Z.is_zero(), "n*G is het punt op oneindig");
    {
        U256 x, y;
        affine(mulpt(G, U256::from_u64(2)), x, y);
        U256 x2, y2;
        affine(add(G, G), x2, y2);
        check(x == x2 && y == y2 && on_curve(x, y), "2*G via dbl en via add gelijk en op de curve");
    }
    // BIP32-testvector 1: publieke afleiding m/0H -> m/0H/1 en m/0H/1/2H/2 -> .../1000000000.
    const char* pairs[2][3] = {
        {"xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw",
         "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ", "1"},
        {"xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV",
         "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy", "1000000000"}};
    for (auto& pr : pairs) {
        XPub a, b;
        if (!parse_xpub(pr[0], a) || !parse_xpub(pr[1], b)) { check(false, "testvector leesbaar (checksum)"); continue; }
        Bytes k, c;
        const bool ok = ckd_pub(a.key, a.chain, static_cast<uint32_t>(std::strtoul(pr[2], nullptr, 10)), k, c);
        check(ok && k == b.key && c == b.chain, (std::string("BIP32 publieke afleiding naar kind ") + pr[2]).c_str());
    }
    return fail ? 1 : 0;
}

// ---------- descriptor lezen ----------
struct Desc { int m = 2; std::vector<XPub> xpubs; };
static bool read_descriptor(const std::string& path, Desc& d) {
    std::ifstream f(path);
    if (!f) return false;
    std::stringstream ss;
    ss << f.rdbuf();
    const std::string t = ss.str();
    static const std::string b58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    auto is58 = [&](char ch) { return b58.find(ch) != std::string::npos; };
    auto ishex = [](char ch) { return std::isxdigit(static_cast<unsigned char>(ch)) != 0; };
    const size_t sm = t.find("sortedmulti(");
    if (sm != std::string::npos) d.m = std::atoi(t.c_str() + sm + 12);
    else {
        const size_t po = t.find(" of ");
        if (po != std::string::npos && po > 0 && std::isdigit(static_cast<unsigned char>(t[po - 1]))) d.m = t[po - 1] - '0';
    }
    size_t prev_end = 0;
    for (size_t i = 0; i < t.size();) {
        if (!is58(t[i])) { ++i; continue; }
        size_t j = i;
        while (j < t.size() && is58(t[j])) ++j;
        if (j - i >= 100 && j - i <= 120) {
            XPub x;
            if (parse_xpub(t.substr(i, j - i), x)) {
                // fingerprint: de laatste reeks van precies 8 hexcijfers tussen het vorige xpub en dit
                for (size_t k = prev_end; k + 8 <= i; ++k) {
                    if ((k == 0 || !ishex(t[k - 1])) && std::all_of(t.begin() + static_cast<std::ptrdiff_t>(k), t.begin() + static_cast<std::ptrdiff_t>(k + 8), ishex) &&
                        (k + 8 == t.size() || !ishex(t[k + 8]))) {
                        x.fp = t.substr(k, 8);
                        for (auto& ch : x.fp) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
                    }
                }
                d.xpubs.push_back(x);
                prev_end = j;
            }
        }
        i = j;
    }
    return !d.xpubs.empty();
}

// ---------- hoofdprogramma ----------
struct Spent { uint64_t value; Bytes script; };
struct Sig { size_t item; bool der_ok; uint32_t ht; int key; };
struct Input { size_t vin; std::string addr; uint64_t value; Multisig ms; bool script_matches; std::vector<Sig> sigs; };
struct Spend { uint32_t height; const Tx* tx; std::vector<Input> ins; };

int main(int argc, char** argv) {
    if (argc >= 2 && std::string(argv[1]) == "--selftest") return selftest();
    if (argc < 4) {
        std::fprintf(stderr, "gebruik: %s blk.dat xor.dat hoogte [descriptor-bestand]\n", argv[0]);
        return 2;
    }
    const uint32_t H = static_cast<uint32_t>(std::strtoul(argv[3], nullptr, 10));
    const Chain c = load_chain(read_file(argv[1]), read_file(argv[2]));
    if (!c.problemen.empty() || c.path.size() <= H) { std::fprintf(stderr, "chain onvolledig\n"); return 1; }

    std::map<std::pair<Hash, uint32_t>, Spent> p2wsh;  // onbestede P2WSH-outputs
    std::vector<Spend> spends;
    size_t sigs_total = 0, sigs_ok = 0;
    for (uint32_t h = 0; h <= H; ++h) {
        const Block& b = c.blocks[c.path[h]];
        for (const Tx& tx : b.txs) {
            Spend sp{h, &tx, {}};
            if (!tx.is_coinbase()) {
                for (size_t i = 0; i < tx.vin.size(); ++i) {
                    auto it = p2wsh.find({tx.vin[i].prev_txid, tx.vin[i].prev_n});
                    if (it == p2wsh.end()) continue;
                    const Spent prev = it->second;
                    p2wsh.erase(it);
                    if (i >= tx.witness.size() || tx.witness[i].size() < 2) continue;
                    const auto& wit = tx.witness[i];
                    Input in{i, classify(prev.script).address, prev.value, {}, false, {}};
                    const Bytes& ws = wit.back();
                    const Hash wh = sha256(ws);
                    in.script_matches = std::equal(wh.begin(), wh.end(), prev.script.begin() + 2);
                    if (!parse_multisig(ws, in.ms)) continue;
                    std::vector<J> pts(in.ms.keys.size());
                    std::vector<bool> pk_ok(in.ms.keys.size());
                    for (size_t k = 0; k < pts.size(); ++k) pk_ok[k] = parse_pub(in.ms.keys[k], pts[k]);
                    for (size_t item = 1; item + 1 < wit.size(); ++item) {
                        const Bytes& s = wit[item];
                        Sig sg{item, false, 0, -1};
                        if (!s.empty()) {
                            sg.ht = s.back();
                            U256 r, ss;
                            const Bytes der(s.begin(), s.end() - 1);
                            sg.der_ok = parse_der(der, r, ss);
                            if (sg.der_ok) {
                                const Hash z = sighash143(tx, i, ws, prev.value, sg.ht);
                                for (size_t k = 0; k < pts.size(); ++k)
                                    if (pk_ok[k] && ecdsa_verify(pts[k], z, r, ss)) { sg.key = static_cast<int>(k); break; }
                            }
                            ++sigs_total;
                            if (sg.key >= 0) ++sigs_ok;
                        }
                        in.sigs.push_back(sg);
                    }
                    sp.ins.push_back(std::move(in));
                }
            }
            for (uint32_t n = 0; n < tx.vout.size(); ++n) {
                const auto& s = tx.vout[n].script;
                if (s.size() == 34 && s[0] == 0x00 && s[1] == 0x20) p2wsh[{tx.txid, n}] = {tx.vout[n].value, s};
            }
            if (!sp.ins.empty()) spends.push_back(std::move(sp));
        }
    }

    // Saldo per P2WSH-adres op H.
    std::map<std::string, uint64_t> bal;
    for (const auto& [op, sp] : p2wsh) bal[classify(sp.script).address] += sp.value;

    Desc d;
    const bool have_desc = argc >= 5 && read_descriptor(argv[4], d);
    if (argc >= 5 && !have_desc) { std::fprintf(stderr, "descriptor niet te lezen of zonder geldige xpub\n"); return 1; }
    std::map<Bytes, std::string> key_label;                    // afgeleide sleutel -> "FP /tak/index"
    std::map<std::string, std::string> addr_label;             // P2WSH-adres van de descriptor -> "/tak/index"
    const uint32_t GAP = 1000;
    if (have_desc) {
        std::printf("Descriptor: %d-van-%zu, xpubs met fingerprint:", d.m, d.xpubs.size());
        for (const auto& x : d.xpubs) std::printf(" %s", x.fp.empty() ? "(geen)" : x.fp.c_str());
        std::printf("\n");
        for (int br = -1; br <= 1; ++br) {
            std::vector<std::vector<Bytes>> per(d.xpubs.size());
            for (size_t x = 0; x < d.xpubs.size(); ++x) {
                Bytes K = d.xpubs[x].key, C = d.xpubs[x].chain;
                if (br >= 0) {
                    Bytes K2, C2;
                    if (!ckd_pub(K, C, static_cast<uint32_t>(br), K2, C2)) continue;
                    K = K2; C = C2;
                }
                per[x].resize(GAP);
                for (uint32_t i = 0; i < GAP; ++i) {
                    Bytes ki, ci;
                    if (!ckd_pub(K, C, i, ki, ci)) continue;
                    per[x][i] = ki;
                    key_label[ki] = (d.xpubs[x].fp.empty() ? "?" : d.xpubs[x].fp) + (br >= 0 ? " /" + std::to_string(br) : std::string(" ")) + "/" + std::to_string(i);
                }
            }
            for (uint32_t i = 0; i < GAP; ++i) {
                std::vector<Bytes> keys;
                for (auto& v : per) if (!v.empty() && !v[i].empty()) keys.push_back(v[i]);
                if (keys.size() != d.xpubs.size()) continue;
                addr_label[p2wsh_address(multisig_script(d.m, keys))] = (br >= 0 ? "/" + std::to_string(br) : std::string()) + "/" + std::to_string(i);
            }
        }
    }

    std::printf("Uitgaven van P2WSH-multisig tot en met blok %u (eigen ECDSA-controle, sighash BIP143)\n", H);
    std::printf("Handtekeningen: %zu, waarvan %zu geldig voor een van de sleutels in het script\n\n", sigs_total, sigs_ok);
    for (const auto& sp : spends) {
        std::printf("blok %u  tx %s\n", sp.height, display_hex(sp.tx->txid).c_str());
        for (const auto& in : sp.ins) {
            const bool sorted = std::is_sorted(in.ms.keys.begin(), in.ms.keys.end());
            std::printf("  input %zu: %s  %s BTGS  %d-van-%zu  %s%s",
                        in.vin, in.addr.c_str(), sats(in.value).c_str(), in.ms.m, in.ms.keys.size(),
                        sorted ? "sleutels gesorteerd (past bij sortedmulti)" : "sleutels NIET gesorteerd",
                        in.script_matches ? "" : "  SCRIPT PAST NIET BIJ HET ADRES");
            if (have_desc) {
                auto it = addr_label.find(in.addr);
                std::printf("  descriptor: %s", it == addr_label.end() ? "geen adres van deze descriptor" : it->second.c_str());
            }
            std::printf("\n");
            for (size_t k = 0; k < in.ms.keys.size(); ++k) {
                bool signed_ = false;
                for (const auto& sg : in.sigs) if (sg.key == static_cast<int>(k)) signed_ = true;
                std::string lab;
                if (have_desc) {
                    auto it = key_label.find(in.ms.keys[k]);
                    lab = "  " + (it == key_label.end() ? std::string("(niet uit de descriptor)") : it->second);
                }
                std::printf("    sleutel %zu %s %s%s\n", k + 1, hexs(in.ms.keys[k]).c_str(), signed_ ? "TEKENDE" : "       ", lab.c_str());
            }
            for (const auto& sg : in.sigs)
                if (sg.key < 0) std::printf("    handtekening in item %zu: %s\n", sg.item, sg.der_ok ? "geldig voor geen van de sleutels" : "geen geldige DER of leeg");
                else if (sg.ht != 1) std::printf("    handtekening in item %zu: sighash-type %u\n", sg.item, sg.ht);
        }
        std::printf("  outputs:");
        for (const auto& o : sp.tx->vout) {
            const std::string a = classify(o.script).address;
            std::printf("  %s %s", a.empty() ? "(geen adres)" : a.c_str(), sats(o.value).c_str());
        }
        std::printf("\n\n");
    }

    if (have_desc) {
        std::printf("P2WSH-adressen met saldo op %u die bij de descriptor horen:\n", H);
        size_t n = 0;
        for (const auto& [a, v] : bal) {
            auto it = addr_label.find(a);
            if (it == addr_label.end()) continue;
            std::printf("  %s  %s BTGS  %s\n", a.c_str(), sats(v).c_str(), it->second.c_str());
            ++n;
        }
        if (n == 0) std::printf("  geen\n");
    }
    return 0;
}
