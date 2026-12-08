// MuHash3072 zoals in Bitcoin Core (src/crypto/muhash.cpp), zonder library:
// de hash van een verzameling is het product van de elementen modulo
// p = 2^3072 - 1103717, daarna SHA-256 over de 384 bytes (little-endian).
// Elk element wordt via SHA-256 en ChaCha20 (384 bytes keystream) een getal.
//
// Core houdt teller en noemer bij om ook te kunnen verwijderen. Een set die in
// één keer wordt opgebouwd heeft alleen een teller nodig: de noemer is 1.
#pragma once
#include <array>
#include <cstdint>
#include <span>
#include <vector>

#include "sha256.hpp"
#include "utxo.hpp"

namespace btgs {

namespace detail {
inline uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
inline void quarter(std::array<uint32_t, 16>& s, int a, int b, int c, int d) {
    s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 16);
    s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 12);
    s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 8);
    s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 7);
}
}  // namespace detail

// Eén ChaCha20-blok (RFC 8439) met een sleutel van 32 bytes en nonce 0.
inline std::array<uint8_t, 64> chacha20_block(const Hash& key, uint32_t counter) {
    std::array<uint32_t, 16> st{0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
    for (int i = 0; i < 8; ++i)
        st[4 + i] = uint32_t{key[4 * i]} | (uint32_t{key[4 * i + 1]} << 8) | (uint32_t{key[4 * i + 2]} << 16) |
                    (uint32_t{key[4 * i + 3]} << 24);
    st[12] = counter;
    std::array<uint32_t, 16> w = st;
    for (int round = 0; round < 10; ++round) {
        detail::quarter(w, 0, 4, 8, 12); detail::quarter(w, 1, 5, 9, 13);
        detail::quarter(w, 2, 6, 10, 14); detail::quarter(w, 3, 7, 11, 15);
        detail::quarter(w, 0, 5, 10, 15); detail::quarter(w, 1, 6, 11, 12);
        detail::quarter(w, 2, 7, 8, 13); detail::quarter(w, 3, 4, 9, 14);
    }
    std::array<uint8_t, 64> out{};
    for (int i = 0; i < 16; ++i) {
        const uint32_t v = w[i] + st[i];
        for (int k = 0; k < 4; ++k) out[4 * i + k] = static_cast<uint8_t>(v >> (8 * k));
    }
    return out;
}

// Getal van 3072 bit in 96 limbs van 32 bit (little-endian), modulo p.
class Num3072 {
public:
    static constexpr size_t kLimbs = 96;
    static constexpr uint32_t kC = 1103717;  // p = 2^3072 - kC

    Num3072() { v_.fill(0); v_[0] = 1; }

    static Num3072 from_le_bytes(std::span<const uint8_t> b) {
        Num3072 n;
        for (size_t i = 0; i < kLimbs; ++i)
            n.v_[i] = uint32_t{b[4 * i]} | (uint32_t{b[4 * i + 1]} << 8) | (uint32_t{b[4 * i + 2]} << 16) |
                      (uint32_t{b[4 * i + 3]} << 24);
        return n;
    }

    // Volledig gereduceerd (kleiner dan p), 384 bytes little-endian.
    std::array<uint8_t, 384> to_le_bytes() const {
        Num3072 r = *this;
        r.full_reduce();
        std::array<uint8_t, 384> out{};
        for (size_t i = 0; i < kLimbs; ++i)
            for (int k = 0; k < 4; ++k) out[4 * i + k] = static_cast<uint8_t>(r.v_[i] >> (8 * k));
        return out;
    }

    void mul(const Num3072& o) {
        std::array<uint32_t, 2 * kLimbs> r{};
        for (size_t i = 0; i < kLimbs; ++i) {
            uint64_t carry = 0;
            for (size_t j = 0; j < kLimbs; ++j) {
                const uint64_t t = uint64_t{v_[i]} * o.v_[j] + r[i + j] + carry;
                r[i + j] = static_cast<uint32_t>(t);
                carry = t >> 32;
            }
            r[i + kLimbs] = static_cast<uint32_t>(carry);
        }
        // r = H * 2^3072 + L  is congruent met  L + H * kC
        std::array<uint32_t, kLimbs> t{};
        uint64_t carry = 0;
        for (size_t i = 0; i < kLimbs; ++i) {
            const uint64_t x = uint64_t{r[kLimbs + i]} * kC + r[i] + carry;
            t[i] = static_cast<uint32_t>(x);
            carry = x >> 32;
        }
        // carry is hooguit 2^21: nog een keer terugvouwen, zo nodig twee keer
        while (carry != 0) {
            uint64_t add = carry * kC;
            carry = 0;
            for (size_t i = 0; i < kLimbs && add != 0; ++i) {
                const uint64_t x = uint64_t{t[i]} + add;
                t[i] = static_cast<uint32_t>(x);
                add = x >> 32;
            }
            carry = add;  // 1 als het getal over 2^3072 liep
        }
        v_ = t;
        full_reduce();
    }

private:
    // Is het getal >= p, trek p af (gelijk aan: tel kC op en laat 2^3072 vallen).
    void full_reduce() {
        std::array<uint32_t, kLimbs> t = v_;
        uint64_t add = kC;
        for (size_t i = 0; i < kLimbs && add != 0; ++i) {
            const uint64_t x = uint64_t{t[i]} + add;
            t[i] = static_cast<uint32_t>(x);
            add = x >> 32;
        }
        if (add != 0) v_ = t;  // overflow: het getal was >= p
    }

    std::array<uint32_t, kLimbs> v_;
};

class MuHash3072 {
public:
    void insert(std::span<const uint8_t> data) {
        const Hash key = sha256(data);
        std::array<uint8_t, 384> stream{};
        for (uint32_t i = 0; i < 6; ++i) {
            const auto blk = chacha20_block(key, i);
            std::copy(blk.begin(), blk.end(), stream.begin() + 64 * i);
        }
        numerator_.mul(Num3072::from_le_bytes(std::span<const uint8_t>(stream.data(), stream.size())));
    }

    Hash finalize() const {
        const auto bytes = numerator_.to_le_bytes();
        return sha256(std::span<const uint8_t>(bytes.data(), bytes.size()));
    }

private:
    Num3072 numerator_;
};

namespace detail {
inline void put_u32(std::vector<uint8_t>& v, uint32_t x) {
    for (int k = 0; k < 4; ++k) v.push_back(static_cast<uint8_t>(x >> (8 * k)));
}
inline void put_u64(std::vector<uint8_t>& v, uint64_t x) {
    for (int k = 0; k < 8; ++k) v.push_back(static_cast<uint8_t>(x >> (8 * k)));
}
inline void put_compact(std::vector<uint8_t>& v, uint64_t n) {
    if (n < 253) {
        v.push_back(static_cast<uint8_t>(n));
    } else if (n <= 0xffff) {
        v.push_back(253);
        v.push_back(static_cast<uint8_t>(n));
        v.push_back(static_cast<uint8_t>(n >> 8));
    } else {
        v.push_back(254);
        put_u32(v, static_cast<uint32_t>(n));
    }
}
}  // namespace detail

// TxOutSer uit kernel/coinstats.cpp: outpoint, (hoogte << 1) + coinbase, en de output.
inline std::vector<uint8_t> txout_ser(const OutPoint& op, const Coin& coin) {
    std::vector<uint8_t> v;
    v.insert(v.end(), op.txid.begin(), op.txid.end());
    detail::put_u32(v, op.n);
    detail::put_u32(v, (coin.height << 1) + (coin.coinbase ? 1u : 0u));
    detail::put_u64(v, coin.value);
    detail::put_compact(v, coin.script.size());
    v.insert(v.end(), coin.script.begin(), coin.script.end());
    return v;
}

}  // namespace btgs
