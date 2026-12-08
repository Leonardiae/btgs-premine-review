// 256-bit getal zonder teken, voor target en chainwork. Little-endian woorden.
#pragma once
#include <array>
#include <compare>
#include <cstdint>
#include <string>

namespace btgs {

struct U256 {
    std::array<uint64_t, 4> w{};  // w[0] is het minst significante woord

    static U256 from_le_bytes(const uint8_t* p) {
        U256 r;
        for (int i = 0; i < 4; ++i)
            for (int j = 7; j >= 0; --j) r.w[i] = (r.w[i] << 8) | p[8 * i + j];
        return r;
    }

    static U256 from_u64(uint64_t v) {
        U256 r;
        r.w[0] = v;
        return r;
    }

    bool is_zero() const { return (w[0] | w[1] | w[2] | w[3]) == 0; }
    bool bit(int i) const { return (w[i / 64] >> (i % 64)) & 1; }
    void set_bit(int i) { w[i / 64] |= uint64_t{1} << (i % 64); }

    U256 shl1() const {
        U256 r;
        for (int i = 3; i >= 0; --i) r.w[i] = (w[i] << 1) | (i > 0 ? (w[i - 1] >> 63) : 0);
        return r;
    }

    friend U256 operator+(const U256& a, const U256& b) {
        U256 r;
        uint64_t carry = 0;
        for (int i = 0; i < 4; ++i) {
            const uint64_t s = a.w[i] + b.w[i];
            const uint64_t c1 = s < a.w[i] ? 1 : 0;
            r.w[i] = s + carry;
            const uint64_t c2 = r.w[i] < s ? 1 : 0;
            carry = c1 | c2;  // beide kunnen niet tegelijk 1 zijn
        }
        return r;  // modulo 2^256
    }

    friend U256 operator-(const U256& a, const U256& b) {
        U256 r;
        uint64_t borrow = 0;
        for (int i = 0; i < 4; ++i) {
            const uint64_t d = a.w[i] - b.w[i];
            const uint64_t b1 = a.w[i] < b.w[i] ? 1 : 0;
            r.w[i] = d - borrow;
            const uint64_t b2 = d < borrow ? 1 : 0;
            borrow = b1 | b2;
        }
        return r;  // modulo 2^256
    }

    U256 operator~() const {
        U256 r;
        for (int i = 0; i < 4; ++i) r.w[i] = ~w[i];
        return r;
    }

    friend bool operator==(const U256& a, const U256& b) { return a.w == b.w; }
    friend std::strong_ordering operator<=>(const U256& a, const U256& b) {
        for (int i = 3; i >= 0; --i)
            if (a.w[i] != b.w[i]) return a.w[i] <=> b.w[i];
        return std::strong_ordering::equal;
    }

    // Deling door herhaald aftrekken (256 stappen); d moet niet nul zijn.
    static U256 div(const U256& n, const U256& d) {
        U256 q, r;
        for (int i = 255; i >= 0; --i) {
            const bool carry = r.bit(255);
            r = r.shl1();
            if (n.bit(i)) r.w[0] |= 1;
            if (carry || r >= d) {
                r = r - d;
                q.set_bit(i);
            }
        }
        return q;
    }

    // 64 hexcijfers, meest significante eerst (zoals getblockchaininfo.chainwork).
    std::string to_hex() const {
        static const char* digits = "0123456789abcdef";
        std::string s;
        for (int i = 3; i >= 0; --i)
            for (int sh = 60; sh >= 0; sh -= 4) s.push_back(digits[(w[i] >> sh) & 0xf]);
        return s;
    }
};

// Compact "bits" naar target, zoals arith_uint256::SetCompact in Bitcoin Core.
struct Compact {
    U256 target;
    bool negative = false;
    bool overflow = false;
};

inline Compact decode_compact(uint32_t bits) {
    Compact c;
    const uint32_t size = bits >> 24;
    uint32_t word = bits & 0x007fffff;
    std::array<uint8_t, 32> bytes{};
    if (size <= 3) {
        word >>= 8 * (3 - size);
        for (int k = 0; k < 3; ++k) bytes[k] = static_cast<uint8_t>(word >> (8 * k));
    } else {
        for (uint32_t k = 0; k < 3; ++k) {
            const uint8_t b = static_cast<uint8_t>(word >> (8 * k));
            const uint32_t idx = size - 3 + k;
            if (idx < 32) bytes[idx] = b;
            else if (b != 0) c.overflow = true;
        }
    }
    c.target = U256::from_le_bytes(bytes.data());
    c.negative = word != 0 && (bits & 0x00800000) != 0;
    return c;
}

// Werk van één blok: 2^256 / (target + 1), berekend als in GetBlockProof.
inline U256 block_work(const U256& target) {
    if (target.is_zero()) return U256{};
    return U256::div(~target, target + U256::from_u64(1)) + U256::from_u64(1);
}

}  // namespace btgs
