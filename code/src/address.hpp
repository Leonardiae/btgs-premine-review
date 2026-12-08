// Adressen uit een scriptPubKey: base58check en bech32/bech32m, zonder library.
// Prefixen van BTGS mainnet: PUBKEY_ADDRESS 38, SCRIPT_ADDRESS 22, hrp "bcg"
// (src/kernel/chainparams.cpp, regels rond 132-137 van btgs-core-old@45cd1e8).
#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "sha256.hpp"

namespace btgs {

inline constexpr uint8_t kPubkeyPrefix = 38;
inline constexpr uint8_t kScriptPrefix = 22;
inline constexpr const char* kHrp = "bcg";

inline std::string base58check(uint8_t version, std::span<const uint8_t> payload) {
    static const char* alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    std::vector<uint8_t> d;
    d.push_back(version);
    d.insert(d.end(), payload.begin(), payload.end());
    const Hash c = sha256d(d);
    d.insert(d.end(), c.begin(), c.begin() + 4);

    size_t zeros = 0;
    while (zeros < d.size() && d[zeros] == 0) ++zeros;
    std::vector<uint8_t> num(d.begin() + static_cast<std::ptrdiff_t>(zeros), d.end());
    std::string out;
    while (!num.empty()) {  // herhaald delen door 58; resten zijn de cijfers, laagste eerst
        uint32_t rem = 0;
        std::vector<uint8_t> q;
        for (uint8_t b : num) {
            const uint32_t cur = rem * 256 + b;
            const uint8_t qd = static_cast<uint8_t>(cur / 58);
            rem = cur % 58;
            if (!q.empty() || qd != 0) q.push_back(qd);
        }
        out.push_back(alphabet[rem]);
        num = std::move(q);
    }
    out.append(zeros, '1');
    std::reverse(out.begin(), out.end());
    return out;
}

namespace detail {

inline uint32_t bech32_polymod(const std::vector<uint8_t>& values) {
    static constexpr uint32_t gen[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
    uint32_t chk = 1;
    for (uint8_t v : values) {
        const uint8_t top = static_cast<uint8_t>(chk >> 25);
        chk = ((chk & 0x1ffffff) << 5) ^ v;
        for (int i = 0; i < 5; ++i)
            if ((top >> i) & 1) chk ^= gen[i];
    }
    return chk;
}

// 8-bits naar 5-bits groepen, met opvulling.
inline std::vector<uint8_t> to_5bit(std::span<const uint8_t> in) {
    std::vector<uint8_t> out;
    uint32_t acc = 0;
    int bits = 0;
    for (uint8_t b : in) {
        acc = (acc << 8) | b;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out.push_back(static_cast<uint8_t>((acc >> bits) & 31));
        }
    }
    if (bits > 0) out.push_back(static_cast<uint8_t>((acc << (5 - bits)) & 31));
    return out;
}

}  // namespace detail

// Witness-adres: versie 0 gebruikt bech32, hogere versies bech32m (BIP173, BIP350).
inline std::string bech32_address(const std::string& hrp, int witness_version, std::span<const uint8_t> program) {
    static const char* charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    std::vector<uint8_t> data{static_cast<uint8_t>(witness_version)};
    const auto prog5 = detail::to_5bit(program);
    data.insert(data.end(), prog5.begin(), prog5.end());

    std::vector<uint8_t> values;
    for (char c : hrp) values.push_back(static_cast<uint8_t>(c) >> 5);
    values.push_back(0);
    for (char c : hrp) values.push_back(static_cast<uint8_t>(c) & 31);
    values.insert(values.end(), data.begin(), data.end());
    values.insert(values.end(), 6, 0);
    const uint32_t constant = witness_version == 0 ? 1 : 0x2bc830a3;
    const uint32_t mod = detail::bech32_polymod(values) ^ constant;

    std::string out = hrp + "1";
    for (uint8_t d : data) out.push_back(charset[d]);
    for (int i = 0; i < 6; ++i) out.push_back(charset[(mod >> (5 * (5 - i))) & 31]);
    return out;
}

struct Dest {
    std::string type;     // naam zoals scriptPubKey.type in Bitcoin Core
    std::string address;  // leeg als het script geen adres heeft
};

inline Dest classify(const std::vector<uint8_t>& s) {
    const size_t n = s.size();
    if (n == 25 && s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14 && s[23] == 0x88 && s[24] == 0xac)
        return {"pubkeyhash", base58check(kPubkeyPrefix, std::span<const uint8_t>(s.data() + 3, 20))};
    if (n == 23 && s[0] == 0xa9 && s[1] == 0x14 && s[22] == 0x87)
        return {"scripthash", base58check(kScriptPrefix, std::span<const uint8_t>(s.data() + 2, 20))};
    if (n == 22 && s[0] == 0x00 && s[1] == 0x14)
        return {"witness_v0_keyhash", bech32_address(kHrp, 0, std::span<const uint8_t>(s.data() + 2, 20))};
    if (n == 34 && s[0] == 0x00 && s[1] == 0x20)
        return {"witness_v0_scripthash", bech32_address(kHrp, 0, std::span<const uint8_t>(s.data() + 2, 32))};
    if (n == 34 && s[0] == 0x51 && s[1] == 0x20)
        return {"witness_v1_taproot", bech32_address(kHrp, 1, std::span<const uint8_t>(s.data() + 2, 32))};
    if ((n == 35 && s[0] == 33 && s[34] == 0xac) || (n == 67 && s[0] == 65 && s[66] == 0xac)) return {"pubkey", ""};
    return {"nonstandard", ""};
}

}  // namespace btgs
