// De UTXO-set opbouwen uit de blokken, met boekhouding die laat zien of er
// niets verloren gaat: ontbrekende inputs, dubbele outputs, te veel of te
// weinig geclaimde coinbase.
#pragma once
#include <cstdint>
#include <cstring>
#include <unordered_map>
#include <vector>

#include "block.hpp"

namespace btgs {

inline constexpr uint64_t kCoin = 100'000'000;

// Subsidie per blok. Gelezen in de broncode van de node: halvering elke
// 110.000 blokken (chainparams.cpp:77) en 2.500.000 BTGS op blok 1
// (validation.cpp). Hier niet tegen de broncode getoetst; de boekhouding
// (unclaimed/overclaims) laat zien of de regel de chain klopt.
inline uint64_t subsidy(uint32_t height) {
    if (height == 1) return 2'500'000ULL * kCoin;
    const uint32_t halvings = height / 110'000;
    if (halvings >= 64) return 0;
    return (50ULL * kCoin) >> halvings;
}

struct OutPoint {
    Hash txid{};
    uint32_t n = 0;
    bool operator==(const OutPoint& o) const { return n == o.n && txid == o.txid; }
};

struct OutPointHash {
    size_t operator()(const OutPoint& o) const {
        uint64_t a = 0;
        std::memcpy(&a, o.txid.data(), sizeof a);
        return static_cast<size_t>(a ^ (uint64_t{o.n} * 0x9E3779B97F4A7C15ULL));
    }
};

struct Coin {
    uint64_t value = 0;
    std::vector<uint8_t> script;
    uint32_t height = 0;  // hoogte van het blok waarin de output is gemaakt
    bool coinbase = false;
};

// Zoals CScript::IsUnspendable: begint met OP_RETURN of is groter dan 10.000 bytes.
inline bool is_unspendable(const std::vector<uint8_t>& s) {
    return (!s.empty() && s[0] == 0x6a) || s.size() > 10'000;
}

class UtxoSet {
public:
    std::unordered_map<OutPoint, Coin, OutPointHash> coins;
    uint64_t total = 0;  // som van alle onbestede outputs, in satoshi

    // boekhouding
    uint64_t genesis_sats = 0;
    uint64_t unspendable_outputs = 0, unspendable_sats = 0;
    uint64_t unclaimed_sats = 0;
    uint64_t overclaims = 0, negative_fees = 0;
    uint64_t missing_inputs = 0, duplicate_outputs = 0;

    // Blokken moeten in volgorde van hoogte worden toegepast.
    void apply(const Block& b, uint32_t height) {
        uint64_t fees = 0, coinbase_out = 0;
        for (size_t t = 0; t < b.txs.size(); ++t) {
            const Tx& tx = b.txs[t];
            uint64_t in_sum = 0, out_sum = 0;
            if (t > 0) {
                for (const TxIn& in : tx.vin) {
                    auto it = coins.find(OutPoint{in.prev_txid, in.prev_n});
                    if (it == coins.end()) {
                        ++missing_inputs;
                        continue;
                    }
                    in_sum += it->second.value;
                    total -= it->second.value;
                    coins.erase(it);
                }
            }
            for (uint32_t n = 0; n < tx.vout.size(); ++n) {
                const TxOut& o = tx.vout[n];
                out_sum += o.value;
                if (height == 0) {  // het genesisblok komt nooit in de UTXO-set
                    genesis_sats += o.value;
                } else if (is_unspendable(o.script)) {
                    ++unspendable_outputs;
                    unspendable_sats += o.value;
                } else if (coins.emplace(OutPoint{tx.txid, n}, Coin{o.value, o.script, height, t == 0}).second) {
                    total += o.value;
                } else {
                    ++duplicate_outputs;
                }
            }
            if (t == 0) {
                coinbase_out = out_sum;
            } else if (in_sum >= out_sum) {
                fees += in_sum - out_sum;
            } else {
                ++negative_fees;
            }
        }
        if (height >= 1) {
            const uint64_t allowed = subsidy(height) + fees;
            if (coinbase_out > allowed) ++overclaims;
            else unclaimed_sats += allowed - coinbase_out;
        }
    }

    // Bogosize zoals Bitcoin Core (kernel/coinstats.cpp): per output 32+4+4+8+2 plus de scriptlengte.
    uint64_t bogosize() const {
        uint64_t s = 0;
        for (const auto& [op, coin] : coins) s += 32 + 4 + 4 + 8 + 2 + coin.script.size();
        return s;
    }
};

}  // namespace btgs
