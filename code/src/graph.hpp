// Transactiegraaf van de keten (hoogte 1 tot en met H), voor de analyses van de
// community-scripts nagebouwd: wie gaf wat uit, wie ontving wat, welke adressen
// werden samen uitgegeven.
//
// Twee soorten "eigenaar" van een output, zoals de scripts ze gebruiken:
//  - owner_a: peel_follow, miners, link_check, clusters (adres, "pubkey:<hex>",
//    of "<type>:<eerste 40 hexcijfers van het script>")
//  - owner_b: vesting_model (adres, of "<type>:<eerste 30 hexcijfers>")
#pragma once
#include <algorithm>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

#include "address.hpp"
#include "chain.hpp"
#include "utxo.hpp"

namespace btgs {

inline std::string hex_of(const uint8_t* p, size_t n) {
    static const char* dg = "0123456789abcdef";
    std::string s;
    s.reserve(2 * n);
    for (size_t i = 0; i < n; ++i) {
        s.push_back(dg[p[i] >> 4]);
        s.push_back(dg[p[i] & 0xf]);
    }
    return s;
}

// Staat het script na de eerste byte alleen uit pushes (IsPushOnly)?
inline bool push_only_from(const std::vector<uint8_t>& s, size_t i) {
    while (i < s.size()) {
        const uint8_t op = s[i++];
        if (op > 0x60) return false;  // alles boven OP_16 is geen push
        size_t len = 0;
        if (op < 0x4c) {
            len = op;
        } else if (op == 0x4c) {
            if (i + 1 > s.size()) return false;
            len = s[i++];
        } else if (op == 0x4d) {
            if (i + 2 > s.size()) return false;
            len = size_t{s[i]} | (size_t{s[i + 1]} << 8);
            i += 2;
        } else if (op == 0x4e) {
            if (i + 4 > s.size()) return false;
            len = size_t{s[i]} | (size_t{s[i + 1]} << 8) | (size_t{s[i + 2]} << 16) | (size_t{s[i + 3]} << 24);
            i += 4;
        }
        if (i + len > s.size()) return false;
        i += len;
    }
    return true;
}

// Naam van het scripttype zoals Bitcoin Core die in scriptPubKey.type zet.
inline std::string core_type(const std::vector<uint8_t>& s) {
    const Dest d = classify(s);
    if (!d.address.empty() || d.type == "pubkey") return d.type;
    if (!s.empty() && s[0] == 0x6a && push_only_from(s, 1)) return "nulldata";
    // bare multisig: OP_m <sleutels> OP_n OP_CHECKMULTISIG
    if (s.size() >= 37 && s.back() == 0xae && s[0] >= 0x51 && s[0] <= 0x60 && s[s.size() - 2] >= 0x51 &&
        s[s.size() - 2] <= 0x60) {
        size_t i = 1, keys = 0;
        bool ok = true;
        while (i < s.size() - 2) {
            const size_t len = s[i];
            if ((len != 33 && len != 65) || i + 1 + len > s.size() - 2) {
                ok = false;
                break;
            }
            i += 1 + len;
            ++keys;
        }
        const size_t m = s[0] - 0x50, n = s[s.size() - 2] - 0x50;
        if (ok && i == s.size() - 2 && keys == n && m <= n) return "multisig";
    }
    // witness-programma van een andere versie of lengte
    if (s.size() >= 4 && s.size() <= 42 && (s[0] == 0x00 || (s[0] >= 0x51 && s[0] <= 0x60)) &&
        s[1] >= 2 && s[1] <= 40 && s[1] == s.size() - 2)
        return "witness_unknown";
    return "nonstandard";
}

inline std::string pubkey_hex(const std::vector<uint8_t>& s) {
    const size_t len = s[0];
    return hex_of(s.data() + 1, len);
}

inline std::string owner_a(const std::vector<uint8_t>& s) {
    const Dest d = classify(s);
    if (!d.address.empty()) return d.address;
    const std::string t = core_type(s);
    if (t == "pubkey") return "pubkey:" + pubkey_hex(s);
    return t + ":" + hex_of(s.data(), s.size()).substr(0, 40);
}

inline std::string owner_b(const std::vector<uint8_t>& s) {
    const Dest d = classify(s);
    if (!d.address.empty()) return d.address;
    return core_type(s) + ":" + hex_of(s.data(), s.size()).substr(0, 30);
}

struct GOut {
    uint64_t value = 0;
    uint32_t owner = 0;
    uint32_t n = 0;       // positie in de transactie
    uint32_t tx = 0;      // transactie die hem maakte
    int64_t spent_by = -1;  // transactie die hem uitgaf, of -1
};

struct GTx {
    Hash txid{};
    uint32_t height = 0;
    uint32_t time = 0;
    bool coinbase = false;
    std::vector<uint32_t> ins;   // out-ids
    std::vector<uint32_t> outs;  // out-ids, zonder nulldata
};

struct Graph {
    std::vector<std::string> names;  // owner-id naar naam
    std::unordered_map<std::string, uint32_t> ids;
    std::vector<GOut> outs;
    std::vector<GTx> txs;
    std::vector<uint32_t> block_time;  // per hoogte
    std::vector<uint32_t> premine;     // outputs van de coinbase van blok 1
    size_t missing_inputs = 0;

    uint32_t intern(const std::string& s) {
        auto it = ids.find(s);
        if (it != ids.end()) return it->second;
        const uint32_t id = static_cast<uint32_t>(names.size());
        names.push_back(s);
        ids.emplace(s, id);
        return id;
    }
    bool unspent(uint32_t o) const { return outs[o].spent_by < 0; }
};

// Bouwt de graaf voor hoogte 1 tot en met H, met nulldata-outputs overgeslagen
// (zoals peel_follow, miners en link_check).
template <class OwnerFn>
Graph build_graph(const Chain& c, uint32_t H, OwnerFn owner) {
    Graph g;
    g.block_time.assign(H + 1, 0);
    std::unordered_map<OutPoint, uint32_t, OutPointHash> map;
    for (uint32_t h = 1; h <= H; ++h) {
        const Block& b = c.blocks[c.path[h]];
        g.block_time[h] = b.h.time;
        for (const Tx& tx : b.txs) {
            GTx gt;
            gt.txid = tx.txid;
            gt.height = h;
            gt.time = b.h.time;
            gt.coinbase = tx.is_coinbase();
            const uint32_t tix = static_cast<uint32_t>(g.txs.size());
            if (!gt.coinbase) {
                for (const TxIn& in : tx.vin) {
                    auto it = map.find(OutPoint{in.prev_txid, in.prev_n});
                    if (it == map.end()) {
                        ++g.missing_inputs;
                        continue;
                    }
                    g.outs[it->second].spent_by = tix;
                    gt.ins.push_back(it->second);
                }
            }
            for (uint32_t n = 0; n < tx.vout.size(); ++n) {
                const TxOut& o = tx.vout[n];
                if (core_type(o.script) == "nulldata") continue;
                GOut go;
                go.value = o.value;
                go.owner = g.intern(owner(o.script));
                go.n = n;
                go.tx = tix;
                const uint32_t oid = static_cast<uint32_t>(g.outs.size());
                g.outs.push_back(go);
                map.emplace(OutPoint{tx.txid, n}, oid);
                gt.outs.push_back(oid);
            }
            if (h == 1 && gt.coinbase) g.premine = gt.outs;
            g.txs.push_back(std::move(gt));
        }
    }
    return g;
}

}  // namespace btgs
