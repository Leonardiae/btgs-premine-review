// btgs-check: leest een blk*.dat van de node en controleert de chain zelf,
// onafhankelijk van de node en van de community-scripts.
//
//   btgs-check <blk-bestand> <xor.dat> [--height H] [--csv bestand]
//
// --height H  hoogte voor de blokhash en de UTXO-set (standaard 17416)
// --csv       schrijft de saldi per adres: address,type,balance,utxos
//
// Uitvoer: regels "sleutel=waarde", zodat `verify.sh` ze kan vergelijken met wat
// de node zelf gaf. Exitcode 0 als alle eigen controles slagen, 1 anders.
#include <algorithm>
#include <array>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <string>
#include <vector>

#include "address.hpp"
#include "block.hpp"
#include "chain.hpp"
#include "muhash.hpp"
#include "utxo.hpp"

using namespace btgs;

int main(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "gebruik: %s <blk-bestand> <xor.dat> [--height H] [--csv bestand]\n", argv[0]);
        return 2;
    }
    uint32_t height_wanted = 17416;
    std::string csv_path;
    for (int i = 3; i + 1 < argc; ++i) {
        if (std::strcmp(argv[i], "--height") == 0) height_wanted = static_cast<uint32_t>(std::strtoul(argv[i + 1], nullptr, 10));
        if (std::strcmp(argv[i], "--csv") == 0) csv_path = argv[i + 1];
    }

    const std::vector<uint8_t> key = read_file(argv[2]);
    if (key.size() != 8) {
        std::fprintf(stderr, "xor.dat is %zu bytes, verwacht 8\n", key.size());
        return 2;
    }
    const Chain chain = load_chain(read_file(argv[1]), key);
    const auto& blocks = chain.blocks;
    const auto& path = chain.path;
    const auto& index = chain.index;
    const auto& genesis = chain.genesis;
    const std::vector<std::string>& problemen = chain.problemen;
    const size_t merkle_fout = chain.merkle_fout, pow_fout = chain.pow_fout, coinbase_fout = chain.coinbase_fout;
    const size_t dubbel = chain.dubbel, trailing = chain.trailing, reachable = chain.reachable;
    const bool trailing_nul = chain.trailing_nul;
    const int64_t tip_height = chain.tip_height;
    const size_t tip = chain.tip;

    U256 chainwork;
    uint64_t total_tx = 0;
    for (size_t i : path) {
        const Compact c = decode_compact(blocks[i].h.bits);
        chainwork = chainwork + block_work(c.target);
        total_tx += blocks[i].txs.size();
    }

    auto out = [](const std::string& k, const std::string& v) { std::printf("%s=%s\n", k.c_str(), v.c_str()); };
    out("records", std::to_string(blocks.size()));
    out("unieke_blokken", std::to_string(index.size()));
    out("dubbele_blokken", std::to_string(dubbel));
    out("trailing_bytes", std::to_string(trailing));
    out("trailing_nul", trailing_nul ? "ja" : "nee");
    out("merkle_fout", std::to_string(merkle_fout));
    out("pow_fout", std::to_string(pow_fout));
    out("coinbase_fout", std::to_string(coinbase_fout));
    if (genesis.size() == 1) {
        out("genesis", display_hex(blocks[genesis[0]].hash));
        out("genesis_merkle", display_hex(blocks[genesis[0]].h.merkle));
        const Block& g = blocks[genesis[0]];
        out("genesis_txs", std::to_string(g.txs.size()));
        out("genesis_vouts", std::to_string(g.txs[0].vout.size()));
        out("genesis_vout0_sats", std::to_string(g.txs[0].vout[0].value));
        out("genesis_vout0_type", classify(g.txs[0].vout[0].script).type);
        out("genesis_vout0_script_len", std::to_string(g.txs[0].vout[0].script.size()));
    }
    out("tip_height", std::to_string(tip_height));
    if (tip_height >= 0) out("tip_hash", display_hex(blocks[tip].hash));
    out("blokken_op_keten", std::to_string(path.size()));
    out("blokken_niet_op_keten", std::to_string(blocks.size() - path.size()));
    out("onbereikbaar_vanaf_genesis", std::to_string(blocks.size() - reachable));
    out("chainwork", chainwork.to_hex());
    out("total_tx", std::to_string(total_tx));
    if (height_wanted < path.size()) out("hash_" + std::to_string(height_wanted), display_hex(blocks[path[height_wanted]].hash));
    if (path.size() > 1) {
        const Block& b1 = blocks[path[1]];
        out("hash_1", display_hex(b1.hash));
        out("block1_txs", std::to_string(b1.txs.size()));
        out("block1_vouts", std::to_string(b1.txs[0].vout.size()));
        out("block1_vout0_sats", std::to_string(b1.txs[0].vout[0].value));
        out("block1_vout0_address", classify(b1.txs[0].vout[0].script).address);
    }

    // UTXO-set op hoogte H, met boekhouding.
    bool utxo_ok = true;
    if (height_wanted >= 1 && height_wanted < path.size()) {
        UtxoSet u;
        uint64_t van_de_regels = 0;
        for (uint32_t h = 0; h <= height_wanted; ++h) {
            u.apply(blocks[path[h]], h);
            if (h >= 1) van_de_regels += subsidy(h);
        }
        auto num = [](uint64_t v) { return std::to_string(v); };
        out("utxo_height", num(height_wanted));
        out("utxo_txouts", num(u.coins.size()));
        out("utxo_total_sats", num(u.total));
        out("utxo_bogosize", num(u.bogosize()));
        {
            MuHash3072 mu;  // de volgorde doet er niet toe: het is een product
            for (const auto& [op, coin] : u.coins) {
                const auto ser = txout_ser(op, coin);
                mu.insert(std::span<const uint8_t>(ser.data(), ser.size()));
            }
            out("utxo_muhash", display_hex(mu.finalize()));
        }
        out("utxo_supply_van_de_regels_sats", num(van_de_regels));
        out("utxo_genesis_sats", num(u.genesis_sats));
        out("utxo_unspendable_outputs", num(u.unspendable_outputs));
        out("utxo_unspendable_sats", num(u.unspendable_sats));
        out("utxo_unclaimed_sats", num(u.unclaimed_sats));
        out("utxo_overclaims", num(u.overclaims));
        out("utxo_negative_fees", num(u.negative_fees));
        out("utxo_missing_inputs", num(u.missing_inputs));
        out("utxo_duplicate_outputs", num(u.duplicate_outputs));

        struct Agg {
            std::string type;
            uint64_t sats = 0, utxos = 0;
        };
        std::map<std::string, Agg> per_addr;
        for (const auto& [op, coin] : u.coins) {
            const Dest d = classify(coin.script);
            std::string key = d.address;
            if (key.empty()) {
                key = "script:";
                static const char* dg = "0123456789abcdef";
                for (uint8_t b : coin.script) {
                    key.push_back(dg[b >> 4]);
                    key.push_back(dg[b & 0xf]);
                }
            }
            Agg& a = per_addr[key];
            a.type = d.type;
            a.sats += coin.value;
            ++a.utxos;
        }
        std::map<std::string, std::array<uint64_t, 3>> per_type;  // adressen, utxos, sats
        for (const auto& [addr, a] : per_addr) {
            auto& t = per_type[a.type];
            ++t[0];
            t[1] += a.utxos;
            t[2] += a.sats;
        }
        out("utxo_holders", num(per_addr.size()));
        for (const auto& [type, t] : per_type) {
            out("utxo_type_" + type + "_addresses", num(t[0]));
            out("utxo_type_" + type + "_utxos", num(t[1]));
            out("utxo_type_" + type + "_sats", num(t[2]));
        }

        if (!csv_path.empty()) {
            std::vector<std::pair<std::string, Agg>> rows(per_addr.begin(), per_addr.end());
            std::sort(rows.begin(), rows.end(), [](const auto& a, const auto& b) {
                if (a.second.sats != b.second.sats) return a.second.sats > b.second.sats;
                return a.first < b.first;
            });
            std::FILE* f = std::fopen(csv_path.c_str(), "w");
            if (!f) {
                std::fprintf(stderr, "kan %s niet schrijven\n", csv_path.c_str());
                return 2;
            }
            std::fprintf(f, "address,type,balance,utxos\n");
            for (const auto& [addr, a] : rows)
                std::fprintf(f, "%s,%s,%" PRIu64 ".%08" PRIu64 ",%" PRIu64 "\n", addr.c_str(), a.type.c_str(),
                             a.sats / kCoin, a.sats % kCoin, a.utxos);
            std::fclose(f);
        }
        utxo_ok = u.missing_inputs == 0 && u.duplicate_outputs == 0 && u.overclaims == 0 && u.negative_fees == 0;
        if (!utxo_ok) std::fprintf(stderr, "PROBLEEM: UTXO-boekhouding klopt niet (zie utxo_* hierboven)\n");
    }

    const bool ok = problemen.empty() && merkle_fout == 0 && pow_fout == 0 && coinbase_fout == 0 && dubbel == 0 &&
                    trailing_nul && reachable == blocks.size() && utxo_ok;
    for (const auto& p : problemen) std::fprintf(stderr, "PROBLEEM: %s\n", p.c_str());
    if (!ok) std::fprintf(stderr, "PROBLEEM: een of meer eigen controles zijn niet geslaagd (zie boven)\n");
    return ok ? 0 : 1;
}
