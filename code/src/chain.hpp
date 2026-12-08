// Het blokbestand van de node inlezen en de keten (genesis tot tip) opbouwen,
// met de controles op merkle-root, proof-of-work en coinbase per blok.
#pragma once
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <map>
#include <string>
#include <vector>

#include "block.hpp"

namespace btgs {

inline std::vector<uint8_t> read_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        std::fprintf(stderr, "kan %s niet lezen\n", path.c_str());
        std::exit(2);
    }
    return {std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()};
}

struct Chain {
    std::vector<Block> blocks;
    std::vector<std::string> problemen;
    std::map<Hash, size_t> index;
    std::vector<size_t> genesis;  // indices van blokken met prev = nul
    std::vector<size_t> path;     // path[h] = index van het blok op hoogte h
    size_t trailing = 0;
    bool trailing_nul = true;
    size_t merkle_fout = 0, pow_fout = 0, coinbase_fout = 0, dubbel = 0, reachable = 0;
    int64_t tip_height = -1;
    size_t tip = 0, leaves_at_max = 0;
};

namespace detail {
inline uint32_t le32(const uint8_t* p) {
    return uint32_t{p[0]} | (uint32_t{p[1]} << 8) | (uint32_t{p[2]} << 16) | (uint32_t{p[3]} << 24);
}
// Magic van BTGS mainnet: "BTGS" (src/kernel/chainparams.cpp:113-116).
inline constexpr uint8_t kMagic[4] = {0x42, 0x54, 0x47, 0x53};
inline constexpr size_t kMaxBlockBytes = 4'000'000;
}  // namespace detail

// `raw` is de inhoud van blk*.dat, `key` de 8 bytes van xor.dat.
inline Chain load_chain(const std::vector<uint8_t>& raw, const std::vector<uint8_t>& key) {
    Chain c;
    // Core legt de sleutel over het hele bestand, herhaald vanaf byte 0.
    std::vector<uint8_t> data(raw.size());
    for (size_t i = 0; i < raw.size(); ++i) data[i] = raw[i] ^ key[i % key.size()];

    size_t pos = 0;
    while (pos + 8 <= data.size()) {
        if (std::memcmp(&data[pos], detail::kMagic, 4) != 0) break;
        const uint32_t size = detail::le32(&data[pos + 4]);
        if (size < 81 || size > detail::kMaxBlockBytes || pos + 8 + size > data.size()) {
            c.problemen.push_back("ongeldige blokgrootte " + std::to_string(size) + " op offset " + std::to_string(pos));
            break;
        }
        try {
            c.blocks.push_back(parse_block(std::span<const uint8_t>(&data[pos + 8], size)));
        } catch (const ParseError& e) {
            c.problemen.push_back("parsefout op offset " + std::to_string(pos) + ": " + e.what());
        }
        pos += 8 + size;
    }
    c.trailing = data.size() - pos;
    for (size_t i = pos; i < raw.size(); ++i)
        if (raw[i] != 0) c.trailing_nul = false;

    for (size_t i = 0; i < c.blocks.size(); ++i) {
        const Block& b = c.blocks[i];
        if (!c.index.emplace(b.hash, i).second) ++c.dubbel;
        if (merkle_root(b.txs) != b.h.merkle) ++c.merkle_fout;
        if (!pow_ok(b.hash, b.h.bits)) ++c.pow_fout;
        bool cb_ok = !b.txs.empty() && b.txs[0].is_coinbase();
        for (size_t t = 1; t < b.txs.size(); ++t)
            if (b.txs[t].is_coinbase()) cb_ok = false;
        if (!cb_ok) ++c.coinbase_fout;
    }

    const Hash zero{};
    std::map<Hash, std::vector<size_t>> children;
    for (size_t i = 0; i < c.blocks.size(); ++i) {
        if (c.blocks[i].h.prev == zero) c.genesis.push_back(i);
        else children[c.blocks[i].h.prev].push_back(i);
    }
    if (c.genesis.size() != 1) c.problemen.push_back("aantal genesisblokken: " + std::to_string(c.genesis.size()));

    std::vector<int64_t> height(c.blocks.size(), -1);
    if (c.genesis.size() == 1) {
        std::vector<size_t> stack{c.genesis[0]};
        height[c.genesis[0]] = 0;
        while (!stack.empty()) {
            const size_t cur = stack.back();
            stack.pop_back();
            ++c.reachable;
            auto it = children.find(c.blocks[cur].hash);
            if (it == children.end()) continue;
            for (size_t ch : it->second) {
                height[ch] = height[cur] + 1;
                stack.push_back(ch);
            }
        }
    }
    for (size_t i = 0; i < c.blocks.size(); ++i) {
        if (height[i] > c.tip_height) {
            c.tip_height = height[i];
            c.tip = i;
            c.leaves_at_max = 1;
        } else if (height[i] == c.tip_height && height[i] >= 0) {
            ++c.leaves_at_max;
        }
    }
    if (c.leaves_at_max > 1)
        c.problemen.push_back("meerdere blokken op de hoogste hoogte: " + std::to_string(c.leaves_at_max));

    if (c.tip_height >= 0) {
        for (size_t cur = c.tip;;) {
            c.path.insert(c.path.begin(), cur);
            if (c.blocks[cur].h.prev == zero) break;
            cur = c.index.at(c.blocks[cur].h.prev);
        }
    }
    return c;
}

}  // namespace btgs
