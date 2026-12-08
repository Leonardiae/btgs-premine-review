// Los meetprogramma (8 dec): waar kregen de twee "NestEx deposit addresses" uit de PDF hun coins vandaan?
// Toont de transacties in blok 10051, 13796 en 15491 (en de sweep in 17407) met per adres of het in de
// NestEx-cluster zit (common input, zoals de scripts van het pack).
// Bouwen vanuit code/:  g++ -std=c++20 -O2 -Isrc los/stortingsadressen.cpp -o /tmp/stortingsadressen
// Draaien:               /tmp/stortingsadressen ../data/17707/blk00000.dat ../data/17707/xor.dat 17416
#include <cstdio>
#include <cstdlib>
#include <map>
#include <string>
#include <vector>
#include "chain.hpp"
#include "graph.hpp"
using namespace btgs;

namespace {
struct Uf {
    std::vector<uint32_t> p;
    explicit Uf(size_t n) : p(n) { for (size_t i = 0; i < n; ++i) p[i] = (uint32_t)i; }
    uint32_t find(uint32_t x) { while (p[x] != x) { p[x] = p[p[x]]; x = p[x]; } return x; }
    void unite(uint32_t a, uint32_t b) { a = find(a); b = find(b); if (a != b) p[b] = a; }
};
}  // namespace

int main(int argc, char** argv) {
    if (argc != 4) { std::fprintf(stderr, "gebruik: %s blk00000.dat xor.dat hoogte\n", argv[0]); return 2; }
    const uint32_t H = (uint32_t)std::strtoul(argv[3], nullptr, 10);
    const Chain c = load_chain(read_file(argv[1]), read_file(argv[2]));
    const Graph g = build_graph(c, H, owner_a);
    Uf uf(g.names.size());
    for (const GTx& t : g.txs)
        for (size_t k = 1; k < t.ins.size(); ++k) uf.unite(g.outs[t.ins[0]].owner, g.outs[t.ins[k]].owner);
    const uint32_t nx = uf.find(g.ids.at("bcg1q7njy4p624qu98lwzu8updwdsj7p78j30zj92w7"));
    auto tag = [&](uint32_t a) { return uf.find(a) == nx ? "[NestEx]" : "[ander]"; };
    // per blok: een adres dat als input in de gezochte transactie moet zitten
    const std::vector<std::pair<uint32_t, std::string>> zoek = {
        {10051, "bcg1qzu3slv3j4x9quccakm0k09m2ewpqlyrmaw766w"},
        {13796, "bcg1qxvwej0hqfdqty7vrcn0j6e8jzum3pynt35065a"},
        {15491, "bcg1qc200r5dszf0lvncsev5jt44czp00t4ejg2r7la"},
        {17407, "bcg1q43lm3t8haa45qwc5f2u4g6tdunmkrkr32lfhmx"},
    };
    for (const auto& [h, adres] : zoek)
        for (const GTx& t : g.txs) {
            if (t.height != h || t.coinbase) continue;
            bool raak = false;
            for (uint32_t i : t.ins) if (g.names[g.outs[i].owner] == adres) raak = true;
            if (!raak) continue;
            std::map<uint32_t, uint64_t> in, out;
            for (uint32_t i : t.ins) in[g.outs[i].owner] += g.outs[i].value;
            for (uint32_t o : t.outs) out[g.outs[o].owner] += g.outs[o].value;
            std::printf("blok %u, %zu inputs van %zu adressen:\n", h, t.ins.size(), in.size());
            for (auto& [a, v] : in) std::printf("  in  %-64s %18.8f %s\n", g.names[a].c_str(), v / 1e8, tag(a));
            for (auto& [a, v] : out) std::printf("  uit %-64s %18.8f %s\n", g.names[a].c_str(), v / 1e8, tag(a));
        }
}
