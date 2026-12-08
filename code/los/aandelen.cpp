// Los meetprogramma (4 dec 2026), niet in de Makefile. Bouwen en draaien vanuit code/:
//   g++ -std=c++20 -O2 -Isrc los/aandelen.cpp -o /tmp/aandelen && /tmp/aandelen ../data/17707/blk00000.dat ../data/17707/xor.dat 17416
// Uitvoer: som van de evenredige premine-aandelen, de outputs van bcg1q4n7ehe4r9dtuvjurz7q6mh5xtcplj8ysy4scaa met hun aandeel,
// het aantal adressen en het saldo boven een drempel op het aandeel per adres, alle adressen vanaf 1000 BTGS,
// en de transacties met P2WSH-inputs in de blokken van de multisig (11520, 13955, 15228, 15300, 15550).
// De evenredige toerekening is dezelfde als in analyse.cpp (taint, deel 3): de vergoeding gaat met haar aandeel naar de miner.
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>
#include "chain.hpp"
#include "graph.hpp"
using namespace btgs;
static double btg(long double s) { return static_cast<double>(s / 100000000.0L); }
int main(int argc, char** argv) {
    if (argc < 4) return 2;
    const uint32_t H = static_cast<uint32_t>(std::strtoul(argv[3], nullptr, 10));
    const Chain c = load_chain(read_file(argv[1]), read_file(argv[2]));
    if (!c.problemen.empty() || c.path.size() <= H) { std::fprintf(stderr, "chain onvolledig\n"); return 1; }
    Graph g = build_graph(c, H, owner_b);
    std::vector<long double> taint(g.outs.size(), 0.0L);
    for (uint32_t o : g.premine) taint[o] = static_cast<long double>(g.outs[o].value);
    size_t i = 0;
    while (i < g.txs.size()) {
        const uint32_t h = g.txs[i].height;
        size_t j = i;
        while (j < g.txs.size() && g.txs[j].height == h) ++j;
        long double pool = 0.0L; size_t cb = SIZE_MAX;
        for (size_t k = i; k < j; ++k) {
            const GTx& t = g.txs[k];
            if (t.coinbase) { cb = k; continue; }
            long double iv = 0, it = 0, ov = 0;
            for (uint32_t o : t.ins) { iv += g.outs[o].value; it += taint[o]; }
            for (uint32_t o : t.outs) ov += g.outs[o].value;
            const long double f = iv > 0 ? it / iv : 0.0L;
            for (uint32_t o : t.outs) taint[o] = g.outs[o].value * f;
            if (iv >= ov) pool += f * (iv - ov);
        }
        if (cb != SIZE_MAX && h > 1) {
            long double tot = 0;
            for (uint32_t o : g.txs[cb].outs) tot += g.outs[o].value;
            for (uint32_t o : g.txs[cb].outs) taint[o] = tot > 0 ? pool * g.outs[o].value / tot : 0.0L;
        }
        i = j;
    }
    const size_t n = g.names.size();
    std::vector<long double> bal(n, 0), tb(n, 0);
    long double supply = 0, ttot = 0;
    for (uint32_t o = 0; o < g.outs.size(); ++o)
        if (g.unspent(o)) { bal[g.outs[o].owner] += g.outs[o].value; tb[g.outs[o].owner] += taint[o]; supply += g.outs[o].value; ttot += taint[o]; }
    std::printf("H=%u supply (onbesteed, zonder nulldata) %.8f, som premine-aandeel %.8f = %.2f%%\n", H, btg(supply), btg(ttot), 100.0 * static_cast<double>(ttot / supply));
    const std::string burn = "bcg1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnmxfsvxdead";
    const uint32_t bid = g.ids.at(burn);
    std::printf("zonder de burn: saldo %.8f, aandeel %.8f = %.2f%%\n", btg(supply - bal[bid]), btg(ttot - tb[bid]), 100.0 * static_cast<double>((ttot - tb[bid]) / (supply - bal[bid])));
    // 1. outputs van bcg1q4n7ehe...
    const std::string a4 = "bcg1q4n7ehe4r9dtuvjurz7q6mh5xtcplj8ysy4scaa";
    const uint32_t id4 = g.ids.at(a4);
    long double big_v = 0, big_t = 0, rest_v = 0, rest_t = 0; size_t rest_n = 0;
    std::printf("\n== outputs van %s op %u (>= 1000 BTGS apart)\n", a4.c_str(), H);
    for (uint32_t o = 0; o < g.outs.size(); ++o) {
        if (g.outs[o].owner != id4 || !g.unspent(o)) continue;
        const GTx& t = g.txs[g.outs[o].tx];
        if (g.outs[o].value >= 100000000000ULL) {
            std::printf("  %s:%u blok %u  %.8f BTGS  aandeel %.2f%%\n", display_hex(t.txid).c_str(), g.outs[o].n, t.height, btg(g.outs[o].value), 100.0 * static_cast<double>(taint[o] / g.outs[o].value));
            if (t.height == 13624) { big_v += g.outs[o].value; big_t += taint[o]; continue; }
        }
        rest_v += g.outs[o].value; rest_t += taint[o]; ++rest_n;
    }
    std::printf("  de output uit 13624: %.8f, aandeel %.2f%%; de rest: %zu outputs, %.8f BTGS, aandeel %.8f = %.2f%%\n", btg(big_v), 100.0 * static_cast<double>(big_t / big_v), rest_n, btg(rest_v), btg(rest_t), 100.0 * static_cast<double>(rest_t / rest_v));
    // 2. drempels per adres (zonder de burn)
    std::printf("\n== drempel op het aandeel per adres (zonder de burn; alle adressen met saldo)\n");
    for (double T : {10.0, 25.0, 50.0, 60.0, 75.0, 90.0, 95.0}) {
        size_t k = 0; long double s = 0;
        for (uint32_t a = 0; a < n; ++a) if (a != bid && bal[a] > 0 && 100.0 * static_cast<double>(tb[a] / bal[a]) >= T) { ++k; s += bal[a]; }
        std::printf("  >= %4.0f%%: %4zu adressen, saldo %16.8f BTGS (%.1f%% van de supply zonder burn)\n", T, k, btg(s), 100.0 * static_cast<double>(s / (supply - bal[bid])));
    }
    std::vector<uint32_t> ord;
    for (uint32_t a = 0; a < n; ++a) if (a != bid && bal[a] >= 100000000000ULL) ord.push_back(a);
    std::sort(ord.begin(), ord.end(), [&](uint32_t x, uint32_t y) { return bal[x] > bal[y]; });
    std::printf("\n== alle adressen met >= 1000 BTGS, met aandeel (zonder de burn)\n");
    for (uint32_t a : ord) std::printf("  %-66s %16.8f  %5.1f%%\n", g.names[a].c_str(), btg(bal[a]), 100.0 * static_cast<double>(tb[a] / bal[a]));
    // 3. multisig-stappen
    std::printf("\n== transacties met P2WSH-inputs in 11520, 13955, 15228, 15300, 15550\n");
    for (const GTx& t : g.txs) {
        if (t.coinbase) continue;
        if (t.height != 11520 && t.height != 13955 && t.height != 15228 && t.height != 15300 && t.height != 15550) continue;
        bool ws = false;
        for (uint32_t o : t.ins) if (g.names[g.outs[o].owner].size() == 63) ws = true;
        if (!ws) continue;
        std::printf("  blok %u tx %s\n", t.height, display_hex(t.txid).c_str());
        for (uint32_t o : t.ins) std::printf("     in  %-66s %16.8f\n", g.names[g.outs[o].owner].c_str(), btg(g.outs[o].value));
        for (uint32_t o : t.outs) std::printf("     uit %-66s %16.8f\n", g.names[g.outs[o].owner].c_str(), btg(g.outs[o].value));
    }
}
