// Los meetprogramma (5 dec 2026), niet in de Makefile. Bouwen en draaien vanuit code/:
//   g++ -std=c++20 -O2 -Wall -Wextra -Isrc los/whitelist.cpp -o /tmp/whitelist
//   /tmp/whitelist <blk> <xor> <H> <exempt-bestand> [--ref R] [--vanaf F] [--seed adres ...]
// Wat het rekent: uitgaven van een exchange-adres tellen als schoon (aandeel 0), terwijl een output op een
// exchange-adres zijn aandeel houdt tot de exchange hem uitgeeft. Zonder --ref en --vanaf is dat de
// exchange-regel (v2) van btgs_address_origin.py; met --seed komen er wallets bij als exchange (zo is de
// mogelijke KlingEx-wallet in deel 3 van de review doorgerekend).
// Model: evenredig, zoals los/aandelen.cpp (de vergoeding gaat met haar aandeel naar de miner).
// Exchange-adressen: de adressen uit het exempt-bestand plus hun cluster (samen uitgegeven), zoals de
// exchange-regel (v2) in btgs_address_origin.py; met --seed komen er extra wallets bij.
// Met whitelist telt een input van een exchange-adres als schoon (aandeel 0). Een onbestede output op een
// exchange-adres houdt het aandeel van de storting. Met --ref R geldt de whitelist alleen voor
// uitgaven van de exchange tot en met hoogte R; daarna dragen ze het aandeel van de pool. Met --vanaf F
// geldt ze alleen voor uitgaven vanaf hoogte F (bijvoorbeeld de start van de handel op de exchange).
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <set>
#include <string>
#include <vector>
#include "chain.hpp"
#include "graph.hpp"
using namespace btgs;

static double btg(long double s) { return static_cast<double>(s / 100000000.0L); }

struct Uf {
    std::vector<uint32_t> p, sz;
    explicit Uf(size_t n) : p(n), sz(n, 1) { for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint32_t>(i); }
    uint32_t find(uint32_t x) { while (p[x] != x) { p[x] = p[p[x]]; x = p[x]; } return x; }
    void unite(uint32_t a, uint32_t b) {
        a = find(a); b = find(b);
        if (a == b) return;
        if (sz[a] < sz[b]) std::swap(a, b);
        p[b] = a; sz[a] += sz[b];
    }
};

static std::vector<std::string> load_list(const std::string& path) {
    std::vector<std::string> r;
    std::ifstream f(path);
    std::string line;
    while (std::getline(f, line)) {
        const size_t hash = line.find('#');
        if (hash != std::string::npos) line.resize(hash);
        while (!line.empty() && std::isspace(static_cast<unsigned char>(line.back()))) line.pop_back();
        size_t b = 0;
        while (b < line.size() && std::isspace(static_cast<unsigned char>(line[b]))) ++b;
        if (b < line.size()) r.push_back(line.substr(b));
    }
    return r;
}

struct Run {
    std::vector<long double> taint;  // premine-aandeel per output, in satoshi
    long double dep_pre = 0, dep_val = 0;            // stortingen op een exchange uit transacties zonder exchange-input
    long double dep_pre_after = 0, dep_val_after = 0;  // idem, na hoogte after
    long double wd_val = 0, wd_pre_pool = 0;         // uitbetalingen van de exchange naar niet-exchange-adressen; aandeel van de pool erin
};

// whitelist: input van een exchange-adres telt als schoon (tot en met hoogte ref, of altijd als ref == 0).
static Run propagate(const Graph& g, const std::vector<char>& exch, bool whitelist, uint32_t ref, uint32_t from, uint32_t after) {
    Run r;
    r.taint.assign(g.outs.size(), 0.0L);
    for (uint32_t o : g.premine) r.taint[o] = static_cast<long double>(g.outs[o].value);
    size_t i = 0;
    while (i < g.txs.size()) {
        const uint32_t h = g.txs[i].height;
        size_t j = i;
        while (j < g.txs.size() && g.txs[j].height == h) ++j;
        long double pool = 0.0L;
        size_t cb = SIZE_MAX;
        for (size_t k = i; k < j; ++k) {
            const GTx& t = g.txs[k];
            if (t.coinbase) { cb = k; continue; }
            const bool wl = whitelist && (ref == 0 || h <= ref) && h >= from;
            long double iv = 0, it = 0, it_pool = 0, ov = 0;
            bool in_ex = false;
            for (uint32_t o : t.ins) {
                iv += g.outs[o].value;
                it_pool += r.taint[o];
                if (exch[g.outs[o].owner]) in_ex = true;
                if (!(wl && exch[g.outs[o].owner])) it += r.taint[o];
            }
            for (uint32_t o : t.outs) ov += g.outs[o].value;
            const long double f = iv > 0 ? it / iv : 0.0L;
            const long double f_pool = iv > 0 ? it_pool / iv : 0.0L;
            for (uint32_t o : t.outs) {
                const long double v = g.outs[o].value;
                r.taint[o] = v * f;
                if (!in_ex && exch[g.outs[o].owner]) {
                    r.dep_val += v; r.dep_pre += v * f;
                    if (h > after) { r.dep_val_after += v; r.dep_pre_after += v * f; }
                }
                if (in_ex && !exch[g.outs[o].owner]) { r.wd_val += v; r.wd_pre_pool += v * f_pool; }
            }
            if (iv >= ov) pool += f * (iv - ov);
        }
        if (cb != SIZE_MAX && h > 1) {
            long double tot = 0;
            for (uint32_t o : g.txs[cb].outs) tot += g.outs[o].value;
            for (uint32_t o : g.txs[cb].outs) r.taint[o] = tot > 0 ? pool * g.outs[o].value / tot : 0.0L;
        }
        i = j;
    }
    return r;
}

int main(int argc, char** argv) {
    if (argc < 5) { std::fprintf(stderr, "gebruik: whitelist <blk> <xor> <H> <exempt> [--ref R] [--seed adres ...]\n"); return 2; }
    const uint32_t H = static_cast<uint32_t>(std::strtoul(argv[3], nullptr, 10));
    uint32_t ref = 0, from = 0;
    std::vector<std::string> seeds = load_list(argv[4]);
    const size_t listed = seeds.size();
    for (int a = 5; a < argc; ++a) {
        const std::string s = argv[a];
        if (s == "--ref" && a + 1 < argc) ref = static_cast<uint32_t>(std::strtoul(argv[++a], nullptr, 10));
        else if (s == "--vanaf" && a + 1 < argc) from = static_cast<uint32_t>(std::strtoul(argv[++a], nullptr, 10));
        else if (s == "--seed" && a + 1 < argc) seeds.push_back(argv[++a]);
    }
    const Chain c = load_chain(read_file(argv[1]), read_file(argv[2]));
    if (!c.problemen.empty() || c.path.size() <= H) { std::fprintf(stderr, "chain onvolledig\n"); return 1; }
    const Graph g = build_graph(c, H, owner_b);
    const size_t n = g.names.size();

    // exchange-adressen: de seeds en hun cluster
    Uf uf(n);
    for (const GTx& t : g.txs)
        for (size_t k = 1; k < t.ins.size(); ++k) uf.unite(g.outs[t.ins[0]].owner, g.outs[t.ins[k]].owner);
    std::set<uint32_t> roots;
    for (const auto& s : seeds) { auto it = g.ids.find(s); if (it != g.ids.end()) roots.insert(uf.find(it->second)); }
    std::vector<char> exch(n, 0);
    size_t nex = 0;
    for (uint32_t a = 0; a < n; ++a) if (roots.count(uf.find(a))) { exch[a] = 1; ++nex; }

    const uint32_t after = 17416;
    const Run base = propagate(g, exch, false, 0, 0, after);
    const Run wl = propagate(g, exch, true, ref, from, after);

    const std::string burn = "bcg1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnmxfsvxdead";
    const std::string gyc = "GYcEKCsBURScGnegzQpVRALB3DHEm6au3D";
    const uint32_t bid = g.ids.at(burn), gid = g.ids.at(gyc);
    std::vector<long double> bal(n, 0), tb(n, 0), tw(n, 0);
    long double supply = 0;
    for (uint32_t o = 0; o < g.outs.size(); ++o)
        if (g.unspent(o)) {
            const uint32_t a = g.outs[o].owner;
            bal[a] += g.outs[o].value; tb[a] += base.taint[o]; tw[a] += wl.taint[o]; supply += g.outs[o].value;
        }

    std::printf("H=%u  exchange-adressen: %zu (seeds: %zu uit het bestand, %zu extra)  whitelist voor uitgaven van de exchange vanaf blok %u%s\n", H, nex, listed,
                seeds.size() - listed, from, ref ? (" t/m blok " + std::to_string(ref)).c_str() : "");
    std::printf("supply onbesteed %.8f BTGS\n\n", btg(supply));

    auto sum = [&](const std::vector<long double>& t, int which) {  // 0 alles, 1 exchange, 2 bevroren, 3 rest
        long double s = 0;
        for (uint32_t a = 0; a < n; ++a) {
            const bool fr = a == bid || a == gid;
            if (which == 0 || (which == 1 && exch[a]) || (which == 2 && fr) || (which == 3 && !exch[a] && !fr)) s += t[a];
        }
        return s;
    };
    std::printf("== premine-aandeel in de onbestede outputs (BTGS)          zonder whitelist      met whitelist\n");
    std::printf("  totaal                                                  %16.2f   %16.2f\n", btg(sum(tb, 0)), btg(sum(tw, 0)));
    std::printf("  op exchange-adressen (vrijgesteld)                      %16.2f   %16.2f\n", btg(sum(tb, 1)), btg(sum(tw, 1)));
    std::printf("  op bevroren adressen (burn, GYcEK)                      %16.2f   %16.2f\n", btg(sum(tb, 2)), btg(sum(tw, 2)));
    std::printf("  op alle andere adressen                                 %16.2f   %16.2f\n", btg(sum(tb, 3)), btg(sum(tw, 3)));
    std::printf("  door de whitelist schoon geworden                                          %16.2f\n\n", btg(sum(tb, 0) - sum(tw, 0)));
    std::printf("== stortingen op een exchange (transacties zonder exchange-input)\n");
    std::printf("  zonder whitelist: %.2f BTGS gestort, premine-aandeel %.2f; na blok %u: %.2f gestort, aandeel %.2f\n",
                btg(base.dep_val), btg(base.dep_pre), after, btg(base.dep_val_after), btg(base.dep_pre_after));
    std::printf("  met whitelist:    %.2f BTGS gestort, premine-aandeel %.2f; na blok %u: %.2f gestort, aandeel %.2f\n",
                btg(wl.dep_val), btg(wl.dep_pre), after, btg(wl.dep_val_after), btg(wl.dep_pre_after));
    std::printf("== uitbetalingen van een exchange naar andere adressen: %.2f BTGS, aandeel van de pool erin (zonder whitelist) %.2f\n\n",
                btg(base.wd_val), btg(base.wd_pre_pool));

    // drempels: zonder burn en zonder exchange-adressen
    long double sup_rest = 0;
    for (uint32_t a = 0; a < n; ++a) if (a != bid && !exch[a]) sup_rest += bal[a];
    std::printf("== drempel op het aandeel per adres (zonder burn en zonder exchange-adressen; saldo daarvan %.2f BTGS)\n", btg(sup_rest));
    std::printf("  aandeel >=   zonder whitelist: adressen, BTGS     met whitelist: adressen, BTGS\n");
    for (double T : {10.0, 25.0, 50.0, 60.0, 75.0, 90.0}) {
        size_t kb = 0, kw = 0; long double sb = 0, sw = 0;
        for (uint32_t a = 0; a < n; ++a) {
            if (a == bid || exch[a] || bal[a] <= 0) continue;
            if (100.0 * static_cast<double>(tb[a] / bal[a]) >= T) { ++kb; sb += bal[a]; }
            if (100.0 * static_cast<double>(tw[a] / bal[a]) >= T) { ++kw; sw += bal[a]; }
        }
        std::printf("  %4.0f%%        %4zu  %14.2f          %4zu  %14.2f\n", T, kb, btg(sb), kw, btg(sw));
    }
    // ter controle: zonder whitelist, met de exchange-adressen erbij (moet gelijk zijn aan los/aandelen.cpp)
    std::printf("  controle zonder whitelist, exchange-adressen meegeteld:");
    for (double T : {50.0, 60.0, 75.0, 90.0}) {
        size_t k = 0; long double s = 0;
        for (uint32_t a = 0; a < n; ++a)
            if (a != bid && bal[a] > 0 && 100.0 * static_cast<double>(tb[a] / bal[a]) >= T) { ++k; s += bal[a]; }
        std::printf("  >=%.0f%%: %zu / %.2f", T, k, btg(s));
    }
    std::printf("\n\n");

    // adressen vanaf 1000 BTGS (geen exchange), gesorteerd op saldo
    std::vector<uint32_t> ord;
    for (uint32_t a = 0; a < n; ++a) if (a != bid && bal[a] >= 100000000000ULL) ord.push_back(a);
    std::sort(ord.begin(), ord.end(), [&](uint32_t x, uint32_t y) { return bal[x] > bal[y]; });
    std::printf("== adressen vanaf 1000 BTGS: saldo, aandeel zonder / met whitelist\n");
    for (uint32_t a : ord)
        std::printf("  %-66s %16.2f  %5.1f%%  %5.1f%%%s%s\n", g.names[a].c_str(), btg(bal[a]), 100.0 * static_cast<double>(tb[a] / bal[a]),
                    100.0 * static_cast<double>(tw[a] / bal[a]), exch[a] ? "  [exchange]" : "", (a == gid) ? "  [bevroren]" : "");
}
