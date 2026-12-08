// btgs-analyse: de analyses van de community-scripts (B3 tot en met B7) opnieuw
// uitgevoerd op de eigen graaf, met gevoeligheid voor hun aannames.
//
//   btgs-analyse <blk-bestand> <xor.dat> <onderdeel> [--height H]
//
// onderdelen: types, premine, miners, links, taint, exclude, origin <adressen> [--no-exchange], profile <adres> [--exclude bestand] [--exempt bestand]
#include <algorithm>
#include <cctype>
#include <cinttypes>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <iterator>
#include <map>
#include <ctime>
#include <fstream>
#include <set>
#include <string>
#include <vector>

#include "chain.hpp"
#include "graph.hpp"

using namespace btgs;

namespace {

// Zoals fmt() in de scripts: duizendtallen met komma, achterliggende nullen weg.
std::string fmt(uint64_t sats) {
    std::string whole = std::to_string(sats / kCoin);
    std::string out;
    for (size_t i = 0; i < whole.size(); ++i) {
        if (i > 0 && (whole.size() - i) % 3 == 0) out.push_back(',');
        out.push_back(whole[i]);
    }
    char frac[16];
    std::snprintf(frac, sizeof frac, "%08" PRIu64, sats % kCoin);
    std::string f = frac;
    while (!f.empty() && f.back() == '0') f.pop_back();
    return f.empty() ? out : out + "." + f;
}

void cmd_types(const Chain& c, uint32_t H) {
    struct Agg {
        uint64_t n = 0, sats = 0, with_value = 0;
    };
    std::map<std::string, Agg> all;
    for (uint32_t h = 0; h <= H; ++h)
        for (const Tx& tx : c.blocks[c.path[h]].txs)
            for (const TxOut& o : tx.vout) {
                Agg& a = all[core_type(o.script)];
                ++a.n;
                a.sats += o.value;
                if (o.value > 0) ++a.with_value;
            }
    std::printf("scripttypen van alle outputs (hoogte 0 tot en met %u), uitgegeven of niet:\n", H);
    for (const auto& [t, a] : all)
        std::printf("  %-22s outputs=%-8" PRIu64 " met_waarde=%-8" PRIu64 " som=%s\n", t.c_str(), a.n, a.with_value,
                    fmt(a.sats).c_str());
}

// Adressen die samen zijn uitgegeven vormen één cluster (common-input), zoals in de scripts.
struct Uf {
    std::vector<uint32_t> p, sz;
    explicit Uf(size_t n) : p(n), sz(n, 1) {
        for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint32_t>(i);
    }
    uint32_t find(uint32_t x) {
        while (p[x] != x) {
            p[x] = p[p[x]];
            x = p[x];
        }
        return x;
    }
    bool unite(uint32_t a, uint32_t b) {
        a = find(a);
        b = find(b);
        if (a == b) return false;
        if (sz[a] < sz[b]) std::swap(a, b);
        p[b] = a;
        sz[a] += sz[b];
        return true;
    }
};

Uf clusters(const Graph& g) {
    Uf uf(g.names.size());
    for (const GTx& t : g.txs) {
        if (t.ins.empty()) continue;
        const uint32_t first = g.outs[t.ins[0]].owner;
        for (size_t i = 1; i < t.ins.size(); ++i) uf.unite(first, g.outs[t.ins[i]].owner);
    }
    return uf;
}

// Het premine-pad volgen zoals peel_follow.py (met stopregel "BIG SPLIT") of zoals
// miners.py en link_check.py (zonder die regel).
struct Params {
    uint64_t branch_min = 50000 * kCoin;  // --branch-min van de scripts
    bool big_split = true;                // alleen peel_follow heeft deze regel
    uint64_t frac_num = 1, frac_den = 5;  // 20%
    size_t min_outs = 5;                  // "len(outs) > 5"
    int main_rule = 0;                    // 0: grootste output is de rest; 1: output naar een invoer-adres
};

struct PathRes {
    std::set<uint32_t> path_tx, path_keys;
    std::map<uint32_t, uint64_t> peels;   // eigenaar -> som die eraf is gepeld
    uint64_t mixed_in = 0;
    std::vector<std::pair<uint32_t, uint64_t>> endpoints;  // eigenaar, waarde
    size_t branches = 0, joins = 0, big_splits = 0, steps = 0;
    uint32_t last_height = 0;
    size_t main_is_input_owner = 0, main_not_input_owner = 0;
};

PathRes follow(const Graph& g, const Params& p) {
    PathRes r;
    std::deque<uint32_t> branches(g.premine.begin(), g.premine.end());
    r.branches = branches.size();
    std::set<uint32_t> seen_tx;
    while (!branches.empty()) {
        uint32_t key = branches.front();
        branches.pop_front();
        while (true) {
            const GOut& o = g.outs[key];
            if (g.unspent(key)) {
                r.endpoints.emplace_back(o.owner, o.value);
                break;
            }
            r.path_keys.insert(key);
            const uint32_t nxt = static_cast<uint32_t>(g.outs[key].spent_by);
            if (seen_tx.count(nxt)) {
                ++r.joins;
                break;
            }
            seen_tx.insert(nxt);
            r.path_tx.insert(nxt);
            ++r.steps;
            const GTx& ti = g.txs[nxt];
            r.last_height = std::max(r.last_height, ti.height);
            uint64_t ins_total = 0;
            std::set<uint32_t> in_owners;
            for (uint32_t k : ti.ins) {
                ins_total += g.outs[k].value;
                in_owners.insert(g.outs[k].owner);
            }
            r.mixed_in += ins_total - o.value;  // wat er van andere inputs bijkomt
            // outputs van groot naar klein; bij gelijke waarde de hoogste positie eerst (zoals sorted(reverse=True))
            std::vector<uint32_t> outs = ti.outs;
            std::sort(outs.begin(), outs.end(), [&](uint32_t a, uint32_t b) {
                if (g.outs[a].value != g.outs[b].value) return g.outs[a].value > g.outs[b].value;
                return g.outs[a].n > g.outs[b].n;
            });
            if (outs.empty()) break;
            if (p.main_rule == 1) {  // rest = de enige output die naar een invoer-adres gaat, anders de grootste
                size_t hits = 0, idx = 0;
                for (size_t i = 0; i < outs.size(); ++i)
                    if (in_owners.count(g.outs[outs[i]].owner)) {
                        ++hits;
                        idx = i;
                    }
                if (hits == 1 && idx != 0) std::swap(outs[0], outs[idx]);
            }
            const uint32_t main_out = outs[0];
            if (in_owners.count(g.outs[main_out].owner)) ++r.main_is_input_owner;
            else ++r.main_not_input_owner;
            for (size_t i = 1; i < outs.size(); ++i) {
                const GOut& s = g.outs[outs[i]];
                if (s.value >= p.branch_min) {
                    branches.push_back(outs[i]);
                    ++r.branches;
                } else {
                    r.peels[s.owner] += s.value;
                }
            }
            if (p.big_split && g.outs[main_out].value * p.frac_den < ins_total * p.frac_num && outs.size() > p.min_outs) {
                ++r.big_splits;
                r.peels[g.outs[main_out].owner] += g.outs[main_out].value;
                break;
            }
            key = main_out;
        }
    }
    return r;
}

// Coins die andere wallets in transacties van het pad stopten (miners.py, link_check.py).
std::map<uint32_t, uint64_t> fed_by_cluster(const Graph& g, Uf& uf, const PathRes& r) {
    std::map<uint32_t, uint64_t> fed;
    for (uint32_t t : r.path_tx)
        for (uint32_t k : g.txs[t].ins)
            if (!r.path_keys.count(k)) fed[uf.find(g.outs[k].owner)] += g.outs[k].value;
    return fed;
}

uint64_t sum_of(const std::map<uint32_t, uint64_t>& m) {
    uint64_t s = 0;
    for (const auto& [k, v] : m) s += v;
    return s;
}

void cmd_premine(const Chain& c, uint32_t H) {
    const Graph g = build_graph(c, H, owner_a);
    Uf uf = clusters(g);
    std::printf("graaf: %zu transacties, %zu outputs (zonder nulldata), %zu eigenaren, ontbrekende inputs: %zu\n",
                g.txs.size(), g.outs.size(), g.names.size(), g.missing_inputs);
    std::printf("premine-outputs (blok 1): %zu, waarde %s\n\n", g.premine.size(),
                g.premine.empty() ? "-" : fmt(g.outs[g.premine[0]].value).c_str());

    // 1. Nabouwen met de standaardwaarden van de scripts; dit moet hun uitvoer reproduceren.
    Params P;                       // peel_follow.py
    Params M = P;
    M.big_split = false;            // miners.py en link_check.py
    const PathRes rp = follow(g, P), rm = follow(g, M);
    uint64_t peeled = 0, ep = 0;
    for (const auto& [o, v] : rp.peels) peeled += v;
    for (const auto& [o, v] : rp.endpoints) ep += v;
    std::printf("== 1. Nabouwen (standaardwaarden: branch-min 50.000; BIG SPLIT bij < 20%% en > 5 outputs)\n");
    std::printf("peel_follow: stappen=%zu takken=%zu samenvoegingen=%zu big_splits=%zu eindpunten=%zu\n", rp.steps,
                rp.branches, rp.joins, rp.big_splits, rp.endpoints.size());
    std::printf("  Total peeled to %zu recipients: %s BTGS\n", rp.peels.size(), fmt(peeled).c_str());
    std::printf("  Coins from OTHER sources mixed in along the way: %s BTGS\n", fmt(rp.mixed_in).c_str());
    std::printf("  som van de eindpunten (nog onuitgegeven): %s BTGS\n", fmt(ep).c_str());
    auto fed_m = fed_by_cluster(g, uf, rm);
    std::printf("miners/link_check: stappen=%zu takken=%zu\n", rm.steps, rm.branches);
    std::printf("  Coins fed into premine-path transactions from other wallets: %s BTGS\n", fmt(sum_of(fed_m)).c_str());

    // 2. B4: verschillen tussen de twee varianten.
    std::vector<uint32_t> only_p, only_m;
    std::set_difference(rp.path_tx.begin(), rp.path_tx.end(), rm.path_tx.begin(), rm.path_tx.end(), std::back_inserter(only_p));
    std::set_difference(rm.path_tx.begin(), rm.path_tx.end(), rp.path_tx.begin(), rp.path_tx.end(), std::back_inserter(only_m));
    std::printf("\n== 2. B4: verschil tussen peel_follow (met BIG SPLIT) en miners/link_check (zonder)\n");
    std::printf("transacties op het pad: peel_follow=%zu, miners/link_check=%zu; alleen in peel_follow=%zu, alleen in miners/link_check=%zu\n",
                rp.path_tx.size(), rm.path_tx.size(), only_p.size(), only_m.size());
    std::printf("BIG SPLIT-stappen die de stopregel zou raken in de standaardrun: %zu\n", rp.big_splits);

    // 3. B3: gevoeligheid.
    std::printf("\n== 3. B3: gevoeligheid van het premine-pad voor de aannames\n");
    std::printf("%-14s %-10s %-9s | %6s %6s %6s | %9s %18s | %9s %18s | %18s\n", "branch-min", "BIG SPLIT", "rest", "takken",
                "stappen", "eindpt", "ontvang.", "eraf gepeld", "uniek ep", "som eindpunten", "bijgedragen anderen");
    struct Cfg {
        uint64_t bm;
        bool bs;
        int rule;
    };
    std::vector<Cfg> cfgs;
    for (uint64_t bm : {uint64_t{1}, uint64_t{1000}, uint64_t{10000}, uint64_t{25000}, uint64_t{50000}, uint64_t{100000},
                        uint64_t{250000}, uint64_t{500000}, uint64_t{3000000}})
        cfgs.push_back({bm, true, 0});
    cfgs.push_back({50000, false, 0});
    cfgs.push_back({50000, true, 1});
    cfgs.push_back({10000, true, 1});
    for (const Cfg& cf : cfgs) {
        Params q;
        q.branch_min = cf.bm * kCoin;
        q.big_split = cf.bs;
        q.main_rule = cf.rule;
        const PathRes r = follow(g, q);
        uint64_t pe = 0, en = 0;
        for (const auto& [o, v] : r.peels) pe += v;
        std::set<uint32_t> uniq;
        for (const auto& [o, v] : r.endpoints) {
            en += v;
            uniq.insert(o);
        }
        const uint64_t fed = sum_of(fed_by_cluster(g, uf, r));
        std::printf("%-14s %-10s %-9s | %6zu %6zu %6zu | %9zu %18s | %9zu %18s | %18s\n", fmt(q.branch_min).c_str(),
                    cf.bs ? "aan" : "uit", cf.rule == 0 ? "grootste" : "adres", r.branches, r.steps, r.endpoints.size(),
                    r.peels.size(), fmt(pe).c_str(), uniq.size(), fmt(en).c_str(), fmt(fed).c_str());
    }

    // 4. B3: is de grootste output wel de rest?
    std::printf("\n== 4. B3: bij elke stap op het standaardpad: gaat de grootste output naar een adres dat ook een invoer-adres is?\n");
    std::printf("ja (past bij wisselgeld): %zu stappen; nee: %zu stappen (van %zu)\n", rp.main_is_input_owner,
                rp.main_not_input_owner, rp.main_is_input_owner + rp.main_not_input_owner);
}

// B5: wat gebeurt er rond blok 5400, de vaste grens in miners.py (regels 134-135)?
void cmd_miners(const Chain& c, uint32_t H) {
    const Graph g = build_graph(c, H, owner_a);
    Uf uf = clusters(g);
    // miner per blok: eigenaar van de eerste output van de coinbase (zoals miners.py), als cluster
    std::vector<int64_t> miner(H + 1, -1);
    std::vector<uint64_t> reward(H + 1, 0);
    std::map<uint32_t, uint64_t> mined;
    std::map<uint32_t, std::vector<uint32_t>> blocks_of;
    for (const GTx& t : g.txs) {
        if (!t.coinbase || t.height <= 1 || t.outs.empty()) continue;
        uint64_t v = 0;
        for (uint32_t o : t.outs) v += g.outs[o].value;
        const uint32_t root = uf.find(g.outs[t.outs[0]].owner);
        miner[t.height] = root;
        reward[t.height] = v;
        mined[root] += v;
        blocks_of[root].push_back(t.height);
    }
    std::vector<uint32_t> roots;
    for (const auto& [r, v] : mined) roots.push_back(r);
    std::vector<std::string> minname(g.names.size());
    for (uint32_t i = 0; i < g.names.size(); ++i) {
        const uint32_t r = uf.find(i);
        if (minname[r].empty() || g.names[i] < minname[r]) minname[r] = g.names[i];
    }
    std::sort(roots.begin(), roots.end(), [&](uint32_t a, uint32_t b) {
        if (mined[a] != mined[b]) return mined[a] > mined[b];
        return minname[a] < minname[b];
    });
    const uint32_t M = roots[0];
    auto& bm = blocks_of[M];
    std::sort(bm.begin(), bm.end());

    std::printf("== 1. Nabouwen: #1 miner (zoals miners.py)\n");
    std::printf("#1 mined %s BTGS in %zu blocks; eerste blok %u, laatste blok %u\n", fmt(mined[M]).c_str(), bm.size(),
                bm.front(), bm.back());
    size_t le5400 = 0;
    for (uint32_t h : bm) if (h <= 5400) ++le5400;
    std::printf("blokken 2 tot en met 5400 van #1: %zu van 5399 = %.1f%% (de noemer 5399 staat vast in miners.py)\n", le5400,
                100.0 * static_cast<double>(le5400) / 5399);
    std::printf("adressen in het cluster van #1: %u\n", uf.sz[M]);

    std::printf("\n== 2. Aandeel van #1 per blok-bereik (alle blokken, alle miners)\n");
    std::printf("%-14s %8s %8s %8s %10s %12s\n", "bereik", "van #1", "ander", "geen cb", "min/blok", "bits (start)");
    for (uint32_t lo = 2; lo <= H; lo += 100) {
        // 100 blokken per regel tot 7000; daarna alleen elke 1000 blokken, om de uitvoer kort te houden
        if (lo > 7000 && (lo - 2) % 1000 != 0) continue;
        const uint32_t hi = std::min<uint32_t>(lo + 99, H);
        size_t by_m = 0, other = 0, none = 0;
        for (uint32_t h = lo; h <= hi; ++h) {
            if (miner[h] < 0) ++none;
            else if (static_cast<uint32_t>(miner[h]) == M) ++by_m;
            else ++other;
        }
        const double mins = hi > lo ? (static_cast<double>(g.block_time[hi]) - g.block_time[lo]) / 60.0 / (hi - lo) : 0;
        std::printf("%5u-%-8u %8zu %8zu %8zu %10.1f %12x\n", lo, hi, by_m, other, none, mins, c.blocks[c.path[lo]].h.bits);
    }

    std::printf("\n== 3. Rond blok 5400: blok voor blok (hoogte, miner, tijd, minuten sinds vorig blok, bits)\n");
    for (uint32_t h = 5385; h <= 5415; ++h) {
        const std::string who = miner[h] < 0 ? "-" : (static_cast<uint32_t>(miner[h]) == M ? "#1" : "ander");
        std::printf("  %u  %-6s  %u  %5.1f  %x\n", h, who.c_str(), g.block_time[h],
                    (static_cast<double>(g.block_time[h]) - g.block_time[h - 1]) / 60.0, c.blocks[c.path[h]].h.bits);
    }

    std::printf("\n== 4. Cumulatief: aandeel van #1 in de blokken 2 tot en met N\n");
    size_t cum = 0;
    size_t idx = 0;
    for (uint32_t n = 2; n <= H; ++n) {
        while (idx < bm.size() && bm[idx] <= n) { ++cum; ++idx; }
        if (n == 1000 || n == 2000 || n == 3000 || n == 4000 || n == 5000 || n == 5400 || n == 5500 || n == 6000 ||
            n == 7000 || n == 10000 || n == 15000 || n == H)
            std::printf("  N=%-6u  %5zu van %-6u = %5.1f%%\n", n, cum, n - 1, 100.0 * static_cast<double>(cum) / (n - 1));
    }

    std::printf("\n== 5. Wanneer stopt #1? Zijn laatste blokken en de grootste gaten\n");
    std::vector<std::pair<uint32_t, std::pair<uint32_t, uint32_t>>> gaps;  // gat, (van, tot)
    for (size_t i = 1; i < bm.size(); ++i) gaps.push_back({bm[i] - bm[i - 1], {bm[i - 1], bm[i]}});
    std::sort(gaps.rbegin(), gaps.rend());
    for (size_t i = 0; i < 5 && i < gaps.size(); ++i)
        std::printf("  gat van %u blokken tussen blok %u en %u\n", gaps[i].first, gaps[i].second.first, gaps[i].second.second);
    uint32_t last_dense = 0;  // laatste blok waarna 100 blokken lang bijna niets meer komt
    for (size_t i = 0; i < bm.size(); ++i) {
        size_t ahead = 0;
        for (size_t j = i; j < bm.size() && bm[j] < bm[i] + 100; ++j) ++ahead;
        if (ahead >= 50) last_dense = bm[i];
    }
    std::printf("  laatste blok waarna #1 nog minstens 50 van de volgende 100 blokken mijnt: %u\n", last_dense);

    std::printf("\n== 6. Op dezelfde manier: de eerste vijf miners (aantal blokken per 1000-bereik tot 8000)\n");
    for (size_t i = 0; i < 6 && i < roots.size(); ++i) {
        auto& b = blocks_of[roots[i]];
        std::sort(b.begin(), b.end());
        std::printf("  #%zu  %s BTGS in %zu blokken, %u adressen, eerste %u laatste %u:", i + 1, fmt(mined[roots[i]]).c_str(),
                    b.size(), uf.sz[roots[i]], b.front(), b.back());
        for (uint32_t lo = 1; lo <= 8000; lo += 1000) {
            size_t k = 0;
            for (uint32_t h : b) if (h >= lo && h < lo + 1000) ++k;
            std::printf(" %zu", k);
        }
        std::printf("\n");
    }

    std::printf("\n== 7. Blokken van #1 tussen 5250 en 5450, en de eerste blokken van de eerste zes miners (UTC)\n");
    std::printf("  #1:");
    for (uint32_t h : bm) if (h >= 5250 && h <= 5450) std::printf(" %u", h);
    std::printf("\n");
    auto date = [&](uint32_t h) {
        const time_t t = g.block_time[h];
        char buf[32];
        std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M", std::gmtime(&t));
        return std::string(buf);
    };
    for (size_t i = 0; i < 6 && i < roots.size(); ++i) {
        auto& b = blocks_of[roots[i]];
        std::printf("  #%zu eerste blok %u (%s), laatste blok %u (%s)\n", i + 1, b.front(), date(b.front()).c_str(), b.back(),
                    date(b.back()).c_str());
    }
    std::printf("  blok 2: %s; blok 5400: %s; tip %u: %s\n", date(2).c_str(), date(5400).c_str(), H, date(H).c_str());
}

std::set<std::string> load_list(const std::string& path) {
    std::set<std::string> r;
    std::ifstream f(path);
    if (!f) {
        std::fprintf(stderr, "kan %s niet lezen\n", path.c_str());
        std::exit(2);
    }
    std::string line;
    while (std::getline(f, line)) {
        const size_t hash = line.find('#');
        if (hash != std::string::npos) line.resize(hash);
        while (!line.empty() && (line.back() == ' ' || line.back() == '\t' || line.back() == '\r')) line.pop_back();
        size_t b = 0;
        while (b < line.size() && (line[b] == ' ' || line[b] == '\t')) ++b;
        if (b < line.size()) r.insert(line.substr(b));
    }
    return r;
}

// B6: uitsluit- en vrijstellijst van vesting_model.py, en hoe sterk de drempels van clustering afhangen.
void cmd_exclude(const Chain& c, uint32_t H, const std::string& exclude_path, const std::string& exempt_path) {
    const Graph g = build_graph(c, H, owner_b);
    Uf uf = clusters(g);
    const size_t n = g.names.size();
    std::vector<uint64_t> bal(n, 0);
    std::vector<uint32_t> utxos(n, 0);
    for (uint32_t o = 0; o < g.outs.size(); ++o)
        if (g.unspent(o)) {
            bal[g.outs[o].owner] += g.outs[o].value;
            ++utxos[g.outs[o].owner];
        }
    std::vector<uint32_t> csize(n, 0);
    std::vector<uint64_t> cbal(n, 0);
    std::vector<uint32_t> cfunded(n, 0);
    for (uint32_t i = 0; i < n; ++i) {
        const uint32_t r = uf.find(i);
        ++csize[r];
        cbal[r] += bal[i];
        if (bal[i] > 0) ++cfunded[r];
    }
    uint64_t supply = 0;
    for (uint32_t i = 0; i < n; ++i) supply += bal[i];

    std::set<std::string> exclude = load_list(exclude_path);
    exclude.insert("bcg1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnmxfsvxdead");  // hardcoded in vesting_model.py:67
    const std::set<std::string> exempt = load_list(exempt_path);
    std::set<uint32_t> bad, freeset;
    for (const auto& a : exclude) {
        auto it = g.ids.find(a);
        if (it != g.ids.end()) bad.insert(uf.find(it->second));
    }
    for (const auto& a : exempt) {
        auto it = g.ids.find(a);
        if (it != g.ids.end()) freeset.insert(uf.find(it->second));
    }
    uint64_t excluded = 0;
    for (uint32_t i = 0; i < n; ++i)
        if (bad.count(uf.find(i))) excluded += bal[i];
    size_t wallets = 0;
    uint64_t exempt_total = 0;
    for (uint32_t r = 0; r < n; ++r) {
        if (uf.find(r) != r || bad.count(r) || cbal[r] == 0) continue;
        ++wallets;
        if (freeset.count(r)) exempt_total += cbal[r];
    }
    std::printf("== 1. Nabouwen (vesting_model.py, hoogte %u)\n", H);
    std::printf("Supply at height:            %s BTGS\n", fmt(supply).c_str());
    std::printf("Left out (--exclude + burn): %s BTGS\n", fmt(excluded).c_str());
    std::printf("In the snapshot:             %s BTGS in %zu wallets\n", fmt(supply - excluded).c_str(), wallets);
    std::printf("Exempt wallets (--exempt):   %s BTGS\n", fmt(exempt_total).c_str());

    uint64_t own_total = 0;
    std::printf("\n== 2. B6: wat sluit elk uitgesloten adres werkelijk uit? (adres, eigen saldo, cluster)\n");
    std::printf("%-64s %18s | %9s %9s %18s %18s\n", "adres", "eigen saldo", "adressen", "met saldo", "saldo cluster", "extra door cluster");
    for (const auto& a : exclude) {
        auto it = g.ids.find(a);
        if (it == g.ids.end()) {
            std::printf("%-64s %18s | (geen outputs in de chain)\n", a.c_str(), "0");
            continue;
        }
        const uint32_t r = uf.find(it->second);
        own_total += bal[it->second];
        std::printf("%-64s %18s | %9u %9u %18s %18s\n", a.c_str(), fmt(bal[it->second]).c_str(), csize[r], cfunded[r],
                    fmt(cbal[r]).c_str(), fmt(cbal[r] - bal[it->second]).c_str());
    }
    std::printf("som eigen saldi: %s BTGS; weggelaten in totaal: %s BTGS; verschil door clustering: %s BTGS\n",
                fmt(own_total).c_str(), fmt(excluded).c_str(), fmt(excluded - own_total).c_str());
    size_t both = 0;
    for (uint32_t r : bad) if (freeset.count(r)) ++both;
    std::printf("clusters die zowel uitgesloten als vrijgesteld zijn: %zu\n", both);

    std::printf("\n== 3. Vrijgestelde adressen (exempt) en hun cluster\n");
    std::printf("%-64s %18s | %9s %9s %18s\n", "adres", "eigen saldo", "adressen", "met saldo", "saldo cluster");
    for (const auto& a : exempt) {
        auto it = g.ids.find(a);
        if (it == g.ids.end()) {
            std::printf("%-64s %18s | (geen outputs in de chain)\n", a.c_str(), "0");
            continue;
        }
        const uint32_t r = uf.find(it->second);
        std::printf("%-64s %18s | %9u %9u %18s\n", a.c_str(), fmt(bal[it->second]).c_str(), csize[r], cfunded[r], fmt(cbal[r]).c_str());
    }

    // Drempels: wallets (clusters) tegenover afzonderlijke adressen.
    std::printf("\n== 4. B6: drempel op wallet-niveau (cluster, zoals het model) tegenover adres-niveau\n");
    std::printf("%10s | %8s %18s | %8s %18s | %8s %18s\n", "drempel", "wallets", "saldo", "adressen", "saldo", "alleen via", "saldo");
    std::printf("%10s | %8s %18s | %8s %18s | %8s %18s\n", "", "", "", "", "", "clustering", "");
    for (uint64_t th : {uint64_t{10000}, uint64_t{15000}, uint64_t{20000}, uint64_t{25000}, uint64_t{50000}}) {
        const uint64_t t = th * kCoin;
        size_t nw = 0, na = 0, only = 0;
        uint64_t sw = 0, sa = 0, so = 0;
        for (uint32_t r = 0; r < n; ++r) {
            if (uf.find(r) != r || bad.count(r) || freeset.count(r)) continue;
            if (cbal[r] >= t) {
                ++nw;
                sw += cbal[r];
                uint64_t maxb = 0;
                for (uint32_t i = 0; i < n; ++i) if (uf.find(i) == r) maxb = std::max(maxb, bal[i]);
                if (maxb < t) {
                    ++only;
                    so += cbal[r];
                }
            }
        }
        for (uint32_t i = 0; i < n; ++i) {
            const uint32_t r = uf.find(i);
            if (bad.count(r) || freeset.count(r)) continue;
            if (bal[i] >= t) {
                ++na;
                sa += bal[i];
            }
        }
        std::printf("%10s | %8zu %18s | %8zu %18s | %8zu %18s\n", fmt(t).c_str(), nw, fmt(sw).c_str(), na, fmt(sa).c_str(), only,
                    fmt(so).c_str());
    }

    // Grootste clusters, ter beoordeling.
    std::printf("\n== 5. De grootste clusters (adressen die samen zijn uitgegeven), ter beoordeling\n");
    std::vector<uint32_t> roots;
    for (uint32_t r = 0; r < n; ++r) if (uf.find(r) == r && csize[r] > 1) roots.push_back(r);
    std::sort(roots.begin(), roots.end(), [&](uint32_t a, uint32_t b) { return csize[a] > csize[b]; });
    std::printf("clusters met meer dan 1 adres: %zu; van %zu adressen in totaal\n", roots.size(), n);
    for (size_t i = 0; i < 8 && i < roots.size(); ++i) {
        const uint32_t r = roots[i];
        std::string tags;
        if (bad.count(r)) tags += " [UITGESLOTEN]";
        if (freeset.count(r)) tags += " [VRIJGESTELD]";
        std::printf("  %5u adressen, %5u met saldo, saldo %18s%s\n", csize[r], cfunded[r], fmt(cbal[r]).c_str(), tags.c_str());
    }
}

// B7: link_check.py nabouwen en meten hoeveel een geldstroom tussen wallets bewijst.
void cmd_links(const Chain& c, uint32_t H, const std::string& exempt_path) {
    const Graph g = build_graph(c, H, owner_a);
    Uf uf = clusters(g);
    const size_t n = g.names.size();
    std::vector<std::string> minname(n);
    for (uint32_t i = 0; i < n; ++i) {
        const uint32_t r = uf.find(i);
        if (minname[r].empty() || g.names[i] < minname[r]) minname[r] = g.names[i];
    }
    auto label = [&](uint32_t r) { return minname[r].substr(0, 22) + "... (" + std::to_string(uf.sz[r]) + " addrs)"; };

    // #1 miner (link_check telt elke coinbase-output van blok 2 en verder)
    std::map<uint32_t, uint64_t> mined;
    for (const GTx& t : g.txs)
        if (t.coinbase && t.height > 1)
            for (uint32_t o : t.outs) mined[uf.find(g.outs[o].owner)] += g.outs[o].value;
    auto argmax = [&](const std::map<uint32_t, uint64_t>& m) {
        std::vector<uint32_t> ks;
        for (const auto& [k, v] : m) ks.push_back(k);
        std::sort(ks.begin(), ks.end(), [&](uint32_t a, uint32_t b) { return minname[a] < minname[b]; });
        uint32_t best = ks[0];
        for (uint32_t k : ks) if (m.at(k) > m.at(best)) best = k;
        return best;
    };
    const uint32_t M = argmax(mined);

    Params P;
    P.big_split = false;  // zoals miners.py en link_check.py
    const PathRes rm = follow(g, P);
    const auto fed = fed_by_cluster(g, uf, rm);
    const uint32_t F = argmax(fed);
    std::set<uint32_t> path_wallets;
    for (uint32_t k : rm.path_keys) path_wallets.insert(uf.find(g.outs[k].owner));

    // geldstromen tussen wallets: bron = cluster van de eerste input, doel = cluster van elke output
    std::map<std::pair<uint32_t, uint32_t>, uint64_t> edge;
    std::map<std::pair<uint32_t, uint32_t>, uint32_t> first_h;
    std::vector<uint32_t> first_seen(n, UINT32_MAX);
    for (const GTx& t : g.txs) {
        for (uint32_t o : t.outs) first_seen[g.outs[o].owner] = std::min(first_seen[g.outs[o].owner], t.height);
        if (t.ins.empty()) continue;
        const uint32_t src = uf.find(g.outs[t.ins[0]].owner);
        for (uint32_t o : t.outs) {
            const uint32_t dst = uf.find(g.outs[o].owner);
            if (dst != src) {
                edge[{src, dst}] += g.outs[o].value;
                first_h.emplace(std::make_pair(src, dst), t.height);
            }
        }
    }
    uint64_t direct_path = 0;
    for (const auto& [k, v] : edge) if (k.first == M && path_wallets.count(k.second)) direct_path += v;

    std::printf("== 1. Nabouwen (link_check.py)\n");
    std::printf("#1 miner wallet : %s  mined %s BTGS\n", label(M).c_str(), fmt(mined[M]).c_str());
    std::printf("Top feeder      : %s  fed %s BTGS into the premine path\n", label(F).c_str(), fmt(fed.at(F)).c_str());
    std::printf("Direct transfers #1 miner -> top feeder : %s BTGS (first at block %u)\n",
                fmt(edge.count({M, F}) ? edge[{M, F}] : 0).c_str(), first_h.count({M, F}) ? first_h[{M, F}] : 0);
    std::printf("Direct transfers #1 miner -> any premine-path wallet : %s BTGS\n", fmt(direct_path).c_str());

    // Wie is de "top feeder"? Staan er vrijgestelde (exchange)adressen in?
    const std::set<std::string> exempt = load_list(exempt_path);
    std::printf("\n== 2. Wie is de top feeder? Adressen uit de vrijstellijst (bevestigde exchange-wallets) in dit cluster\n");
    size_t inF = 0, inM = 0;
    for (const auto& a : exempt) {
        auto it = g.ids.find(a);
        if (it == g.ids.end()) continue;
        const uint32_t r = uf.find(it->second);
        if (r == F) { ++inF; std::printf("  in het cluster van de top feeder: %s\n", a.c_str()); }
        if (r == M) ++inM;
    }
    std::printf("vrijstellijst-adressen in het cluster van de top feeder: %zu; in dat van de #1 miner: %zu\n", inF, inM);
    std::printf("de top-5 feeders (wallets die coins in het premine-pad stopten):\n");
    std::vector<std::pair<uint64_t, uint32_t>> ff;
    for (const auto& [r, v] : fed) ff.push_back({v, r});
    std::sort(ff.rbegin(), ff.rend());
    for (size_t i = 0; i < 5 && i < ff.size(); ++i) {
        bool ex = false;
        for (const auto& a : exempt) {
            auto it = g.ids.find(a);
            if (it != g.ids.end() && uf.find(it->second) == ff[i].second) ex = true;
        }
        std::printf("  %s  fed %s BTGS%s\n", label(ff[i].second).c_str(), fmt(ff[i].first).c_str(), ex ? "  [VRIJGESTELD = exchange]" : "");
    }

    // Transacties achter de geldstroom #1 miner -> top feeder
    std::printf("\n== 3. B7: de transacties achter 'Direct transfers #1 miner -> top feeder'\n");
    std::printf("%6s %6s %5s %5s %18s %18s %-10s %s\n", "blok", "inputs", "outs", "rang", "naar top feeder", "grootste output", "nieuw adres", "aantal outputs naar feeder");
    size_t ntx = 0, two_outs = 0, feeder_largest = 0, fresh = 0;
    uint64_t total = 0;
    for (const GTx& t : g.txs) {
        if (t.ins.empty() || uf.find(g.outs[t.ins[0]].owner) != M) continue;
        uint64_t to_f = 0, maxv = 0;
        size_t outs_f = 0;
        bool is_fresh = false;
        std::vector<uint64_t> vals;
        for (uint32_t o : t.outs) {
            vals.push_back(g.outs[o].value);
            maxv = std::max(maxv, g.outs[o].value);
            if (uf.find(g.outs[o].owner) == F) {
                to_f += g.outs[o].value;
                ++outs_f;
                if (first_seen[g.outs[o].owner] == t.height) is_fresh = true;
            }
        }
        if (to_f == 0) continue;
        std::sort(vals.rbegin(), vals.rend());
        size_t rank = 1;
        for (uint64_t v : vals) if (v > to_f) ++rank;
        ++ntx;
        total += to_f;
        if (t.outs.size() == 2) ++two_outs;
        if (rank == 1) ++feeder_largest;
        if (is_fresh) ++fresh;
        if (ntx <= 12) std::printf("%6u %6zu %5zu %5zu %18s %18s %-10s %zu\n", t.height, t.ins.size(), t.outs.size(), rank,
                                   fmt(to_f).c_str(), fmt(maxv).c_str(), is_fresh ? "ja" : "nee", outs_f);
    }
    std::printf("samen: %zu transacties, %s BTGS naar de top feeder; met precies 2 outputs: %zu; waar het bedrag naar de feeder de grootste output is: %zu; naar een voor het eerst gebruikt adres: %zu\n",
                ntx, fmt(total).c_str(), two_outs, feeder_largest, fresh);

    // Basiskans: hoe vaak bestaat er een pad van hoogstens k wallet-stappen tussen twee willekeurige wallets?
    std::printf("\n== 4. B7: basiskans op een pad van hoogstens k stappen tussen twee willekeurige wallets\n");
    std::vector<std::vector<uint32_t>> adj(n);
    std::vector<char> active(n, 0);
    for (const auto& [k, v] : edge) {
        adj[k.first].push_back(k.second);
        active[k.first] = active[k.second] = 1;
    }
    std::vector<uint32_t> srcs, targets;
    for (uint32_t r = 0; r < n; ++r) {
        if (uf.find(r) != r) continue;
        if (!adj[r].empty()) srcs.push_back(r);
        if (active[r]) targets.push_back(r);
    }
    const uint32_t kHub = 200;  // vanaf zoveel adressen noemt link_check een wallet "maybe exchange/pool"
    for (const bool no_hubs : {false, true}) {
        uint64_t reach[5] = {0, 0, 0, 0, 0}, pairs = 0;
        std::vector<int> dist(n);
        for (uint32_t s : srcs) {
            std::fill(dist.begin(), dist.end(), -1);
            std::deque<uint32_t> q{s};
            dist[s] = 0;
            while (!q.empty()) {
                const uint32_t u = q.front();
                q.pop_front();
                if (dist[u] >= 4) continue;
                if (no_hubs && u != s && uf.sz[u] >= kHub) continue;  // een grote wallet mag geen tussenstop zijn
                for (uint32_t v : adj[u])
                    if (dist[v] < 0) {
                        dist[v] = dist[u] + 1;
                        q.push_back(v);
                    }
            }
            for (uint32_t t : targets) {
                if (t == s) continue;
                ++pairs;
                if (dist[t] >= 1)
                    for (int k = dist[t]; k <= 4; ++k) ++reach[k];
            }
        }
        std::printf("%s: bronnen=%zu, doelen=%zu, paren=%" PRIu64 "; pad met hoogstens 1 / 2 / 3 / 4 stappen: %.2f%% / %.2f%% / %.2f%% / %.2f%%\n",
                    no_hubs ? "zonder grote wallets als tussenstop" : "alle wallets als tussenstop", srcs.size(), targets.size(), pairs,
                    100.0 * static_cast<double>(reach[1]) / static_cast<double>(pairs), 100.0 * static_cast<double>(reach[2]) / static_cast<double>(pairs),
                    100.0 * static_cast<double>(reach[3]) / static_cast<double>(pairs), 100.0 * static_cast<double>(reach[4]) / static_cast<double>(pairs));
    }
    // Hoe bijzonder is een pad naar de top feeder, nu die een exchange-cluster is?
    {
        std::vector<std::vector<uint32_t>> radj(n);
        for (const auto& [k, v] : edge) radj[k.second].push_back(k.first);
        std::vector<int> d(n, -1);
        std::deque<uint32_t> q{F};
        d[F] = 0;
        while (!q.empty()) {
            const uint32_t u = q.front();
            q.pop_front();
            if (d[u] >= 4) continue;
            for (uint32_t v : radj[u]) if (d[v] < 0) { d[v] = d[u] + 1; q.push_back(v); }
        }
        size_t from[5] = {0, 0, 0, 0, 0}, nsrc = 0;
        for (uint32_t s2 : srcs) {
            if (s2 == F) continue;
            ++nsrc;
            if (d[s2] >= 1) for (int k = d[s2]; k <= 4; ++k) ++from[k];
        }
        size_t miners_total = 0, miners_to_F = 0;
        for (const auto& [r, v] : mined) {
            if (r == F) continue;
            ++miners_total;
            if (edge.count({r, F})) ++miners_to_F;
        }
        std::printf("naar de top feeder (exchange-cluster): van de %zu wallets die ooit geld uitgaven hebben een pad van hoogstens 1 / 2 / 3 / 4 stappen: %.1f%% / %.1f%% / %.1f%% / %.1f%%\n",
                    nsrc, 100.0 * static_cast<double>(from[1]) / static_cast<double>(nsrc), 100.0 * static_cast<double>(from[2]) / static_cast<double>(nsrc),
                    100.0 * static_cast<double>(from[3]) / static_cast<double>(nsrc), 100.0 * static_cast<double>(from[4]) / static_cast<double>(nsrc));
        std::printf("van de %zu wallets die ooit een blok hebben gemined stuurt %zu (%.1f%%) rechtstreeks naar de top feeder\n", miners_total,
                    miners_to_F, 100.0 * static_cast<double>(miners_to_F) / static_cast<double>(miners_total));
    }
}

// B2: het label "holds premine coins" van btgs_snapshot_analysis.py (regels 145-163 en 206).
struct Reach {
    std::map<uint32_t, uint64_t> by_owner;  // eigenaar -> som van bereikbare onbestede outputs
    uint64_t total = 0;
    uint32_t max_hop = 0;
};

// Alle outputs van elke volgende transactie volgen, tot max_hops transactiestappen diep.
Reach trace_all(const Graph& g, uint32_t max_hops) {
    Reach r;
    std::deque<std::pair<uint32_t, uint32_t>> q;
    for (uint32_t o : g.premine) q.push_back({o, 0});
    std::vector<char> seen(g.outs.size(), 0);
    while (!q.empty()) {
        const auto [o, hop] = q.front();
        q.pop_front();
        if (seen[o]) continue;
        seen[o] = 1;
        if (g.unspent(o)) {
            r.by_owner[g.outs[o].owner] += g.outs[o].value;
            r.total += g.outs[o].value;
            r.max_hop = std::max(r.max_hop, hop);
            continue;
        }
        if (hop < max_hops)
            for (uint32_t o2 : g.txs[static_cast<size_t>(g.outs[o].spent_by)].outs) q.push_back({o2, hop + 1});
    }
    return r;
}

void cmd_taint(const Chain& c, uint32_t H) {
    const Graph g = build_graph(c, H, owner_a);
    const size_t n = g.names.size();
    std::vector<uint64_t> bal(n, 0);
    uint64_t supply = 0;
    for (uint32_t o = 0; o < g.outs.size(); ++o)
        if (g.unspent(o)) {
            bal[g.outs[o].owner] += g.outs[o].value;
            supply += g.outs[o].value;
        }
    std::vector<uint32_t> holders;  // eigenaren met saldo, groot naar klein (bij gelijk: naam)
    for (uint32_t i = 0; i < n; ++i) if (bal[i] > 0) holders.push_back(i);
    std::sort(holders.begin(), holders.end(), [&](uint32_t a, uint32_t b) {
        if (bal[a] != bal[b]) return bal[a] > bal[b];
        return g.names[a] < g.names[b];
    });
    const std::set<std::string> frozen = {"bcg1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnmxfsvxdead",
                                          "GYcEKCsBURScGnegzQpVRALB3DHEm6au3D"};  // FROZEN in btgs_snapshot_analysis.py:58-59

    const Reach r50 = trace_all(g, 50);
    std::printf("== 1. Nabouwen (trace-hops 50, alle outputs van elke volgende transactie)\n");
    std::printf("Premine-derived coins still unspent: %s BTGS across %zu addresses\n", fmt(r50.total).c_str(), r50.by_owner.size());
    size_t top_labeled = 0, top_frozen = 0;
    for (size_t i = 0; i < 25 && i < holders.size(); ++i) {
        const std::string& nm = g.names[holders[i]];
        if (frozen.count(nm)) ++top_frozen;
        else if (r50.by_owner.count(holders[i])) ++top_labeled;
    }
    std::printf("top 25 van de holders: %zu met het label \"holds premine coins\", %zu met het label FROZEN\n", top_labeled, top_frozen);
    std::printf("supply: %s BTGS; premine: %s BTGS\n", fmt(supply).c_str(), g.premine.empty() ? "-" : fmt(g.outs[g.premine[0]].value).c_str());

    std::printf("\n== 2. Gevoeligheid voor het aantal transactiestappen (--trace-hops, standaard 50)\n");
    std::printf("%8s | %10s %20s %9s | %s\n", "stappen", "adressen", "onbesteed bereikbaar", "van supply", "top-25 met label");
    for (uint32_t hops : {1u, 2u, 3u, 5u, 10u, 20u, 50u, 100u, 200u, 1000u}) {
        const Reach r = trace_all(g, hops);
        size_t lab = 0;
        for (size_t i = 0; i < 25 && i < holders.size(); ++i)
            if (!frozen.count(g.names[holders[i]]) && r.by_owner.count(holders[i])) ++lab;
        std::printf("%8u | %10zu %20s %8.1f%% | %zu (+ %zu FROZEN)\n", hops, r.by_owner.size(), fmt(r.total).c_str(),
                    100.0 * static_cast<double>(r.total) / static_cast<double>(supply), lab, top_frozen);
    }
    const Reach rall = trace_all(g, 1000000);
    std::printf("zonder grens: diepste onbestede output op %u transactiestappen\n", rall.max_hop);

    // Evenredig (haircut): elke output erft het aandeel premine van de inputs; de vergoeding gaat met dat aandeel naar de miner.
    std::vector<long double> taint(g.outs.size(), 0.0L);
    for (uint32_t o : g.premine) taint[o] = static_cast<long double>(g.outs[o].value);
    size_t i = 0;
    while (i < g.txs.size()) {
        const uint32_t h = g.txs[i].height;
        size_t j = i;
        while (j < g.txs.size() && g.txs[j].height == h) ++j;
        long double pool = 0.0L;
        size_t cb = SIZE_MAX;
        for (size_t k = i; k < j; ++k) {
            const GTx& t = g.txs[k];
            if (t.coinbase) {
                cb = k;
                continue;
            }
            long double in_val = 0, in_taint = 0, out_val = 0;
            for (uint32_t o : t.ins) {
                in_val += static_cast<long double>(g.outs[o].value);
                in_taint += taint[o];
            }
            for (uint32_t o : t.outs) out_val += static_cast<long double>(g.outs[o].value);
            const long double f = in_val > 0 ? in_taint / in_val : 0.0L;
            for (uint32_t o : t.outs) taint[o] = static_cast<long double>(g.outs[o].value) * f;
            if (in_val >= out_val) pool += f * (in_val - out_val);
        }
        if (cb != SIZE_MAX && h > 1) {
            long double total = 0;
            for (uint32_t o : g.txs[cb].outs) total += static_cast<long double>(g.outs[o].value);
            for (uint32_t o : g.txs[cb].outs) taint[o] = total > 0 ? pool * static_cast<long double>(g.outs[o].value) / total : 0.0L;
        }
        i = j;
    }
    std::vector<long double> tb(n, 0.0L);
    long double tb_total = 0;
    for (uint32_t o = 0; o < g.outs.size(); ++o)
        if (g.unspent(o)) {
            tb[g.outs[o].owner] += taint[o];
            tb_total += taint[o];
        }
    auto sats = [](long double x) { return static_cast<uint64_t>(std::llround(static_cast<double>(x))); };
    std::printf("\n== 3. Evenredige toerekening (haircut): elke output erft het aandeel premine van zijn inputs\n");
    std::printf("som van de premine-aandelen in de onbestede outputs: %s BTGS (moet gelijk zijn aan de premine van %s BTGS)\n",
                fmt(sats(tb_total)).c_str(), fmt(g.outs[g.premine[0]].value).c_str());
    {
        long double unlabeled = 0;
        size_t unlabeled_n = 0;
        for (uint32_t k = 0; k < n; ++k)
            if (tb[k] > 0.5L && !r50.by_owner.count(k)) {
                unlabeled += tb[k];
                ++unlabeled_n;
            }
        std::printf("daarvan op adressen die het script (50 stappen) geen label geeft: %s BTGS op %zu adressen\n",
                    fmt(sats(unlabeled)).c_str(), unlabeled_n);
        long double deep = 0, fee = 0;
        size_t deep_n = 0, fee_n = 0;
        for (uint32_t k = 0; k < n; ++k) {
            if (tb[k] <= 0.5L || r50.by_owner.count(k)) continue;
            if (rall.by_owner.count(k)) { deep += tb[k]; ++deep_n; }
            else { fee += tb[k]; ++fee_n; }
        }
        std::printf("  waarvan wel bereikbaar zonder stapgrens (dieper dan 50 stappen): %s BTGS op %zu adressen\n", fmt(sats(deep)).c_str(), deep_n);
        {
            std::vector<std::pair<long double, uint32_t>> dl;
            for (uint32_t k = 0; k < n; ++k)
                if (tb[k] > 0.5L && !r50.by_owner.count(k) && rall.by_owner.count(k)) dl.push_back({tb[k], k});
            std::sort(dl.rbegin(), dl.rend());
            for (const auto& [v, k] : dl)
                std::printf("    %-64s aandeel %s BTGS van saldo %s%s\n", g.names[k].c_str(), fmt(sats(v)).c_str(), fmt(bal[k]).c_str(),
                            frozen.count(g.names[k]) ? "  [FROZEN]" : "");
        }
        std::printf("  waarvan nooit bereikbaar via outputs (alleen via de vergoeding die naar een miner ging): %s BTGS op %zu adressen\n",
                    fmt(sats(fee)).c_str(), fee_n);
    }
    size_t pos = 0, pos_dust = 0;
    for (uint32_t k = 0; k < n; ++k) {
        if (tb[k] > 0.5L) ++pos;
        if (tb[k] >= 100000000.0L) ++pos_dust;  // minstens 1 BTGS
    }
    std::printf("adressen met enig premine-aandeel: %zu; met minstens 1 BTGS: %zu\n", pos, pos_dust);

    std::printf("\n== 4. De top 25 holders: het label van het script tegenover het evenredige aandeel\n");
    std::printf("%3s %-64s %17s %-10s | %17s %8s\n", "#", "adres", "saldo", "label", "premine-aandeel", "% saldo");
    for (size_t k = 0; k < 25 && k < holders.size(); ++k) {
        const uint32_t o = holders[k];
        const std::string tag = frozen.count(g.names[o]) ? "FROZEN" : (r50.by_owner.count(o) ? "premine" : "-");
        std::printf("%3zu %-64s %17s %-10s | %17s %7.1f%%\n", k + 1, g.names[o].c_str(), fmt(bal[o]).c_str(), tag.c_str(),
                    fmt(sats(tb[o])).c_str(), 100.0 * static_cast<double>(tb[o]) / static_cast<double>(bal[o]));
    }

    std::printf("\n== 5. Alle %zu adressen met het label: hoeveel van hun saldo is werkelijk premine (evenredig)?\n", r50.by_owner.size());
    size_t b0 = 0, b1 = 0, b2 = 0, b3 = 0, b4 = 0;
    uint64_t s0 = 0, s1 = 0, s2 = 0, s3 = 0, s4 = 0;
    for (const auto& [o, v] : r50.by_owner) {
        const double fr = static_cast<double>(tb[o]) / static_cast<double>(bal[o]);
        if (fr < 0.01) { ++b0; s0 += bal[o]; }
        else if (fr < 0.10) { ++b1; s1 += bal[o]; }
        else if (fr < 0.50) { ++b2; s2 += bal[o]; }
        else if (fr < 0.99) { ++b3; s3 += bal[o]; }
        else { ++b4; s4 += bal[o]; }
    }
    std::printf("  premine-aandeel < 1%%        : %4zu adressen, saldo %s BTGS\n", b0, fmt(s0).c_str());
    std::printf("  1%% tot 10%%                 : %4zu adressen, saldo %s BTGS\n", b1, fmt(s1).c_str());
    std::printf("  10%% tot 50%%                : %4zu adressen, saldo %s BTGS\n", b2, fmt(s2).c_str());
    std::printf("  50%% tot 99%%                : %4zu adressen, saldo %s BTGS\n", b3, fmt(s3).c_str());
    std::printf("  99%% of meer (praktisch alles): %4zu adressen, saldo %s BTGS\n", b4, fmt(s4).c_str());
}

// ---------------------------------------------------------------------------
// Nabouw van btgs_address_origin.py en btgs_wallet_profile.py (reviewer-pack, 3 nov).
// Aandelen [premine, mined, exchange] per output, evenredig ("haircut"), zoals in die scripts:
// een coinbase is premine op blok 1 en mined daarna; de vergoeding gaat niet mee.

struct Sh {
    long double p = 0, m = 0, x = 0;
};

// Zoals Pythons format(Decimal, ",.2f") en ".1f"/".0f": afronden naar even.
std::string fmt2(long double sats) {
    const long double cents = std::nearbyint(sats / 1000000.0L);  // FE_TONEAREST: naar even
    const bool neg = cents < 0;
    const unsigned long long c = static_cast<unsigned long long>(neg ? -cents : cents);
    std::string whole = std::to_string(c / 100), out;
    for (size_t i = 0; i < whole.size(); ++i) {
        if (i > 0 && (whole.size() - i) % 3 == 0) out.push_back(',');
        out.push_back(whole[i]);
    }
    char frac[8];
    std::snprintf(frac, sizeof frac, "%02llu", c % 100);
    return (neg ? "-" : "") + out + "." + frac;
}
std::string pct(long double v, int decimals) {
    const long double f = decimals == 1 ? 10.0L : 1.0L;
    const long double r = std::nearbyint(v * f) / f;
    char b[32];
    std::snprintf(b, sizeof b, decimals == 1 ? "%.1Lf" : "%.0Lf", r);
    return b;
}
std::string day(uint32_t t) {
    const time_t tt = t;
    char b[16];
    std::strftime(b, sizeof b, "%Y-%m-%d", std::gmtime(&tt));
    return b;
}

std::vector<std::string> load_list_ordered(const std::string& path) {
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

void cmd_origin(const Chain& c, uint32_t H, const std::vector<std::string>& addrs, bool no_exchange,
                const std::string& exchange_file, bool detail = false) {
    const Graph g = build_graph(c, H, owner_b);
    Uf uf = clusters(g);
    const size_t n = g.names.size();
    std::vector<char> exch(n, 0);
    size_t exch_count = 0;
    const std::vector<std::string> seeds = no_exchange ? std::vector<std::string>{} : load_list_ordered(exchange_file);
    if (!seeds.empty()) {
        std::set<uint32_t> roots;
        std::set<std::string> absent;
        for (const auto& s : seeds) {
            auto it = g.ids.find(s);
            if (it != g.ids.end()) roots.insert(uf.find(it->second));
            else absent.insert(s);
        }
        for (uint32_t i = 0; i < n; ++i)
            if (uf.sz[uf.find(i)] > 1 && roots.count(uf.find(i))) exch[i] = 1;
        for (const auto& s : seeds) {
            auto it = g.ids.find(s);
            if (it != g.ids.end()) exch[it->second] = 1;
        }
        for (uint32_t i = 0; i < n; ++i) exch_count += exch[i];
        exch_count += absent.size();
    }
    std::set<uint32_t> targets;
    for (const auto& a : addrs) {
        auto it = g.ids.find(a);
        if (it != g.ids.end()) targets.insert(it->second);
    }
    struct Acc {
        long double mined = 0, recv = 0, recv_pre = 0, recv_x = 0, sent = 0;
        uint32_t first_h = 0, last_h = 0, first_t = 0, last_t = 0;
        bool seen = false;
        std::map<uint32_t, std::array<long double, 4>> senders;  // adres -> bedrag, premine, exchange, aantal
        size_t sender_ties = 0;
    };
    std::map<uint32_t, Acc> acc;
    std::vector<Sh> share(g.outs.size());
    long double dep_total = 0, dep_pre = 0, dep_min = 0;  // naar een exchange-adres, uit een transactie zonder exchange-input
    for (const GTx& t : g.txs) {
        Sh sh;
        std::vector<uint32_t> in_addrs;
        bool in_exch = false;
        for (uint32_t k : t.ins) if (exch[g.outs[k].owner]) in_exch = true;
        if (t.coinbase) {
            if (t.height == 1) sh.p = 1;
            else sh.m = 1;
        } else {
            long double tot = 0, tp = 0, tm = 0, tx = 0;
            for (uint32_t k : t.ins) {
                const GOut& o = g.outs[k];
                if (o.value == 0) continue;
                Sh s = share[k];
                if (exch[o.owner]) s = Sh{0, 0, 1};
                const long double v = static_cast<long double>(o.value);
                tot += v; tp += v * s.p; tm += v * s.m; tx += v * s.x;
                in_addrs.push_back(o.owner);
                if (targets.count(o.owner)) acc[o.owner].sent += v;
            }
            if (tot > 0) sh = Sh{tp / tot, tm / tot, tx / tot};
        }
        for (uint32_t k : t.outs) {
            const GOut& o = g.outs[k];
            if (o.value == 0) continue;
            share[k] = sh;
            if (exch[o.owner] && !in_exch && !t.coinbase) {
                dep_total += static_cast<long double>(o.value);
                dep_pre += static_cast<long double>(o.value) * sh.p;
                dep_min += static_cast<long double>(o.value) * sh.m;
            }
            if (!targets.count(o.owner)) continue;
            Acc& a = acc[o.owner];
            const long double v = static_cast<long double>(o.value);
            if (t.coinbase) {
                if (t.height != 1) a.mined += v;
                else { a.recv += v; a.recv_pre += v; }
            } else if (std::find(in_addrs.begin(), in_addrs.end(), o.owner) != in_addrs.end()) {
                continue;  // eigen wisselgeld
            } else {
                a.recv += v;
                a.recv_pre += v * sh.p;
                a.recv_x += v * sh.x;
                // afzender: het meest voorkomende invoer-adres (bij gelijke stand kiest Python willekeurig)
                std::map<uint32_t, size_t> cnt;
                for (uint32_t ia : in_addrs) ++cnt[ia];
                size_t best = 0;
                uint32_t s = in_addrs.empty() ? UINT32_MAX : in_addrs[0];
                size_t ties = 0;
                for (const auto& [ia, k2] : cnt) {
                    if (k2 > best) { best = k2; s = ia; ties = 0; }
                    else if (k2 == best) ++ties;
                }
                if (ties > 0) ++a.sender_ties;
                auto& e = a.senders[s];
                e[0] += v; e[1] += v * sh.p; e[2] += v * sh.x; e[3] += 1;
            }
            if (!a.seen) { a.seen = true; a.first_h = t.height; a.first_t = t.time; }
            a.last_h = t.height;
            a.last_t = t.time;
        }
    }
    std::map<uint32_t, std::array<long double, 3>> bal;  // saldo, premine, exchange
    for (uint32_t k = 0; k < g.outs.size(); ++k)
        if (g.unspent(k) && g.outs[k].value > 0 && targets.count(g.outs[k].owner)) {
            auto& b = bal[g.outs[k].owner];
            const long double v = static_cast<long double>(g.outs[k].value);
            b[0] += v; b[1] += v * share[k].p; b[2] += v * share[k].x;
        }

    const bool ex = !seeds.empty();
    std::printf("BTGS ADDRESS ORIGIN CHECK (nabouw)\nChain tip %u. Mode: %s.\n", H,
                ex ? ("v2 (exchange rule, " + std::to_string(exch_count) + " exchange addresses)").c_str() : "v1 (no exchange rule)");
    for (const auto& a : addrs) {
        auto it = g.ids.find(a);
        const bool is_ex = it != g.ids.end() && exch[it->second];
        std::printf("%s%s\n", a.c_str(), is_ex ? "   [exchange wallet]" : "");
        if (it == g.ids.end() || !acc.count(it->second) || !acc[it->second].seen) {
            std::printf("  never received anything\n\n");
            continue;
        }
        Acc& A = acc[it->second];
        const long double total_in = A.mined + A.recv;
        auto pc = [&](long double x) { return total_in > 0 ? x / total_in * 100 : 0.0L; };
        std::printf("  active: block %u (%s) to block %u (%s)\n", A.first_h, day(A.first_t).c_str(), A.last_h, day(A.last_t).c_str());
        std::printf("  mined directly (block rewards): %s BTGS\n", fmt2(A.mined).c_str());
        std::printf("  received from others:           %s BTGS\n", fmt2(A.recv).c_str());
        std::printf("    of which traces to premine:   %s BTGS (%s%% of everything received)\n", fmt2(A.recv_pre).c_str(), pct(pc(A.recv_pre), 1).c_str());
        if (ex) std::printf("    of which from an exchange:    %s BTGS (%s%%)\n", fmt2(A.recv_x).c_str(), pct(pc(A.recv_x), 1).c_str());
        std::printf("  sent out:                       %s BTGS\n", fmt2(A.sent).c_str());
        const auto& b = bal[it->second];
        const long double bp = b[0] > 0 ? b[1] / b[0] * 100 : 0, bx = b[0] > 0 ? b[2] / b[0] * 100 : 0;
        if (ex) std::printf("  balance now:                    %s BTGS (premine share %s%%, exchange share %s%%)\n", fmt2(b[0]).c_str(), pct(bp, 1).c_str(), pct(bx, 1).c_str());
        else std::printf("  balance now:                    %s BTGS (premine share %s%%)\n", fmt2(b[0]).c_str(), pct(bp, 1).c_str());
        std::vector<std::pair<long double, uint32_t>> top;
        for (const auto& [s, e] : A.senders) top.push_back({e[0], s});
        std::sort(top.begin(), top.end(), [](const auto& x, const auto& y) { return x.first > y.first; });
        if (!top.empty()) std::printf("  biggest senders (sending address, amount, premine / exchange share of it, times):\n");
        for (size_t i = 0; i < 10 && i < top.size(); ++i) {
            const auto& e = A.senders[top[i].second];
            std::printf("    %s%s  %s BTGS  premine %s%%", g.names[top[i].second].c_str(), exch[top[i].second] ? " [exchange]" : "",
                        fmt2(e[0]).c_str(), pct(e[0] > 0 ? e[1] / e[0] * 100 : 0, 0).c_str());
            if (ex) std::printf("  exchange %s%%", pct(e[0] > 0 ? e[2] / e[0] * 100 : 0, 0).c_str());
            std::printf("  x%.0Lf\n", e[3]);
        }
        if (A.sender_ties) std::printf("  (nabouw: %zu ontvangsten met een gelijke stand bij de keuze van de afzender)\n", A.sender_ties);
        std::printf("\n");
    }
    if (!detail) return;
    long double up = 0, um = 0, ux = 0, uv = 0;
    for (uint32_t k = 0; k < g.outs.size(); ++k)
        if (g.unspent(k) && g.outs[k].value > 0) {
            const long double v = static_cast<long double>(g.outs[k].value);
            uv += v; up += v * share[k].p; um += v * share[k].m; ux += v * share[k].x;
        }
    std::printf("== detail: alle onbestede outputs samen (%s BTGS)\n", fmt2(uv).c_str());
    std::printf("  aandeel premine %s BTGS, mining %s BTGS, exchange %s BTGS\n", fmt2(up).c_str(), fmt2(um).c_str(), fmt2(ux).c_str());
    std::printf("== detail: naar exchange-adressen gestort vanuit transacties zonder exchange-input: %s BTGS, waarvan premine %s BTGS en mining %s BTGS\n",
                fmt2(dep_total).c_str(), fmt2(dep_pre).c_str(), fmt2(dep_min).c_str());
    for (const auto& a : addrs) {
        auto it = g.ids.find(a);
        if (it == g.ids.end()) continue;
        std::printf("== detail: onbestede outputs van minstens 1.000 BTGS op %s\n", a.c_str());
        for (uint32_t k = 0; k < g.outs.size(); ++k) {
            const GOut& o = g.outs[k];
            if (o.owner != it->second || !g.unspent(k) || o.value < 1000ULL * kCoin) continue;
            const GTx& t = g.txs[o.tx];
            std::printf("  blok %u tx %s:%u  %s BTGS  premine %s%%  exchange %s%%\n", t.height, display_hex(t.txid).c_str(), o.n,
                        fmt2(static_cast<long double>(o.value)).c_str(), pct(share[k].p * 100, 1).c_str(), pct(share[k].x * 100, 1).c_str());
            for (uint32_t i2 : t.ins) {
                const GOut& in = g.outs[i2];
                std::printf("      input %-64s %18s BTGS  %s premine %s%% (uit blok %u)\n", g.names[in.owner].c_str(),
                            fmt2(static_cast<long double>(in.value)).c_str(), exch[in.owner] ? "[exchange]" : "          ",
                            pct(share[i2].p * 100, 1).c_str(), g.txs[in.tx].height);
            }
        }
    }
}

void cmd_profile(const Chain& c, uint32_t H, const std::string& address, const std::string& exchange_file) {
    const Graph g = build_graph(c, H, owner_b);
    Uf uf = clusters(g);
    const size_t n = g.names.size();
    auto it = g.ids.find(address);
    if (it == g.ids.end()) {
        std::printf("adres niet in de chain: %s\n", address.c_str());
        return;
    }
    const uint32_t root = uf.find(it->second);
    std::vector<char> in_wallet(n, 0);
    size_t wsize = 0;
    for (uint32_t i = 0; i < n; ++i)
        if (uf.find(i) == root) { in_wallet[i] = 1; ++wsize; }
    std::set<uint32_t> exroots;
    for (const auto& s : load_list_ordered(exchange_file)) {
        auto jt = g.ids.find(s);
        if (jt != g.ids.end()) exroots.insert(uf.find(jt->second));
    }
    const bool is_ex_wallet = exroots.count(root) > 0;
    std::vector<Sh> share(g.outs.size());
    long double in_total = 0, in_pre = 0, in_min = 0, in_ex = 0, out_total = 0, mined_direct = 0;
    size_t n_in_tx = 0, n_out_tx = 0;
    std::map<uint32_t, size_t> senders, payees;
    std::map<uint32_t, long double> sender_amt, payee_amt;
    uint32_t first = 0, last = 0;
    for (const GTx& t : g.txs) {
        Sh sh;
        std::vector<uint32_t> ins;
        if (t.coinbase) {
            if (t.height == 1) sh.p = 1;
            else sh.m = 1;
        } else {
            long double tot = 0, tp = 0, tm = 0, tx = 0;
            for (uint32_t k : t.ins) {
                const GOut& o = g.outs[k];
                if (o.value == 0) continue;
                Sh s = share[k];
                if (exroots.count(uf.find(o.owner)) && !is_ex_wallet) s = Sh{0, 0, 1};
                const long double v = static_cast<long double>(o.value);
                tot += v; tp += v * s.p; tm += v * s.m; tx += v * s.x;
                ins.push_back(o.owner);
            }
            if (tot > 0) sh = Sh{tp / tot, tm / tot, tx / tot};
        }
        bool from_wallet = false;
        for (uint32_t a : ins) if (in_wallet[a]) from_wallet = true;
        bool got_new = false;
        for (uint32_t k : t.outs) {
            const GOut& o = g.outs[k];
            if (o.value == 0) continue;
            share[k] = sh;
            const long double v = static_cast<long double>(o.value);
            if (in_wallet[o.owner] && !from_wallet) {
                got_new = true;
                if (ins.empty()) mined_direct += v;
                in_total += v; in_pre += v * sh.p; in_min += v * sh.m; in_ex += v * sh.x;
                if (!ins.empty()) { const uint32_t s = uf.find(ins[0]); ++senders[s]; sender_amt[s] += v; }
            } else if (from_wallet && !in_wallet[o.owner]) {
                const uint32_t p = uf.find(o.owner);
                ++payees[p]; payee_amt[p] += v; out_total += v;
            }
        }
        if (got_new) ++n_in_tx;
        if (from_wallet) ++n_out_tx;
        if (got_new || from_wallet) { if (!first) first = t.height; last = t.height; }
    }
    long double bal = 0;
    for (uint32_t k = 0; k < g.outs.size(); ++k)
        if (g.unspent(k) && in_wallet[g.outs[k].owner]) bal += static_cast<long double>(g.outs[k].value);
    auto pc = [&](long double x) { return in_total > 0 ? x / in_total * 100 : 0.0L; };
    std::printf("BTGS WALLET PROFILE (nabouw)\nChain tip %u. Wallet of %s\n", H, address.c_str());
    std::printf("  addresses in this wallet:      %zu%s\n", wsize, is_ex_wallet ? "   [this is a known NestEx wallet]" : "");
    std::printf("  active:                        block %u to block %u\n", first, last);
    std::printf("  received (from outside):       %s BTGS in %zu transactions\n", fmt2(in_total).c_str(), n_in_tx);
    std::printf("    mined directly:              %s BTGS\n", fmt2(mined_direct).c_str());
    std::printf("    traces to premine:           %s BTGS (%s%%)\n", fmt2(in_pre).c_str(), pct(pc(in_pre), 1).c_str());
    std::printf("    traces to mining:            %s BTGS (%s%%)\n", fmt2(in_min).c_str(), pct(pc(in_min), 1).c_str());
    std::printf("    came out of NestEx:          %s BTGS (%s%%)\n", fmt2(in_ex).c_str(), pct(pc(in_ex), 1).c_str());
    std::printf("  different sending wallets:     %zu\n", senders.size());
    std::printf("  paid out (to others):          %s BTGS in %zu transactions\n", fmt2(out_total).c_str(), n_out_tx);
    std::printf("  different receiving wallets:   %zu\n", payees.size());
    std::printf("  balance now:                   %s BTGS\n", fmt2(bal).c_str());
}

std::string minname_of(const Graph& g, Uf& uf, uint32_t root) {
    std::string best;
    for (uint32_t i = 0; i < g.names.size(); ++i)
        if (uf.find(i) == root && (best.empty() || g.names[i] < best)) best = g.names[i];
    return best;
}

// Stap 2 van het plan: de beweringen uit BTGS-Premine-Analysis-3nov.pdf narekenen.
void cmd_claims(const Chain& c, uint32_t H) {
    const Graph g = build_graph(c, H, owner_a);
    Uf uf = clusters(g);
    const size_t n = g.names.size();
    auto id = [&](const std::string& a) -> int64_t { auto it = g.ids.find(a); return it == g.ids.end() ? -1 : it->second; };
    std::vector<uint64_t> bal(n, 0);
    for (uint32_t k = 0; k < g.outs.size(); ++k) if (g.unspent(k)) bal[g.outs[k].owner] += g.outs[k].value;
    std::vector<uint64_t> cbal(n, 0);
    for (uint32_t i = 0; i < n; ++i) cbal[uf.find(i)] += bal[i];
    std::printf("hoogte %u\n", H);

    // miners (zoals miners.py: eigenaar van de eerste coinbase-output, als cluster)
    std::map<uint32_t, uint64_t> mined;
    std::map<uint32_t, size_t> nblocks;
    std::map<uint32_t, std::set<uint32_t>> cb_addrs;
    uint64_t mined_all = 0;
    for (const GTx& t : g.txs)
        if (t.coinbase && t.height > 1 && !t.outs.empty()) {
            uint64_t v = 0;
            for (uint32_t o : t.outs) v += g.outs[o].value;
            const uint32_t r = uf.find(g.outs[t.outs[0]].owner);
            mined[r] += v; ++nblocks[r]; mined_all += v;
            cb_addrs[r].insert(g.outs[t.outs[0]].owner);
        }
    std::vector<std::pair<uint64_t, uint32_t>> rank;
    for (const auto& [r, v] : mined) rank.push_back({v, r});
    std::sort(rank.rbegin(), rank.rend());
    const uint32_t M = rank[0].second;
    std::printf("\n== #1 miner: %s BTGS in %zu blokken = %.1f%% van alles wat ooit gemined is (%s BTGS); cluster %u adressen, waarvan %zu als coinbase-adres; saldo nu %s BTGS\n",
                fmt(rank[0].first).c_str(), nblocks[M], 100.0 * rank[0].first / mined_all, fmt(mined_all).c_str(), uf.sz[M],
                cb_addrs[M].size(), fmt(cbal[M]).c_str());

    // De wallet die de premine in blok 152 ontving
    const uint32_t pre = g.premine[0];
    const int64_t spend152 = g.outs[pre].spent_by;
    std::printf("\n== De premine werd uitgegeven in blok %u\n", spend152 >= 0 ? g.txs[spend152].height : 0);
    std::set<uint32_t> W;  // clusters die de premine-outputs in die transactie ontvingen
    if (spend152 >= 0)
        for (uint32_t o : g.txs[spend152].outs) {
            W.insert(uf.find(g.outs[o].owner));
            std::printf("  output %s BTGS naar %s (cluster %u adressen)\n", fmt(g.outs[o].value).c_str(), g.names[g.outs[o].owner].c_str(),
                        uf.sz[uf.find(g.outs[o].owner)]);
        }
    // stromen van #1 naar die wallet
    uint64_t toW = 0;
    std::vector<std::pair<uint32_t, uint64_t>> stromen;
    for (const GTx& t : g.txs) {
        if (t.ins.empty() || uf.find(g.outs[t.ins[0]].owner) != M) continue;
        uint64_t v = 0;
        for (uint32_t o : t.outs) if (W.count(uf.find(g.outs[o].owner))) v += g.outs[o].value;
        if (v) { toW += v; stromen.push_back({t.height, v}); }
    }
    {
        uint64_t day1 = 0, day3 = 0, week1 = 0;
        const uint32_t t2 = g.block_time[2];
        for (const auto& [h, v] : stromen) {
            const uint32_t dt = g.block_time[h] - t2;
            if (dt <= 86400) day1 += v;
            if (dt <= 3 * 86400) day3 += v;
            if (dt <= 7 * 86400) week1 += v;
        }
        std::printf("  binnen 1 dag na blok 2: %s BTGS; binnen 3 dagen: %s BTGS; binnen 7 dagen: %s BTGS\n", fmt(day1).c_str(), fmt(day3).c_str(), fmt(week1).c_str());
        if (!stromen.empty()) std::printf("  blok 2: %s; eerste stroom (blok %u): %s; laatste stroom (blok %u): %s\n", day(g.block_time[2]).c_str(),
                                          stromen.front().first, day(g.block_time[stromen.front().first]).c_str(), stromen.back().first,
                                          day(g.block_time[stromen.back().first]).c_str());
    }
    std::printf("  #1 miner naar die wallet: %s BTGS in %zu transacties", fmt(toW).c_str(), stromen.size());
    if (!stromen.empty()) {
        const time_t t0 = g.block_time[2], t1 = g.block_time[stromen.front().first];
        std::printf(", eerste in blok %u (%.1f uur na blok 2), laatste in blok %u", stromen.front().first, (t1 - t0) / 3600.0, stromen.back().first);
    }
    std::printf("\n");

    // NestEx-cluster (via het vrijgestelde adres bcg1q7njy4p...)
    const int64_t nx = id("bcg1q7njy4p624qu98lwzu8updwdsj7p78j30zj92w7");
    const uint32_t NX = nx >= 0 ? uf.find(static_cast<uint32_t>(nx)) : UINT32_MAX;
    std::printf("\n== De grootste miners en wat ze naar het NestEx-cluster (%u adressen) stuurden\n", nx >= 0 ? uf.sz[NX] : 0);
    std::map<uint32_t, uint64_t> toNX;
    for (const GTx& t : g.txs) {
        if (t.ins.empty()) continue;
        const uint32_t src = uf.find(g.outs[t.ins[0]].owner);
        for (uint32_t o : t.outs) if (uf.find(g.outs[o].owner) == NX && src != NX) toNX[src] += g.outs[o].value;
    }
    for (size_t i = 0; i < 8 && i < rank.size(); ++i)
        std::printf("  #%zu  gemined %16s BTGS  (%5zu blokken, %4u adressen)  naar NestEx %16s BTGS\n", i + 1, fmt(rank[i].first).c_str(),
                    nblocks[rank[i].second], uf.sz[rank[i].second], fmt(toNX[rank[i].second]).c_str());

    // De sweep in blok 17407 en de twee NestEx-stortingsadressen
    std::printf("\n== De twee stortingsadressen en de sweep (tx f4a68c59...)\n");
    Params P;
    const PathRes rp = follow(g, P);
    for (const char* a : {"bcg1q43lm3t8haa45qwc5f2u4g6tdunmkrkr32lfhmx", "bcg1qynzn3jrkw2tnksm25ycagl4yuwc386rnfu722h"}) {
        const int64_t ai = id(a);
        if (ai < 0) { std::printf("  %s: niet in de chain\n", a); continue; }
        uint64_t from_path = 0, received = 0;
        uint32_t first = 0, last = 0;
        for (uint32_t k = 0; k < g.outs.size(); ++k) {
            if (g.outs[k].owner != ai) continue;
            received += g.outs[k].value;
            const uint32_t h = g.txs[g.outs[k].tx].height;
            if (!first || h < first) first = h;
            last = std::max(last, h);
            if (rp.path_tx.count(g.outs[k].tx)) from_path += g.outs[k].value;
        }
        std::printf("  %s: ontvangen %s BTGS (blok %u tot %u), waarvan uit transacties van het premine-pad %s BTGS; saldo nu %s; cluster %u adressen%s\n",
                    a, fmt(received).c_str(), first, last, fmt(from_path).c_str(), fmt(bal[ai]).c_str(), uf.sz[uf.find(ai)],
                    uf.find(ai) == NX ? " (= NestEx-cluster)" : "");
    }
    for (const GTx& t : g.txs) {
        if (hex_of(t.txid.data(), 32).size() && display_hex(t.txid).rfind("f4a68c59", 0) != 0) continue;
        uint64_t in = 0, out = 0;
        std::set<std::string> ins;
        for (uint32_t k : t.ins) { in += g.outs[k].value; ins.insert(g.names[g.outs[k].owner]); }
        for (uint32_t o : t.outs) out += g.outs[o].value;
        std::printf("  tx %s in blok %u: %zu inputs van %zu adressen, %s BTGS in, %zu outputs, %s BTGS uit\n", display_hex(t.txid).c_str(), t.height,
                    t.ins.size(), ins.size(), fmt(in).c_str(), t.outs.size(), fmt(out).c_str());
        for (uint32_t o : t.outs) std::printf("    out %s %s BTGS%s\n", g.names[g.outs[o].owner].c_str(), fmt(g.outs[o].value).c_str(),
                                              uf.find(g.outs[o].owner) == NX ? " (NestEx-cluster)" : "");
    }

    // Een tak volgen vanaf een bekende output: de 500k in blok 11520 naar de multisig
    std::printf("\n== De tak van 500.000 uit blok 11520 tot het eindpunt (de grootste output volgen)\n");
    for (uint32_t k = 0; k < g.outs.size(); ++k) {
        if (g.outs[k].value != 500000ULL * kCoin || g.txs[g.outs[k].tx].height != 11520) continue;
        uint32_t key = k;
        int steps = 0;
        while (true) {
            std::printf("  blok %u: %s BTGS op %s%s\n", g.txs[g.outs[key].tx].height, fmt(g.outs[key].value).c_str(),
                        g.names[g.outs[key].owner].c_str(), g.unspent(key) ? "  [onbesteed]" : "");
            if (g.unspent(key)) break;
            const GTx& t = g.txs[static_cast<size_t>(g.outs[key].spent_by)];
            ++steps;
            uint32_t best = t.outs[0];
            for (uint32_t o : t.outs) if (g.outs[o].value > g.outs[best].value) best = o;
            for (uint32_t o : t.outs) if (o != best) std::printf("      zijtak blok %u: %s BTGS naar %s\n", t.height, fmt(g.outs[o].value).c_str(), g.names[g.outs[o].owner].c_str());
            key = best;
        }
        std::printf("  verplaatst: %d keer na het afsplitsen\n", steps);
    }

    // GYcEK: ontvangsten, uitgaven, samen uitgegeven met wat?
    std::printf("\n== GYcEKCsBURScGnegzQpVRALB3DHEm6au3D\n");
    const int64_t gy = id("GYcEKCsBURScGnegzQpVRALB3DHEm6au3D");
    if (gy >= 0) {
        for (uint32_t k = 0; k < g.outs.size(); ++k) {
            if (g.outs[k].owner != gy) continue;
            const GTx& t = g.txs[g.outs[k].tx];
            std::printf("  ontvangen blok %u: %s BTGS%s; %s\n", t.height, fmt(g.outs[k].value).c_str(),
                        rp.path_tx.count(g.outs[k].tx) ? " (transactie op het premine-pad)" : "",
                        g.unspent(k) ? "onbesteed" : ("uitgegeven in blok " + std::to_string(g.txs[static_cast<size_t>(g.outs[k].spent_by)].height)).c_str());
        }
        for (const GTx& t : g.txs) {
            bool has = false;
            for (uint32_t k : t.ins) if (g.outs[k].owner == gy) has = true;
            if (!has) continue;
            std::printf("  uitgegeven in blok %u, samen met:", t.height);
            for (uint32_t k : t.ins) if (g.outs[k].owner != gy)
                std::printf(" %s (%s BTGS%s)", g.names[g.outs[k].owner].c_str(), fmt(g.outs[k].value).c_str(), rp.path_keys.count(k) ? ", premine-pad" : "");
            std::printf("\n");
        }
    }

    // Wat moet er bewegen voor een snapshot (typen die niet automatisch overgaan), zonder het burn-adres en de multisig
    std::printf("\n== Houders van typen die eerst moeten bewegen (P2WSH, P2SH, Taproot), zonder burn-adres en bcg1qc247...\n");
    size_t hold = 0;
    uint64_t sum = 0;
    for (uint32_t i = 0; i < n; ++i) {
        if (bal[i] == 0) continue;
        const std::string& nm = g.names[i];
        if (nm == "bcg1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnmxfsvxdead" || nm == "bcg1qc247txpphd8matdk66nc0sywp9pzs5fqjpzjylu7p0hhn76stm0qft4838") continue;
        const bool p2wsh = nm.rfind("bcg1q", 0) == 0 && nm.size() == 63, tr = nm.rfind("bcg1p", 0) == 0, p2sh = nm[0] == 'A' || nm[0] == '9';
        if (p2wsh || tr || p2sh) { ++hold; sum += bal[i]; }
    }
    size_t holders = 0;
    for (uint32_t i = 0; i < n; ++i) if (bal[i] > 0) ++holders;
    std::printf("  %zu houders, %s BTGS (van %zu houders in totaal)\n", hold, fmt(sum).c_str(), holders);

    // bcg1q0tlr4p...: wat kwam er binnen en van wie
    std::printf("\n== bcg1q0tlr4pntzqj63phj067fns56p5j935208e9req: ontvangsten\n");
    const int64_t gl = id("bcg1q0tlr4pntzqj63phj067fns56p5j935208e9req");
    if (gl >= 0) {
        size_t from_miner = 0, total_rx = 0;
        uint64_t miner_sum = 0;
        for (uint32_t k = 0; k < g.outs.size(); ++k) {
            if (g.outs[k].owner != gl) continue;
            const GTx& t = g.txs[g.outs[k].tx];
            ++total_rx;
            if (t.ins.empty()) continue;
            const uint32_t src = uf.find(g.outs[t.ins[0]].owner);
            if (mined.count(src)) { ++from_miner; miner_sum += g.outs[k].value; }
            if (g.outs[k].value >= 1000ULL * kCoin)
                std::printf("  blok %u: %s BTGS van %s (%u adressen, %u inputs)\n", t.height, fmt(g.outs[k].value).c_str(), minname_of(g, uf, src).c_str(), uf.sz[src], static_cast<unsigned>(t.ins.size()));
        }
        std::printf("  ontvangsten: %zu, waarvan %zu van een wallet die ooit minede (samen %s BTGS)\n", total_rx, from_miner, fmt(miner_sum).c_str());
    }
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 4) {
        std::fprintf(stderr, "gebruik: %s <blk-bestand> <xor.dat> <onderdeel> [--height H] [adressen...]\n", argv[0]);
        return 2;
    }
    uint32_t H = 17416;
    std::string exclude_path = "inputs/vesting-exclude.txt", exempt_path = "inputs/vesting-exempt.txt";
    bool no_exchange = false;
    std::vector<std::string> positional;
    for (int i = 4; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--no-exchange") { no_exchange = true; continue; }
        if (i + 1 < argc && (a == "--height" || a == "--exclude" || a == "--exempt" || a == "--exchange-file")) {
            if (a == "--height") H = static_cast<uint32_t>(std::strtoul(argv[i + 1], nullptr, 10));
            if (a == "--exclude") exclude_path = argv[i + 1];
            if (a == "--exempt" || a == "--exchange-file") exempt_path = argv[i + 1];
            ++i;
            continue;
        }
        positional.push_back(a);
    }
    const std::vector<uint8_t> key = read_file(argv[2]);
    const Chain chain = load_chain(read_file(argv[1]), key);
    if (!chain.problemen.empty() || chain.path.size() <= H) {
        std::fprintf(stderr, "de chain is niet compleet tot hoogte %u\n", H);
        return 1;
    }
    const std::string part = argv[3];
    if (part == "types") {
        cmd_types(chain, H);
        return 0;
    }
    if (part == "premine") {
        cmd_premine(chain, H);
        return 0;
    }
    if (part == "miners") {
        cmd_miners(chain, H);
        return 0;
    }
    if (part == "taint") {
        cmd_taint(chain, H);
        return 0;
    }
    if (part == "links") {
        cmd_links(chain, H, exempt_path);
        return 0;
    }
    if (part == "exclude") {
        cmd_exclude(chain, H, exclude_path, exempt_path);
        return 0;
    }
    if (part == "claims") {
        cmd_claims(chain, H);
        return 0;
    }
    if (part == "origin" || part == "origin-detail") {
        cmd_origin(chain, H, positional, no_exchange, exempt_path, part == "origin-detail");
        return 0;
    }
    if (part == "profile" && !positional.empty()) {
        cmd_profile(chain, H, positional[0], exempt_path);
        return 0;
    }
    std::fprintf(stderr, "onbekend onderdeel: %s\n", part.c_str());
    return 2;
}
