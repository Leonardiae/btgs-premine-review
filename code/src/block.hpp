// Blokken en transacties parsen uit ruwe bytes, met txid, merkle-root en PoW-controle.
#pragma once
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "sha256.hpp"
#include "u256.hpp"

namespace btgs {

struct ParseError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

class Reader {
public:
    explicit Reader(std::span<const uint8_t> d) : d_(d) {}

    size_t pos() const { return pos_; }
    size_t left() const { return d_.size() - pos_; }
    std::span<const uint8_t> whole() const { return d_; }

    std::span<const uint8_t> take(size_t n) {
        if (n > left()) throw ParseError("te weinig bytes");
        auto s = d_.subspan(pos_, n);
        pos_ += n;
        return s;
    }
    uint8_t u8() { return take(1)[0]; }
    uint32_t u32() {
        auto s = take(4);
        return uint32_t{s[0]} | (uint32_t{s[1]} << 8) | (uint32_t{s[2]} << 16) | (uint32_t{s[3]} << 24);
    }
    uint64_t u64() {
        auto s = take(8);
        uint64_t v = 0;
        for (int i = 7; i >= 0; --i) v = (v << 8) | s[i];
        return v;
    }
    // CompactSize; niet-minimale codering is een fout, zoals in Bitcoin Core.
    uint64_t varint() {
        const uint8_t t = u8();
        if (t < 0xfd) return t;
        uint64_t v = 0;
        if (t == 0xfd) {
            auto s = take(2);
            v = uint64_t{s[0]} | (uint64_t{s[1]} << 8);
            if (v < 0xfd) throw ParseError("niet-minimale varint");
        } else if (t == 0xfe) {
            v = u32();
            if (v < 0x10000) throw ParseError("niet-minimale varint");
        } else {
            v = u64();
            if (v < 0x100000000ULL) throw ParseError("niet-minimale varint");
        }
        return v;
    }
    // Een aantal dat niet groter kan zijn dan wat er nog aan bytes is.
    size_t count() {
        const uint64_t n = varint();
        if (n > left()) throw ParseError("aantal groter dan de resterende bytes");
        return static_cast<size_t>(n);
    }

private:
    std::span<const uint8_t> d_;
    size_t pos_ = 0;
};

struct TxIn {
    Hash prev_txid{};
    uint32_t prev_n = 0;
    uint32_t sequence = 0;
};

struct TxOut {
    uint64_t value = 0;  // in satoshi
    std::vector<uint8_t> script;
};

struct Tx {
    int32_t version = 0;
    Hash txid{};
    bool has_witness = false;
    std::vector<TxIn> vin;
    std::vector<TxOut> vout;
    std::vector<std::vector<std::vector<uint8_t>>> witness;  // per input de stack-items; leeg zonder witness
    uint32_t locktime = 0;

    bool is_coinbase() const {
        if (vin.size() != 1 || vin[0].prev_n != 0xffffffffu) return false;
        for (uint8_t b : vin[0].prev_txid)
            if (b != 0) return false;
        return true;
    }
};

struct Header {
    int32_t version = 0;
    Hash prev{};
    Hash merkle{};
    uint32_t time = 0;
    uint32_t bits = 0;
    uint32_t nonce = 0;
};

struct Block {
    Header h;
    Hash hash{};
    std::vector<Tx> txs;
};

inline Tx parse_tx(Reader& r) {
    Tx tx;
    const auto all = r.whole();
    const size_t start = r.pos();
    tx.version = static_cast<int32_t>(r.u32());

    size_t s0 = r.pos();
    size_t nin = r.count();
    if (nin == 0) {  // segwit: marker 0x00, vlag 0x01
        if (r.u8() != 1) throw ParseError("ongeldige segwit-vlag");
        tx.has_witness = true;
        s0 = r.pos();
        nin = r.count();
        if (nin == 0) throw ParseError("segwit-transactie zonder inputs");
    }
    tx.vin.resize(nin);
    for (auto& in : tx.vin) {
        auto h = r.take(32);
        std::copy(h.begin(), h.end(), in.prev_txid.begin());
        in.prev_n = r.u32();
        r.take(r.count());  // scriptSig, niet bewaard
        in.sequence = r.u32();
    }
    const size_t nout = r.count();
    tx.vout.resize(nout);
    for (auto& out : tx.vout) {
        out.value = r.u64();
        auto s = r.take(r.count());
        out.script.assign(s.begin(), s.end());
    }
    const size_t s1 = r.pos();
    if (tx.has_witness) {
        tx.witness.resize(nin);
        for (size_t i = 0; i < nin; ++i) {
            const size_t items = r.count();
            tx.witness[i].reserve(items);
            for (size_t k = 0; k < items; ++k) {
                auto it = r.take(r.count());
                tx.witness[i].emplace_back(it.begin(), it.end());
            }
        }
    }
    const size_t lt = r.pos();
    tx.locktime = r.u32();

    // txid = SHA256d van de serialisatie zonder marker, vlag en witness.
    std::vector<uint8_t> ser;
    ser.reserve(8 + (s1 - s0));
    ser.insert(ser.end(), all.begin() + static_cast<std::ptrdiff_t>(start),
               all.begin() + static_cast<std::ptrdiff_t>(start + 4));
    ser.insert(ser.end(), all.begin() + static_cast<std::ptrdiff_t>(s0),
               all.begin() + static_cast<std::ptrdiff_t>(s1));
    ser.insert(ser.end(), all.begin() + static_cast<std::ptrdiff_t>(lt),
               all.begin() + static_cast<std::ptrdiff_t>(lt + 4));
    tx.txid = sha256d(ser);
    return tx;
}

// `data` is precies één blok (zonder magic en lengte).
inline Block parse_block(std::span<const uint8_t> data) {
    Block b;
    Reader r(data);
    b.h.version = static_cast<int32_t>(r.u32());
    auto p = r.take(32);
    std::copy(p.begin(), p.end(), b.h.prev.begin());
    auto m = r.take(32);
    std::copy(m.begin(), m.end(), b.h.merkle.begin());
    b.h.time = r.u32();
    b.h.bits = r.u32();
    b.h.nonce = r.u32();
    b.hash = sha256d(data.subspan(0, 80));
    const size_t ntx = r.count();
    b.txs.reserve(ntx);
    for (size_t i = 0; i < ntx; ++i) b.txs.push_back(parse_tx(r));
    if (r.left() != 0) throw ParseError("bytes na de laatste transactie");
    return b;
}

inline Hash merkle_root(const std::vector<Tx>& txs) {
    if (txs.empty()) return Hash{};
    std::vector<Hash> level;
    level.reserve(txs.size());
    for (const auto& t : txs) level.push_back(t.txid);
    while (level.size() > 1) {
        if (level.size() % 2 == 1) level.push_back(level.back());
        std::vector<Hash> next;
        next.reserve(level.size() / 2);
        for (size_t i = 0; i < level.size(); i += 2) {
            std::array<uint8_t, 64> pair{};
            std::copy(level[i].begin(), level[i].end(), pair.begin());
            std::copy(level[i + 1].begin(), level[i + 1].end(), pair.begin() + 32);
            next.push_back(sha256d(pair));
        }
        level = std::move(next);
    }
    return level[0];
}

// Hash als getal tegenover target(bits): geldig als target klopt en hash <= target.
inline bool pow_ok(const Hash& hash, uint32_t bits) {
    const Compact c = decode_compact(bits);
    if (c.negative || c.overflow || c.target.is_zero()) return false;
    return U256::from_le_bytes(hash.data()) <= c.target;
}

// Hash zoals hij getoond wordt (bytes omgekeerd).
inline std::string display_hex(const Hash& h) {
    static const char* digits = "0123456789abcdef";
    std::string s;
    for (int i = 31; i >= 0; --i) {
        s.push_back(digits[h[i] >> 4]);
        s.push_back(digits[h[i] & 0xf]);
    }
    return s;
}

}  // namespace btgs
