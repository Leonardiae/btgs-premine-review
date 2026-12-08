// Eenheidstests voor btgs-check. Verwachte waarden komen uit `sha256sum`/`xxd`
// of uit bekende Bitcoin-testvectoren; zie de opmerkingen per test.
//
//   make test
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include "../src/address.hpp"
#include <fstream>

#include "../src/block.hpp"
#include "../src/muhash.hpp"
#include "../src/utxo.hpp"

using namespace btgs;

static int g_fail = 0, g_checks = 0;
#define CHECK(cond)                                                              \
    do {                                                                         \
        ++g_checks;                                                              \
        if (!(cond)) {                                                           \
            ++g_fail;                                                            \
            std::fprintf(stderr, "FOUT %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        }                                                                        \
    } while (0)

static std::vector<uint8_t> from_hex(const std::string& s) {
    std::vector<uint8_t> v;
    for (size_t i = 0; i + 1 < s.size(); i += 2) v.push_back(static_cast<uint8_t>(std::stoi(s.substr(i, 2), nullptr, 16)));
    return v;
}
static std::string to_hex(std::span<const uint8_t> d) {
    static const char* dg = "0123456789abcdef";
    std::string s;
    for (uint8_t b : d) {
        s.push_back(dg[b >> 4]);
        s.push_back(dg[b & 0xf]);
    }
    return s;
}
static std::string hx(const Hash& h) { return to_hex(std::span<const uint8_t>(h.data(), h.size())); }
static std::span<const uint8_t> sp(const std::vector<uint8_t>& v) { return {v.data(), v.size()}; }
static std::span<const uint8_t> sp(const std::string& s) { return {reinterpret_cast<const uint8_t*>(s.data()), s.size()}; }

static void test_sha256() {
    CHECK(hx(sha256(sp(std::string("")))) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(hx(sha256(sp(std::string("abc")))) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(hx(sha256(sp(std::string("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")))) ==
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    // een miljoen 'a', in stukken van 7 bytes aangeleverd (toetst de buffer)
    Sha256 s;
    const std::string chunk(7, 'a');
    size_t left = 1000000;
    while (left > 0) {
        const size_t n = left < 7 ? left : 7;
        s.update(sp(chunk.substr(0, n)));
        left -= n;
    }
    CHECK(hx(s.finish()) == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    CHECK(hx(sha256d(sp(std::string("")))) == "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456");
    CHECK(hx(sha256d(sp(std::string("abc")))) == "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358");
}

// Bitcoin-genesisheader (80 bytes): bekende hash 000000000019d668...e26f.
static const char* kBtcGenesisHeader =
    "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";

static void test_header_en_pow() {
    auto hdr = from_hex(kBtcGenesisHeader);
    CHECK(hdr.size() == 80);
    const Hash h = sha256d(sp(hdr));
    CHECK(display_hex(h) == "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f");
    CHECK(pow_ok(h, 0x1d00ffff));
    hdr[76] ^= 1;  // andere nonce
    CHECK(!pow_ok(sha256d(sp(hdr)), 0x1d00ffff));
}

static void test_compact_en_work() {
    const Compact c = decode_compact(0x1d00ffff);
    CHECK(!c.negative && !c.overflow);
    CHECK(c.target.to_hex() == "00000000ffff0000000000000000000000000000000000000000000000000000");
    // werk van moeilijkheid 1: 0x100010001 (bekend uit Bitcoin Core)
    CHECK(block_work(c.target).to_hex() == std::string(55, '0') + "100010001");
    // testvectoren uit arith_uint256-tests van Bitcoin Core
    const Compact n1 = decode_compact(0x01fedcba);
    CHECK(n1.negative && n1.target == U256::from_u64(0x7e));
    const Compact n2 = decode_compact(0x04923456);
    CHECK(n2.negative && n2.target == U256::from_u64(0x12345600));
    CHECK(decode_compact(0xff123456).overflow);
    // BTGS-moeilijkheid op de tip: bits 1908a200 geeft target 0x08a200 * 256^22
    const Compact t = decode_compact(0x1908a200);
    CHECK(t.target.to_hex() == "0000000000000008a20000000000000000000000000000000000000000000000");
}

static void test_u256() {
    U256 max = ~U256{};
    CHECK((max + U256::from_u64(1)).is_zero());
    CHECK(U256{} - U256::from_u64(1) == max);
    CHECK(U256::div(U256::from_u64(100), U256::from_u64(7)) == U256::from_u64(14));
    U256 two128;
    two128.w[2] = 1;
    U256 q = U256::div(max, two128);
    CHECK(q.w[0] == ~uint64_t{0} && q.w[1] == ~uint64_t{0} && q.w[2] == 0 && q.w[3] == 0);
    // deler met het hoogste bit gezet (carrypad in de deling)
    U256 big;
    big.w[3] = uint64_t{1} << 63;
    CHECK(U256::div(max, big) == U256::from_u64(1));
}

static void test_varint() {
    {
        auto v = from_hex("fc");
        Reader r(sp(v));
        CHECK(r.varint() == 252);
    }
    {
        auto v = from_hex("fdfd00");
        Reader r(sp(v));
        CHECK(r.varint() == 253);
    }
    {
        auto v = from_hex("fe00000100");
        Reader r(sp(v));
        CHECK(r.varint() == 65536);
    }
    {
        auto v = from_hex("ff0000000001000000");
        Reader r(sp(v));
        CHECK(r.varint() == 0x100000000ULL);
    }
    for (const char* bad : {"fdfc00", "feffff0000", "ffffffffff00000000"}) {
        auto v = from_hex(bad);
        Reader r(sp(v));
        bool threw = false;
        try { r.varint(); } catch (const ParseError&) { threw = true; }
        CHECK(threw);
    }
}

// Transactie met scriptloze input/output; txid uit `xxd -r -p | sha256sum` (twee keer).
static const char* kLegacyTx =
    "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0151ffffffff0100f2052a01000000015100000000";
static const char* kSegwitTx =
    "010000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff0151ffffffff0100f2052a0100000001510102aabb00000000";
static const char* kTxidIntern = "9a4e0c479048c8d8bec067dfaaa2d6b73b2d10848cc5a3ecbfacbfd7fdd3808a";

static void test_tx() {
    auto l = from_hex(kLegacyTx);
    Reader rl(sp(l));
    Tx t = parse_tx(rl);
    CHECK(rl.left() == 0);
    CHECK(!t.has_witness && t.is_coinbase());
    CHECK(t.vout.size() == 1 && t.vout[0].value == 5000000000ULL);
    CHECK(hx(t.txid) == kTxidIntern);

    auto s = from_hex(kSegwitTx);
    Reader rs(sp(s));
    Tx w = parse_tx(rs);
    CHECK(rs.left() == 0);
    CHECK(w.has_witness);
    CHECK(hx(w.txid) == kTxidIntern);  // txid telt de witness niet mee
}

static void test_merkle() {
    auto mk = [](uint8_t v) {
        Tx t;
        t.txid.fill(v);
        return t;
    };
    CHECK(merkle_root({mk(1)}) == mk(1).txid);
    // verwacht uit sha256sum: dubbele hash van (a||b), en van (a||b),(c||c)
    CHECK(hx(merkle_root({mk(1), mk(2)})) == "39ce20bede82c96b8908bec4a157b09c549b3db90b9b474bda9ae9b9030310b4");
    CHECK(hx(merkle_root({mk(1), mk(2), mk(3)})) == "223e023fadf1f053df26988871f893c821c28edf77d64a955e6c2a02d547bdac");
}

// Verwachte adressen: Python-referentie (stdlib), die zelf is getoetst tegen
// de BIP173/BIP350-vectoren en 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa.
static void test_adressen() {
    const auto h20 = from_hex("62e907b15cbf27d5425399ebf6f0fb50ebb88f18");
    CHECK(base58check(0, sp(h20)) == "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
    CHECK(base58check(kPubkeyPrefix, sp(h20)) == "GSruo8yL4FswkBKWHL7mt6RLFwhxBe2GVb");
    CHECK(base58check(kScriptPrefix, sp(h20)) == "A1TG3QCihNTvfF67tcng864kBsarnaPyFm");

    const auto w20 = from_hex("751e76e8199196d454941c45d1b3a323f1433bd6");
    CHECK(bech32_address("bc", 0, sp(w20)) == "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
    CHECK(bech32_address("bcg", 0, sp(w20)) == "bcg1qw508d6qejxtdg4y5r3zarvary0c5xw7kve7z7x");
    const auto w32 = from_hex("1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262");
    CHECK(bech32_address("bc", 0, sp(w32)) == "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3");
    CHECK(bech32_address("bcg", 0, sp(w32)) == "bcg1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qpyg3yd");
    const auto tr = from_hex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    CHECK(bech32_address("bc", 1, sp(tr)) == "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0");
    CHECK(bech32_address("bcg", 1, sp(tr)) == "bcg1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqm24c6n");

    // scripts naar type en adres
    auto d1 = classify(from_hex("0014751e76e8199196d454941c45d1b3a323f1433bd6"));
    CHECK(d1.type == "witness_v0_keyhash" && d1.address == "bcg1qw508d6qejxtdg4y5r3zarvary0c5xw7kve7z7x");
    auto d2 = classify(from_hex("76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac"));
    CHECK(d2.type == "pubkeyhash" && d2.address == "GSruo8yL4FswkBKWHL7mt6RLFwhxBe2GVb");
    auto d3 = classify(from_hex("a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1887"));
    CHECK(d3.type == "scripthash" && d3.address == "A1TG3QCihNTvfF67tcng864kBsarnaPyFm");
    auto d4 = classify(from_hex("0020" + to_hex(sp(w32))));
    CHECK(d4.type == "witness_v0_scripthash" && d4.address.rfind("bcg1q", 0) == 0);
    auto d5 = classify(from_hex("5120" + to_hex(sp(tr))));
    CHECK(d5.type == "witness_v1_taproot" && d5.address.rfind("bcg1p", 0) == 0);
    CHECK(classify(from_hex("6a0568656c6c6f")).type == "nonstandard");
}

static Tx coinbase_tx(uint8_t tag, std::vector<TxOut> outs) {
    Tx t;
    t.vin.resize(1);
    t.vin[0].prev_n = 0xffffffffu;
    t.txid.fill(tag);
    t.vout = std::move(outs);
    return t;
}
static TxOut out_to(uint64_t sats, const std::string& script_hex) { return TxOut{sats, from_hex(script_hex)}; }

static void test_utxo() {
    const std::string p2wpkh = "0014751e76e8199196d454941c45d1b3a323f1433bd6";
    Block g, b1, b2;
    g.txs.push_back(coinbase_tx(0xa0, {out_to(50 * kCoin, p2wpkh)}));  // genesis: nooit in de set
    b1.txs.push_back(coinbase_tx(0xa1, {out_to(2'500'000 * kCoin, p2wpkh), out_to(0, "6a24aa21a9ed")}));
    // blok 2: coinbase van 50 + 0,0001 vergoeding; één transactie geeft de 2,5M uit
    Tx spend;
    spend.txid.fill(0xa3);
    spend.vin.resize(1);
    spend.vin[0].prev_txid.fill(0xa1);
    spend.vin[0].prev_n = 0;
    spend.vout = {out_to(1'000'000 * kCoin, p2wpkh), out_to(1'499'999 * kCoin + 99'990'000, p2wpkh), out_to(0, "6a00")};
    b2.txs.push_back(coinbase_tx(0xa2, {out_to(50 * kCoin + 10'000, p2wpkh)}));
    b2.txs.push_back(spend);

    UtxoSet u;
    u.apply(g, 0);
    u.apply(b1, 1);
    CHECK(u.genesis_sats == 50 * kCoin);
    CHECK(u.coins.size() == 1 && u.total == 2'500'000 * kCoin);
    CHECK(u.unspendable_outputs == 1 && u.unspendable_sats == 0);
    u.apply(b2, 2);
    CHECK(u.coins.size() == 3);  // coinbase 2 en de twee nieuwe outputs; de 2,5M is uitgegeven
    CHECK(u.total == 2'500'000 * kCoin + 50 * kCoin);
    CHECK(u.unclaimed_sats == 0 && u.overclaims == 0 && u.negative_fees == 0);
    CHECK(u.missing_inputs == 0 && u.duplicate_outputs == 0);
    CHECK(u.bogosize() == 3 * (32 + 4 + 4 + 8 + 2 + 22));

    // fouten worden geteld, niet stil genegeerd
    Block b3;
    Tx bad;
    bad.txid.fill(0xa4);
    bad.vin.resize(1);
    bad.vin[0].prev_txid.fill(0xee);  // bestaat niet
    bad.vout = {out_to(1, p2wpkh)};
    b3.txs.push_back(coinbase_tx(0xa5, {out_to(60 * kCoin, p2wpkh)}));  // claimt te veel
    b3.txs.push_back(bad);
    u.apply(b3, 3);
    CHECK(u.missing_inputs == 1 && u.overclaims == 1 && u.negative_fees == 1);

    CHECK(subsidy(1) == 2'500'000 * kCoin);
    CHECK(subsidy(2) == 50 * kCoin && subsidy(109'999) == 50 * kCoin);
    CHECK(subsidy(110'000) == 25 * kCoin);
}

// Verwachte waarden: ChaCha20 uit `openssl enc -chacha20` (sleutel = sha256("abc"), nonce 0,
// teller 0); vermenigvuldigen en MuHash uit Python-gehele getallen (tests/mulmod-vectors.txt).
static void test_muhash() {
    Hash key{};
    {
        const auto k = from_hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        std::copy(k.begin(), k.end(), key.begin());
    }
    CHECK(to_hex(chacha20_block(key, 0)) ==
          "d770cd2bd4b01b31ac70a1bf83d6349cc229d039fabb51d30deeee9b270948a1f02690b2ab262e7738fb86695bb2b44717e3f280a8b7cf86883655819088fb1c");
    CHECK(to_hex(std::span<const uint8_t>(chacha20_block(key, 5).data() + 32, 32)) ==
          "68cf91c3de1df426d7a08f4eb0963d5aa12ad864d61146c615b0dc9124068f94");

    // vermenigvuldigen modulo 2^3072 - 1103717, tegen Python-gehele getallen
    std::ifstream f("tests/mulmod-vectors.txt");
    CHECK(f.good());
    std::string line;
    int n = 0;
    auto le = [](const std::string& be_hex) {
        auto v = from_hex(be_hex);
        std::reverse(v.begin(), v.end());
        return v;
    };
    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;
        const size_t s1 = line.find(' '), s2 = line.find(' ', s1 + 1);
        Num3072 a = Num3072::from_le_bytes(le(line.substr(0, s1)));
        const Num3072 b = Num3072::from_le_bytes(le(line.substr(s1 + 1, s2 - s1 - 1)));
        a.mul(b);
        const auto got = a.to_le_bytes();
        CHECK(std::vector<uint8_t>(got.begin(), got.end()) == le(line.substr(s2 + 1)));
        ++n;
    }
    CHECK(n == 6);

    // MuHash: lege set en drie elementen (digest, zonder omkering)
    MuHash3072 leeg;
    CHECK(hx(leeg.finalize()) == "c85525462fdcf30a2c18d6f4b92923000974355c2477f59594d2c205a1d25add");
    MuHash3072 drie;
    for (const char* e : {"a", "bb", "ccc"}) drie.insert(sp(std::string(e)));
    CHECK(hx(drie.finalize()) == "b16a8383ae3783a0ccc151f069fb207b1d3fb5da431bdf770756f70de4352016");
    // de volgorde doet er niet toe
    MuHash3072 omgekeerd;
    for (const char* e : {"ccc", "bb", "a"}) omgekeerd.insert(sp(std::string(e)));
    CHECK(hx(omgekeerd.finalize()) == hx(drie.finalize()));

    // serialisatie van een output: outpoint, (hoogte<<1)+coinbase, waarde, script
    OutPoint op;
    op.txid.fill(0x11);
    op.n = 2;
    Coin coin{5, from_hex("0014aa"), 7, true};
    CHECK(to_hex(txout_ser(op, coin)) ==
          std::string(64, '1') + "02000000" + "0f000000" + "0500000000000000" + "03" + "0014aa");
}

int main() {
    test_muhash();
    test_adressen();
    test_utxo();
    test_sha256();
    test_header_en_pow();
    test_compact_en_work();
    test_u256();
    test_varint();
    test_tx();
    test_merkle();
    if (g_fail != 0) {
        std::fprintf(stderr, "%d van %d controles mislukt\n", g_fail, g_checks);
        return 1;
    }
    std::printf("alle %d controles geslaagd\n", g_checks);
    return 0;
}
