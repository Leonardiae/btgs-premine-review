# Checking code

The code I wrote for this review: C++20, standard library only, no third-party libraries. An AI assistant (Claude, by Anthropic) helped write it. The comments and most output labels are in Dutch.

## What is here

- **`btgs-check`** (`src/main.cpp`) reads the raw block file of a node and checks the chain on its own:
  - block hashes, merkle roots, proof of work and chain work;
  - the UTXO set at a height (default 17416), its `muhash` and the balance per address.
- **`btgs-analyse`** (`src/analyse.cpp`) rebuilds the analyses of the community scripts and of the two new scripts in the pack. The parts:
  - `premine`: the premine follow;
  - `miners`: the miners;
  - `links`: the link check;
  - `taint`: the premine label and the proportional premine share;
  - `exclude`: the vesting model;
  - `claims`: claims in the PDF;
  - `origin`: `btgs_address_origin.py`;
  - `profile`: `btgs_wallet_profile.py`;
  - `types`: the table by address type.
- **`los/`** has small one-off programs behind specific numbers in the review:
  - `aandelen.cpp`: premine shares per address;
  - `multisig.cpp`: the signers of the multisig spends (ECDSA, BIP143 and BIP32 derivation);
  - `whitelist.cpp`: the exchange rule with extra exchange wallets (the numbers for the possible KlingEx wallet in part 3);
  - `stortingsadressen.cpp`: the two "deposit addresses" in part 2.

## What you need

- A g++ with C++20 (I used g++ 15.2.0) and GNU make.
- Your own synced BTGS node. Copy `blocks/blk00000.dat` and `blocks/xor.dat` from its data directory into `data/` at the root of this repository. The whole chain up to 17416 is in `blk00000.dat`; a copy taken at a later height works too, because the code counts up to the height you give.
- For `exclude`, `origin` and `profile`: copy `vesting-exclude.txt` and `vesting-exempt.txt` from the reviewer pack into `code/inputs/`. Their sha256 sums are in `CHECKSUMS.md`.

## Running it

Run these from `code/`:

```
make test
make verify
make verify-analyse
```

- `make test` builds and runs the unit tests with the address and undefined-behaviour sanitizers.
- `make verify` runs `btgs-check` at block 17416. It compares the output with `verwacht-17416.txt`, the values the node itself returned (`results/17416/node/`). It also compares the balance per address with `results/17416/btgs-balances.csv` from the community scripts.
- `make verify-analyse` runs `btgs-analyse` and checks that its output contains the numbers of the community scripts (`verwacht-analyse.txt`).

### The two new scripts

The two new scripts have no `--height`, so they count up to the chain tip. To compare them with `btgs-analyse`, run both at the same tip:

1. Run `btgs_address_origin.py` twice with the addresses in `verify-pack.sh` (variable `A`): once as is, into `origin-v2.txt`, and once with `--no-exchange`, into `origin-v1.txt`.
2. Run `btgs_wallet_profile.py` for the three addresses in `verify-pack.sh` into `profile-wlqztf.txt`, `profile-7njy4p.txt` and `profile-4n7ehe.txt`.
3. Copy the block file at that same tip into `data/`.
4. Run `make verify-pack TIP=<tip> PACK=<directory with those files>`.

### The earlier exclusion list

The number for the list from before 17 October (part 2, "Grouping by wallet") uses a copy of `vesting-exclude.txt` with the two addresses that its comments say were removed on 17 October. Pass that copy with `--exclude`:

```
./btgs-analyse ../data/blk00000.dat ../data/xor.dat exclude --exclude <copy>
```

### The programs in `los/`

Each file starts with its build and run command. The comments mention `../data/17707/` and `../data/17721/`: those are copies of the block file taken at those heights. Any copy that contains the blocks up to the height you pass will do.
