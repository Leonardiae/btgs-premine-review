# Review of the BTGS reviewer pack of 3 November 2026

## About this review

**What this is about.** BTGS is a small community-run chain. Block 1 created a premine of 2,500,000 BTGS, which the pack attributes to the former developer. The community plans a snapshot to a new chain and votes on which coins carry over. The snapshot rules are up to that vote.

**Why I did it.** GreenMiner, whom I know from another crypto project, sent me the reviewer pack of 3 November and asked me to check the numbers and the method.

**My interest.**
- I hold BTGS. With the exchange rule of the pack (part 3), my coins count as clean; without it, they carry a premine share. So I have a direct interest in that rule.
- I am not paid for this review, and I have no role in the BTGS team, NestEx or KlingEx.

**What I reviewed.**
- **The pack.** The reviewer pack of 3 November: the analysis PDF, the reviewer guide, two new scripts, the lists `vesting-exclude.txt` and `vesting-exempt.txt`, and `SHA256SUMS-17416.txt`. The zip I received has sha256 `4ad3c97b6c82119a47465d4b11ad4e300cdcf2ca03b6de4c4050fbe66a83119a`.
- **The check scripts.** The public check scripts at commit `6834b83`.
- **Heights.**
  - My own counts are at block 17416, the height the pack uses for its checksums. That is not the current height of the chain, and the final snapshot height may differ.
  - The PDF counts at block 17278.
- **Out of scope.** Other versions of the pack, earlier or later.
- **When.** I did the work between 30 November and 8 December 2026.

**Names.** Wallet names (the former developer, NestEx, KlingEx, gallium) follow the pack. The chain shows addresses and keys, not owners.

**Limits.**
- This is not financial or investment advice.
- It is not a security audit of the node software.
- It comes without any guarantee.

---

## Part 1: reproduction and independent checks

**The question.** Run the public check scripts on your own BTGS node at block 17416, and compare the result with `SHA256SUMS-17416.txt`.

**The answer: MATCH.**
- I ran `run_all.sh` (commit `6834b83`) at block 17416 on my own node.
- My `SHA256SUMS.txt` is byte-identical to `SHA256SUMS-17416.txt` in the pack (sha256 `bda2443350de20a9abafbedaf6acbda5cc6efb39c40b38cfd6b31daf0ab9f07d`).

A MATCH only shows that the same scripts give the same output on my node. It does not show that the scripts count correctly, and it is not an endorsement of the method. That is why I also checked the numbers independently.

### How I checked

- **My node.** A BTGS node (community release v30.2.4), fully synced, with all signatures verified (`assumevalid=0`) and with the `coinstatsindex`.
- **My own code.** Next to the community scripts, I used code written for this review: C++ with only the standard library and no third-party libraries. It reads the raw block file and rebuilds everything from scratch. For multisig spends it also checks the signatures itself (ECDSA, BIP143).
- **Help.** An AI assistant (Claude, by Anthropic) helped me read the scripts, write and run the checking code, and draft this text. I reviewed the results and the text; the conclusions are mine.
- **Not built from source.** The node runs the community binary. I read its source diff against Bitcoin Core v30.2 but did not build it myself, so this review says nothing about the safety of the binary.

### What the independent checks show

- **The chain.** For every block up to 17416, I checked these independently:
  - block hashes;
  - merkle roots;
  - proof of work and chain work;
  - number of transactions.

  All are identical to the node.
- **The supply.** It is 3,370,750 BTGS at block 17416, exactly 2,500,000 + 50 × 17,415. No block claimed too much or too little, and no value went into OP_RETURN outputs.
- **The UTXO set.** There are 14,955 unspent outputs. The node's `muhash` matches mine bit for bit, so the two UTXO sets are the same.
- **The balances.** All 863 rows of `btgs-balances.csv` (address, type, balance, number of outputs) are identical to my calculation.
- **The analyses.** I rebuilt these in my own code, and their main numbers match mine:
  - the premine follow;
  - the miners;
  - the link check;
  - the vesting model;
  - the premine label;
  - the two new scripts (address origin and wallet profile). These have no `--height` and count up to the chain tip, so I ran them and my rebuild at the same tip, block 17721.

### Running the scripts

- **The guide's command does not work as written.** `./run_all.sh --height 17416` fails for two reasons:
  - the script takes positional arguments (`run_all.sh`, lines 4–8), so `--height` is taken as the height;
  - it is stored in git without the executable bit (mode `100644`), so `./run_all.sh` gives "Permission denied" on a fresh clone.

  What works: `bash run_all.sh 17416 <datadir> <rpcport>`.
- **The two new scripts** (`btgs_address_origin.py`, `btgs_wallet_profile.py`):
  - they log in to the node with its RPC cookie (or `rpcuser` and `rpcpassword`), read only from the node on 127.0.0.1 and write only to the current directory;
  - I ran them in a sandbox that allowed network traffic only to 127.0.0.1.

  Their output depends on when they are run:
  - they have no `--height` and always count up to the chain tip (`btgs_address_origin.py:85`, `btgs_wallet_profile.py:25`);
  - the list of biggest senders breaks ties through Python's set order (`btgs_address_origin.py:151`). On the same data, two different values of `PYTHONHASHSEED` give 18 different lines; the totals do not change.

---

## Part 2: the exclusion list and the analysis PDF

**The question.** Do the excluded wallets really belong to the former developer, and is anything missing or wrong?

### Do the excluded wallets belong to the former developer?

The chain shows flows and keys, not people. This is what it shows for the four addresses in `vesting-exclude.txt`:

| Address | Balance (BTGS) | What the chain shows | Frozen by consensus |
|---|---|---|---|
| `bcg1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqnmxfsvxdead` | 1,000,000 | endpoint of the premine path (block 9598). The witness program is 29 zero bytes plus `13d993`, so it is practically unspendable | yes, from block 13874 |
| `bcg1qc247txpphd8matdk66nc0sywp9pzs5fqjpzjylu7p0hhn76stm0qft4838` | 424,010 | the remainder of four spends from a 2-of-3 multisig (see below); not moved since block 15550 | no |
| `GYcEKCsBURScGnegzQpVRALB3DHEm6au3D` | 269,222 | received the end of a premine branch in block 13787 and spent premine coins in the same block, so its key signed | yes, from block 13874 |
| `GS4ruzv2WEUKGpRQFirYoBBarKoei25CDF` | 52,599 | endpoint of the branch from block 5123. 17,000 of that branch was on a NestEx address from block 10100; this address received its coins in block 13112, in a transaction whose inputs all belong to the NestEx wallet (part 3) | no |

- **Single-address wallets.** All four are wallets of one address, so the list pulls in no other addresses.
- **One person?** That the four belong to one person follows from the premine path, not from a shared key.
- **The freeze.** The freeze is in `src/consensus/tx_verify.cpp` and covers two scripts: the burn address and `GYcEKCsBURScGnegzQpVRALB3DHEm6au3D`.

**The multisig.** The 424,010 BTGS on `bcg1qc247txpphd8matdk66nc0sywp9pzs5fqjpzjylu7p0hhn76stm0qft4838` is the remainder of the 500,000 piece from block 11520. That piece was spent four times. Each time, one amount was paid and the rest went to a new P2WSH address:

| Block | Payment | To |
|---|---|---|
| 13955 | 2,000 | `GR31LCKbeAdKANRXGhGAGqubfRfoSWWyfB` |
| 15228 | 990 | `GR31LCKbeAdKANRXGhGAGqubfRfoSWWyfB` |
| 15300 | 2,000 | `bcg1qa46w05tgrd86f3qqxv2malhrpuss759e4mwt9u` |
| 15550 | 71,000 | `bcg1q0tlr4pntzqj63phj067fns56p5j935208e9req` |

- **The spends.** Every spend has one input, keys in sorted order, and valid signatures from two of its three keys. Over the four spends there are twelve different keys.
- **One HD multisig.** That pattern fits one HD multisig, in which every new address gets new child keys from the same three master keys.
- **What the chain cannot show.** Which master keys signed cannot be read from the chain; checking that requires the wallet descriptor.
- **The PDF and the multisig.** The PDF says that Sicario co-signed the 71,000 payment. The chain shows that two of three keys signed each spend, not whose keys they are.

**Flows as evidence.** The link check (`btgs_link_check.py`) reports that the top miner sent 1,330.84 BTGS directly to "the top feeder", the wallet that fed the most coins into the premine path. That wallet is the NestEx wallet. A flow to it says little on its own:
- of the 89 other wallets that ever mined a block, 25 (28.1%) sent coins directly to the NestEx wallet;
- of the 1,592 other wallets that ever spent coins, 66.1% have a path of at most two hops to it.

### Is anything missing?

**Two rules in one pack.**
- The PDF suggests a rule about coins: "exclude only unspent coins that came directly off the premine path, with an option for any real owner to prove ownership before the snapshot".
- The PDF also mentions a proposal under discussion that would exclude only coins the former developer still controls. `vesting-exclude.txt` is based on that proposal, a rule about a person: "exclude only what the former developer still controls".

The two give different lists. The premine follow (`btgs_peel_follow.py`, branch threshold 50,000) ends at 7 endpoints. Three of them are not on the list:
- `bcg1q4n7ehe4r9dtuvjurz7q6mh5xtcplj8ysy4scaa` (balance 356,598 BTGS). The PDF names its owner as Sicario (personal wallet).
- `bcg1q0tlr4pntzqj63phj067fns56p5j935208e9req` (balance 78,613 BTGS). The PDF says it was taken off the list on 15 October. It also says that Sicario, who co-signed the 71,000 BTGS payment, confirms the address belongs to gallium as compensation for a paid exchange listing.
- `bcg1q9hzm2pwh72evlzenx2ka8l7804gcxrxc0ge09c` (balance 410,374 BTGS), the NestEx hot wallet in `vesting-exempt.txt` (part 3).

The first two are off the list because of statements that the chain cannot check.

**The premine share per address.** `btgs_address_origin.py` gives every output the premine share of the inputs of its transaction; this is the proportional method. It loses nothing: the shares in all unspent outputs add up to exactly 2,500,000. It is one model: other rules, such as first in, first out, give other shares. With it, the list does not follow the share:

| Address | Balance (BTGS) | Premine share, without the exchange rule (part 3) | On the list |
|---|---|---|---|
| `GS4ruzv2WEUKGpRQFirYoBBarKoei25CDF` | 52,599 | 60.4% | yes |
| `GTLSQUNbJfakrsNYY4qHYv43QqJmMo7dDY` | 41,765 | 96.8% | no |
| `bcg1qlvkc9qmaererfcamawcw3lgpdemkyww2rpq2l5` | 22,792 | 89.9% | no |
| `bcg1q49dxccuasd35gpsc7e23wx08ffa2g0eyqng0xc` | 4,900 | 96.8% | no |
| `bcg1q0tlr4pntzqj63phj067fns56p5j935208e9req` | 78,613 | 88.3% | no |
| `bcg1q4n7ehe4r9dtuvjurz7q6mh5xtcplj8ysy4scaa` | 356,598 | 75.05% | no |

- `GTLSQUNbJfakrsNYY4qHYv43QqJmMo7dDY` received 21,000 and 5,000 straight from the premine path (blocks 9189 and 9250).
- `bcg1qlvkc9qmaererfcamawcw3lgpdemkyww2rpq2l5` received its coins three transactions after a peel of 44,118 BTGS in block 9846.

The PDF keeps such peeled-off coins in ("all coins peeled off to buyers"). Whether they were bought cannot be checked on the chain. Part 3 covers the wallet that the guide calls a possible KlingEx wallet.

**The branch threshold of 50,000** (`btgs_peel_follow.py:42`, `--branch-min`) decides which addresses become endpoints. An address can be an endpoint of more than one branch:

| Branch threshold | Endpoints | Different addresses |
|---|---|---|
| 10,000 | 20 | 15 |
| 25,000 | 11 | 10 |
| 50,000 | 7 | 7 |
| 100,000 | 6 | 6 (the 71,000 branch to `bcg1q0tlr4pntzqj63phj067fns56p5j935208e9req` drops out) |
| 250,000 | 3 | 3 |

- The big branches (the multisig, the 200,000 and `GYcEKCsBURScGnegzQpVRALB3DHEm6au3D`) are found anywhere between 25,000 and 100,000.
- The other assumption, "the largest output is the change" (`btgs_peel_follow.py:100`), is not contradicted by the chain, but not independently confirmed either. In 119 of the 120 steps, the largest output goes to an address that is not one of the transaction's inputs, so address reuse cannot confirm it.

**Grouping by wallet.** The list files work per wallet: "One address excludes its whole wallet (addresses spent together)".
- The list of 3 November is not affected.
- An earlier version of the list would have been. Before 17 October it contained two NestEx deposit addresses. At 17416, that list would have pulled in 64,433 BTGS of the NestEx wallet and overridden its exemption.

### Where the PDF differs from the chain or from the list

The first point is about the headline number. The others are about wording: a number that counts something other than what its text suggests, or an explanation that the chain does not support. None of them changes what the list excludes.

- **The headline.** The headline of ~1.10M BTGS is the sum of the four addresses in the PDF's table. It includes `bcg1q4n7ehe4r9dtuvjurz7q6mh5xtcplj8ysy4scaa` (356,598 BTGS), which is not in `vesting-exclude.txt`. With the list as published, it is 745,831 BTGS plus the 1M burn.
- **The 201 addresses of the top miner.** The number is right: the top miner's wallet has 201 addresses, linked because they were spent together. The explanation in the PDF, a new address for every block, does not fit the chain: all 5,401 coinbases pay to one address, `GVxY9rz6vXVpeKfChwRtqZAW7C2RxfHuou`, and the other 200 addresses received no block reward. So the 201 counts the addresses of the wallet, not mining addresses.
- **"Moved only once".** The PDF says the 424,010 BTGS multisig moved only once. The address `bcg1qc247txpphd8matdk66nc0sywp9pzs5fqjpzjylu7p0hhn76stm0qft4838` has not moved since it received the 424,010 in block 15550. The 500,000 piece it came from moved four times before that (see the table above). The PDF does not say which of the two it means.
- **"400 blocks".** The PDF says `GYcEKCsBURScGnegzQpVRALB3DHEm6au3D` was frozen 400 blocks after it received its coins. It received them in block 13787 and was frozen at 13874, 87 blocks later. The 400 blocks are counted from 13472, where its branch split off from the premine path.
- **"69 pool payouts".** The PDF does not say how it counts pool payouts to `bcg1q0tlr4pntzqj63phj067fns56p5j935208e9req`, and I could not reproduce the 69. I count 105 receipts, 97 of them from wallets that ever mined a block; that does fit pool payouts.
- **Dates.** `vesting-exclude.txt` says the two NestEx deposit addresses were removed on 17 October; the PDF says 19 October.
- **The two "deposit addresses".** The PDF calls these addresses NestEx deposit addresses:
  - `bcg1q43lm3t8haa45qwc5f2u4g6tdunmkrkr32lfhmx` (216,848 BTGS);
  - `bcg1qynzn3jrkw2tnksm25ycagl4yuwc386rnfu722h` (39,793 BTGS).

  It says the 256,641 premine-path BTGS on them "were deposited on NestEx, most likely by the old developer to sell". On the chain, each address received exactly one output, and both outputs came from transactions of the NestEx wallet itself:
  - `bcg1qynzn3jrkw2tnksm25ycagl4yuwc386rnfu722h` received 39,792.89 in block 10051 (1 June), in a NestEx transaction that also paid 14,265.22 to `bcg1q4n7ehe4r9dtuvjurz7q6mh5xtcplj8ysy4scaa`;
  - `bcg1q43lm3t8haa45qwc5f2u4g6tdunmkrkr32lfhmx` received 216,847.55 in block 15491 (2 September), at the end of a chain of NestEx transactions that starts with the 249,939.43 that stayed in the NestEx wallet in block 13526 (via block 13796).

  The premine-path coins had entered the NestEx wallet earlier, on `bcg1qzu3slv3j4x9quccakm0k09m2ewpqlyrmaw766w`: 50,000 in block 9666 and 400,000 in block 13472. The amounts in the PDF are right, but the premine path paid NestEx at that address, not at these two.
- **The label "holds premine coins".** In the top 25, the label means "reachable within 50 transaction hops from the premine" (`btgs_snapshot_analysis.py:149-163`, `:206`), not that the address holds premine.
  - Three labelled addresses have a premine share below 15%:
    - `bcg1q7njy4p624qu98lwzu8updwdsj7p78j30zj92w7` (13.3%), the NestEx wallet itself;
    - `bcg1qgms5rza7fhwe3jtga4pjzf29wua3vchfqezqft` (4.8%);
    - `bcg1q5qlktshze57s4q2s8hw7l6w3pyap9zm37ltgrk` (1.5%).
  - The 2.00M BTGS behind the label is the value of all reachable outputs, not an amount of premine. Without the 50-hop limit it becomes 3.02M, more than the premine itself.
- **"There was no exchange or market at that time, so this was not a sale".** The PDF says this about the 90,066 BTGS that the top miner sent to the premine wallet. Whether something was a sale cannot be checked on the chain: an OTC deal or a payment looks the same there.

  What the chain does show:
  - The NestEx wallet received its first coins in block 7378 (24 April): 10,000 BTGS from the premine path.
  - Of the 90,066 BTGS, 89,976 BTGS (121 of 123 transactions) went to the premine wallet before that.
  - The other 89.94 BTGS followed in two transactions, the last in block 9359 (6 May).

### Numbers in the PDF that match the chain

The PDF counts at block 17278, so I checked its numbers at that height. Events it describes after that block, such as the sweep in block 17407, I checked at 17416.

- **The supply and the holders.** The supply at 17278, the 815 holders and the table by address type match.
- **The top miner.** These match:
  - 270,050 BTGS mined (31%);
  - 93.2% of blocks 2–5400;
  - the 90,066 BTGS sent to the premine wallet, the first in block 428;
  - about 100 BTGS left.
- **The burn.** 999,999 BTGS went to the burn address in block 9598.
- **NestEx.** These flows match. They go to the wallet of the addresses in `vesting-exempt.txt` (the addresses spent together with them):
  - the 98,499 and 41,142 BTGS that two other mining wallets sent to it;
  - the 400,000 BTGS from the premine path in block 13472;
  - the 256,641 BTGS on the two deposit addresses, swept in block 17407.

  That this wallet belongs to NestEx cannot be seen on the chain; it rests on the pack.
- **Two amounts on `bcg1q4n7ehe4r9dtuvjurz7q6mh5xtcplj8ysy4scaa`.** These match:
  - the 200,000 BTGS output;
  - the payment of 39,899 BTGS to that address.

---

## Part 3: the known weak spots

**The question.** Judge the known weak spots listed in the guide: the exchange rule, the 200k and the possible KlingEx wallet.

### The exchange rule

**What the rule does.** `btgs_address_origin.py` has two modes: without the exchange rule (v1, `--no-exchange`) and with it (v2, the default; lines 9–14 and 131). In v2:
- whenever an exchange address spends an output, that output counts as 100% "exchange", not premine, whatever share it arrived with;
- until then, an output on an exchange address keeps the share it arrived with. A deposit therefore keeps its premine share until the exchange moves it. That also holds when the exchange only moves it internally, for example in a sweep from a deposit address to the hot wallet.

**Which addresses count as exchange.**
- The exchange addresses are the three in `vesting-exempt.txt`, plus every address ever spent together with them: 230 addresses at 17416.
- `vesting-exempt.txt` lists them as confirmed by NestEx. That they belong to NestEx rests on the pack.

**The effect over the whole chain.**
- At 17416, v2 turns 829,672 BTGS of premine share into "exchange": a third of the premine.
- The script has no `--height`. I ran it at block 17721, where my rebuild gives the script's own number (830,708).

**Where that share comes from.** Much of the premine path went to the NestEx wallet:
- The premine follow records 16 payments to NestEx addresses, 283,450 BTGS in total, between block 7378 (24 April) and block 13572 (13 July).
- Twice, the followed coins themselves stayed on a NestEx address:
  - 17,000 in block 10100, on the branch that ends at `GS4ruzv2WEUKGpRQFirYoBBarKoei25CDF`;
  - 400,000 in block 13472, the 200k below.

In v2, the premine share of these coins ends when NestEx spends them.

**The effect on the listed addresses.** The table shows the addresses on the exclusion list, plus `bcg1q4n7ehe4r9dtuvjurz7q6mh5xtcplj8ysy4scaa`, which is in the PDF's headline but not on the list. For three of them, the rule changes the share:

| Address | Premine share without the rule | with the rule (v2) |
|---|---|---|
| `bcg1qc247txpphd8matdk66nc0sywp9pzs5fqjpzjylu7p0hhn76stm0qft4838` | 96.8% | 96.8% |
| `GYcEKCsBURScGnegzQpVRALB3DHEm6au3D` (frozen) | 85.3% | 30.9% |
| `GS4ruzv2WEUKGpRQFirYoBBarKoei25CDF` | 60.4% | 0.0% |
| `bcg1q4n7ehe4r9dtuvjurz7q6mh5xtcplj8ysy4scaa` (not on the list) | 75.05% | 11.4% |

**Why the rule changes these three.** Their coins passed through the NestEx wallet in July:
- `GS4ruzv2WEUKGpRQFirYoBBarKoei25CDF` received its coins in block 13112 (4 July), in a NestEx transaction.
- The 400,000 that the premine path sent to NestEx in block 13472 was followed by the NestEx payout of 399,875.36 in block 13526 (see the 200k below). That payout ends partly on `GYcEKCsBURScGnegzQpVRALB3DHEm6au3D` and partly on `bcg1q4n7ehe4r9dtuvjurz7q6mh5xtcplj8ysy4scaa`.

Both NestEx transactions (blocks 13112 and 13526) spent coins of `bcg1q7njy4p624qu98lwzu8updwdsj7p78j30zj92w7` itself. `vesting-exempt.txt` lists that address as confirmed by NestEx.

**When NestEx was active.** The chain shows deposits and payouts, not trades.
- The NestEx wallet received its first coins in block 7378 (24 April): 10,000 BTGS from the premine path.
- Before 7 August it received 1,170 deposits from 317 different wallets and made 52 payouts, in every month from April on.
- An announcement of 7 August in the official BTGS announcement channel says that trading is "live again" on NestEx.

The pack does not say when trading first started or when it stopped. So whether the July flows were trades cannot be told from the chain or the pack.

**The premine follow tracks the same coins differently.** `btgs_peel_follow.py` follows the premine path through these NestEx transactions. The two scripts therefore count the same coins differently.

**The exempt list names fixed addresses.** `vesting-exempt.txt` adds a new NestEx address "when they send the txid". The wallet rule only picks up such an address once it is spent together with an exempt one.

### The 200k

| Block | Date | What happens |
|---|---|---|
| 13472 | 9 July | the premine path sends 400,000 to `bcg1qzu3slv3j4x9quccakm0k09m2ewpqlyrmaw766w` (NestEx wallet) |
| 13526 | 11 July | a NestEx transaction with 320 inputs from 43 addresses pays 399,875.36 to `bcg1q2l62wfrxajmlnzxxk74pmafqftvj898vtn83cn`; the other 249,939.43 stays in the NestEx wallet, on `bcg1qxvwej0hqfdqty7vrcn0j6e8jzum3pynt35065a` |
| 13572 | 13 July | those 399,875.36, together with 3 BTGS from another input, go on: 379,878.36 to `GdxxPEkrGvHUHfHf5ttn2j7wctNJ3D9WuE` and 20,000 to `GNoFgBcqiuABmLxcEAAuDCLVFogLna9xm9` |
| 13624 | 17 July | 200,000 to `bcg1q4n7ehe4r9dtuvjurz7q6mh5xtcplj8ysy4scaa` (unspent) and 179,878.36 to `bcg1qlfkz98mkvvn7hcvsm55qg7gv9xwl7rkt8dvanl` |
| 13787 | 31 July | those 179,878.36 go on to `GYcEKCsBURScGnegzQpVRALB3DHEm6au3D`, which is frozen from block 13874 (6 August) |

- **A payout of almost the same amount.** The payout (399,875.36) is almost exactly the deposit (400,000) and came 54 blocks later. That fits the pack's own reading: the PDF calls the 200,000 "one unspent output from the former developer", and the guide speaks of "the 200k the old dev sent to a team member". The chain itself does not show whether the deposit and the payout are linked, or who asked for the payout.
- **Where it went.** Of that payout, 200,000 is on `bcg1q4n7ehe4r9dtuvjurz7q6mh5xtcplj8ysy4scaa`, and 179,878.36 went to the address that is frozen by consensus.
- **The output itself.** It is `16a7ac244ea4b664f0a76890fd2fb524a17f43ac51d6d880d3c48f600d389371:1`, 200,000 BTGS, unspent at 17416. Its premine share is 79.9% without the exchange rule and 0% with it.
- **"Not claimed".** The PDF says "not claimed by the owner"; the guide says "publicly disclosed, not claimed". Neither says who said this or what it commits to. The pack does not say what this means for the snapshot. In the list of 3 November, `bcg1q4n7ehe4r9dtuvjurz7q6mh5xtcplj8ysy4scaa` is not excluded, so its whole balance of 356,598 BTGS would carry over, the 200,000 included.

### The wallet the guide calls a possible KlingEx wallet

**The name.** The guide calls `bcg1qwlqztfkyt0zr8u23revdeqjccl5dzdmar6u3wr` "possibly KlingEx (closed)". It says this is not confirmed, and that the community was asked for old KlingEx withdrawal txids. The chain cannot show who runs a wallet.

**The guide's numbers.** I measured them at 17416. They are the same at block 17721, where I ran the profile script; the wallet's last activity is in block 17366.

| Guide | Measured |
|---|---|
| 98 addresses | 98 |
| 108 senders | 108 sending wallets, 444 incoming transactions |
| 44 receivers | 44 receiving wallets, 73 outgoing transactions |
| empty | 4.36 BTGS |
| 79% premine | 78.9% (363,000.86 of 460,128.78 BTGS received) |

**What the behaviour shows.** Many senders and many receivers fit an exchange or a service. I counted every wallet the way the wallet profile script counts, at 17416:
- of all 1,593 wallets that ever spent coins, 10 paid to 44 or more different wallets, this one included;
- 5 wallets have at least 20 sending and at least 20 receiving wallets, the NestEx wallet and this one among them;
- only two wallets have more than 100 sending wallets and more than 4 receiving wallets: the NestEx wallet (473 sending, 59 receiving) and this one (108 and 44).

Two flows stand out:
- `GgV8fcoW77Z8mDb5anpq7J8WdsSNdBuBHe`, its biggest sender, sent 96,804.83 BTGS to it and received 96,808.47 BTGS from it.
- It sent 44,901.71 BTGS to the NestEx wallet in 32 transactions.

That fits an exchange or a service, but does not prove one.

**The wallet is not on the exempt list.** v2 therefore treats it as an ordinary wallet: what it pays out carries its premine share on. Suppose its 98 addresses were added to the exchange addresses of v2, next to the 230 of NestEx. The outcome would change a lot:
- 914,204 BTGS of premine share would become "exchange" instead of 829,672;
- `bcg1qlvkc9qmaererfcamawcw3lgpdemkyww2rpq2l5` would go from 89.9% to 0%;
- `GTLSQUNbJfakrsNYY4qHYv43QqJmMo7dDY` would go from 96.8% to 60.3%;
- `bcg1q4n7ehe4r9dtuvjurz7q6mh5xtcplj8ysy4scaa` would go from 75.05% to 1.9%.

Which wallets count as an exchange decides a large part of the outcome.

---

## About this repository

- `README.md`: this review.
- `CHECKSUMS.md`: the sha256 sums of the reviewer pack files I reviewed, and how to check the output of the check scripts.
- `results/17416/`: the output of the public check scripts (`run_all.sh`, commit `6834b83`) at block 17416, as produced on my node, and in `node/` what the node itself returned.
- `code/`: my checking code. `code/README.md` explains how to build and run it.

The reviewer pack itself (the PDF, the guide, the scripts and the lists) is not included, because it is not my work. `CHECKSUMS.md` lists its files with their sha256 sums.

**License.** The text is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The code is licensed under the MIT License (`LICENSE`).
