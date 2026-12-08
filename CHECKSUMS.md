# Checksums

## The reviewer pack of 3 November 2026

The pack is not included in this repository; it is not my work. These are the sha256 sums of the files I reviewed.

| File | sha256 |
|---|---|
| `btgs-reviewer-pack.zip` (as received) | `4ad3c97b6c82119a47465d4b11ad4e300cdcf2ca03b6de4c4050fbe66a83119a` |
| `BTGS-Premine-Analysis-3nov.pdf` | `eb0e5cc550dcf82bde96d9b437e48c9966227bb6535f4d21c99b06827bea79ae` |
| `REVIEWER-GUIDE.md` | `eb3fe3b72395692d5a4d949fb088b499426ab6509e12dfa2342e6abb1653298c` |
| `btgs_address_origin.py` | `376244e306fd01e8636de3045763dccd9a1a8c9da2a57bc9879f1a9fc904517a` |
| `btgs_wallet_profile.py` | `2352d09a7d286b9344f291310216019f12771a149a1a7c599885536a84815679` |
| `vesting-exclude.txt` | `dc436060e8e3cef8253487bcacd6386ea91f9aa50316b4432cdd6b6410a1ad53` |
| `vesting-exempt.txt` | `2f52165ed60652d490a842a742b820da5ff9f7c901114a9551ce5155940b824a` |
| `SHA256SUMS-17416.txt` | `bda2443350de20a9abafbedaf6acbda5cc6efb39c40b38cfd6b31daf0ab9f07d` |

## The public check scripts at block 17416

`run_all.sh` at commit `6834b83`, run on my own node at block 17416. The output is in `results/17416/`.

- `results/17416/SHA256SUMS.txt` has the same sha256 as `SHA256SUMS-17416.txt` in the pack: `bda2443350de20a9abafbedaf6acbda5cc6efb39c40b38cfd6b31daf0ab9f07d`.
- To check the files against it: `cd results/17416 && sha256sum -c SHA256SUMS.txt`.
- `results/17416/node/` has what the node itself returned: `gettxoutsetinfo muhash 17416` and block 1.
