#!/bin/sh
# Vergelijkt de nabouw van btgs_address_origin.py en btgs_wallet_profile.py met de uitvoer van die
# scripts zelf, gedraaid op dezelfde tip. Vergeleken worden de regels met totalen; de lijst
# "biggest senders" niet, want die kiest bij een gelijke stand willekeurig.
# Gebruik: bash verify-pack.sh <tip> <map> [blk] [xor]
#   <map> bevat de uitvoer van de scripts op <tip>: origin-v2.txt en origin-v1.txt (btgs_address_origin.py
#   met de adressen in A hieronder, zonder en met --no-exchange) en profile-wlqztf.txt, profile-7njy4p.txt
#   en profile-4n7ehe.txt (btgs_wallet_profile.py met het adres achter de dubbele punt hieronder).
set -u
cd "$(dirname "$0")"
if [ $# -lt 2 ] || [ -z "$1" ] || [ -z "$2" ]; then
    echo "gebruik: bash verify-pack.sh <tip> <map met de uitvoer van de scripts> [blk] [xor]" >&2
    exit 2
fi
TIP=$1
P=$2
blk=${3:-../data/blk00000.dat}
xor=${4:-../data/xor.dat}
A="bcg1q4n7ehe4r9dtuvjurz7q6mh5xtcplj8ysy4scaa bcg1qc247txpphd8matdk66nc0sywp9pzs5fqjpzjylu7p0hhn76stm0qft4838 bcg1qwlqztfkyt0zr8u23revdeqjccl5dzdmar6u3wr bcg1q0tlr4pntzqj63phj067fns56p5j935208e9req GYcEKCsBURScGnegzQpVRALB3DHEm6au3D GS4ruzv2WEUKGpRQFirYoBBarKoei25CDF bcg1q9hzm2pwh72evlzenx2ka8l7804gcxrxc0ge09c bcg1q49dxccuasd35gpsc7e23wx08ffa2g0eyqng0xc bcg1qdn6aqlfk89pjhe6x38ps6yrls5zdmc0rg37ur3"
pat='^(bcg1|G|  active|  mined directly|  received from|    of which|  sent out|  balance now|  never)'
fail=0
./btgs-analyse "$blk" "$xor" origin --height "$TIP" $A > verify-pack-v2.out
./btgs-analyse "$blk" "$xor" origin --height "$TIP" --no-exchange $A > verify-pack-v1.out
for v in v2 v1; do
    if diff <(grep -E "$pat" "$P/origin-$v.txt") <(grep -E "$pat" "verify-pack-$v.out") > /dev/null; then
        echo "origin $v: $(grep -cE "$pat" "$P/origin-$v.txt") regels met totalen gelijk aan het script"
    else
        echo "origin $v: AFWIJKEND"; fail=1
    fi
done
for w in wlqztf:bcg1qwlqztfkyt0zr8u23revdeqjccl5dzdmar6u3wr 7njy4p:bcg1q7njy4p624qu98lwzu8updwdsj7p78j30zj92w7 4n7ehe:bcg1q4n7ehe4r9dtuvjurz7q6mh5xtcplj8ysy4scaa; do
    k=${w%%:*}; a=${w#*:}
    ./btgs-analyse "$blk" "$xor" profile --height "$TIP" "$a" > "verify-pack-$k.out"
    if diff <(sed -n '/addresses in this wallet/,/balance now/p' "$P/profile-$k.txt") <(sed -n '/addresses in this wallet/,/balance now/p' "verify-pack-$k.out") > /dev/null; then
        echo "profile $k: gelijk aan het script"
    else
        echo "profile $k: AFWIJKEND"; fail=1
    fi
done
[ "$fail" -eq 0 ] && echo "verify-pack: nabouw gelijk aan de scripts uit het reviewer-pack" || echo "verify-pack: MISLUKT"
exit "$fail"
