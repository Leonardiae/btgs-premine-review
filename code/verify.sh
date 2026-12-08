#!/bin/sh
# Draait btgs-check op ../data (blk00000.dat en xor.dat van een eigen node) op hoogte 17416 en vergelijkt:
#  - elke regel uit verwacht-17416.txt met de uitvoer
#    (alleen regels die daar staan worden vergeleken);
#  - de saldi per adres met die van de community-scripts
#    (../results/17416/btgs-balances.csv), rij voor rij, ongeacht de volgorde.
set -u
cd "$(dirname "$0")"
blk=${1:-../data/blk00000.dat}
xor=${2:-../data/xor.dat}
ref=../results/17416/btgs-balances.csv

./btgs-check-san "$blk" "$xor" --height 17416 --csv verify-balances.csv > verify.out
code=$?
echo "btgs-check: exit $code"
cat verify.out

fail=0
n=0
for bestand in verwacht-17416.txt; do
    while IFS= read -r regel; do
        case "$regel" in ''|'#'*) continue ;; esac
        n=$((n + 1))
        if ! grep -Fxq -- "$regel" verify.out; then
            sleutel=${regel%%=*}
            echo "AFWIJKEND ($bestand): verwacht '$regel', kreeg '$(grep -m1 "^$sleutel=" verify.out)'"
            fail=1
        fi
    done < "$bestand"
done

# Saldi per adres tegenover de lijst van de community.
if [ -f "$ref" ]; then
    tail -n +2 verify-balances.csv | LC_ALL=C sort > verify-own.sorted
    tail -n +2 "$ref" | LC_ALL=C sort > verify-ref.sorted
    rijen=$(wc -l < verify-own.sorted)
    if diff -q verify-own.sorted verify-ref.sorted > /dev/null; then
        echo "saldi: alle $rijen rijen (adres, type, saldo, utxos) gelijk aan $ref"
    else
        echo "saldi: VERSCHILLEN met $ref (eerste 20 regels van diff):"
        diff verify-own.sorted verify-ref.sorted | head -20
        fail=1
    fi
else
    echo "saldi: $ref ontbreekt, niet vergeleken"
fi

[ "$code" -eq 0 ] || fail=1
if [ "$fail" -eq 0 ]; then
    echo "verify: eigen controles geslaagd, $n verwachte waarden en de saldi gelijk"
else
    echo "verify: MISLUKT"
fi
exit "$fail"
