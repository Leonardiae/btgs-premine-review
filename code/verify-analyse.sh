#!/bin/sh
# Draait btgs-analyse en controleert dat de uitvoer de getallen van de community-scripts
# bevat (verwacht-analyse.txt). Een afwijking betekent dat de nabouw niet meer klopt.
set -u
cd "$(dirname "$0")"
blk=${1:-../data/blk00000.dat}
xor=${2:-../data/xor.dat}
fail=0
n=0
for deel in premine miners links taint exclude; do
    ./btgs-analyse "$blk" "$xor" "$deel" > "verify-analyse-$deel.out" || { echo "FOUT: btgs-analyse $deel"; fail=1; }
done
while IFS='|' read -r deel regel; do
    case "$deel" in ''|'#'*) continue ;; esac
    n=$((n + 1))
    if ! grep -Fq -- "$regel" "verify-analyse-$deel.out"; then
        echo "AFWIJKEND ($deel): niet gevonden: $regel"
        fail=1
    fi
done < verwacht-analyse.txt
if [ "$fail" -eq 0 ]; then
    echo "verify-analyse: alle $n regels van de community-scripts gereproduceerd"
else
    echo "verify-analyse: MISLUKT"
fi
exit "$fail"
