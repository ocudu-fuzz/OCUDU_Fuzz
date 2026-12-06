#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
src=$(cd "${1:?OAI checkout}" && pwd)
out=${2:?new output directory}
pin=cb98db5b5d2d95c86673821bfc9fa1be9e225b97
test "$(git -c safe.directory="$src" -C "$src" rev-parse HEAD)" = "$pin"
test -z "$(git -c safe.directory="$src" -C "$src" status --porcelain --untracked-files=no)"
mkdir "$out"
cd "$out"
rlc="$src/openair2/LAYER2/nr_rlc"
# Selected original declarations/function bodies to avoid gNB/ASN.1 generated headers.
# Pin checks plus extraction by exact declaration boundaries keep receive behavior intact.
sed -n '/^typedef struct nr_rlc_data_ind {$/,/^} nr_rlc_data_ind_t;$/p' "$rlc/nr_rlc_oai_api.h" > dispatch.inc
sed -n '/^static nr_rlc_entity_t \*get_rlc_entity_from_lcid(/,/^}$/p' "$rlc/nr_rlc_oai_api.c" >> dispatch.inc
sed -n '/^void nr_mac_rlc_data_ind(/,/^}$/p' "$rlc/nr_rlc_oai_api.c" >> dispatch.inc
flags=(-O1 -g -D_STANDALONE_TESTING_ -I"$src" -I"$rlc/tests" -I"$rlc" -I.)
units=("$rlc"/nr_rlc_entity{,_am,_um,_tm}.c "$rlc"/nr_rlc_{pdu,sdu,rx_manager,ue_manager}.c)
clang-18 "${flags[@]}" "$here/replay.c" "${units[@]}" "$rlc/tests/time_stat.c" -pthread -lm -o replay
for layout in ordinary swapped; do
    for mode in solo idle complete missing duplicate rejected; do
        ./replay "$mode" "$layout" > "$mode.$layout.log"
    done
done
python3 "$here/check.py" "$pin" "$here"
