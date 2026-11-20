#!/usr/bin/env bash
# Both arms use the exact same OAI objects and case driver.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
project=$(cd "$here/../../../../.." && pwd)
oai=$(cd "$1" && pwd)
out=$2
test "$(git -c safe.directory="$oai" -C "$oai" rev-parse HEAD)" = cb98db5b5d2d95c86673821bfc9fa1be9e225b97
mkdir "$out"
cd "$out"
rlc="$oai/openair2/LAYER2/nr_rlc"
cflags=(-O1 -g -D_STANDALONE_TESTING_ -I"$oai" -I"$rlc/tests" -I"$rlc")
objects=()
for unit in nr_rlc_entity nr_rlc_entity_{am,um,tm} nr_rlc_pdu nr_rlc_sdu nr_rlc_rx_manager; do
    clang-18 "${cflags[@]}" -fsanitize=fuzzer-no-link -fprofile-instr-generate -fcoverage-mapping \
        -c "$rlc/$unit.c" -o "$unit.o"
    objects+=("$unit.o")
done
clang-18 "${cflags[@]}" -c "$rlc/tests/time_stat.c" -o time_stat.o
clang-18 "${cflags[@]}" -Wall -Wextra -c "$here/normal_cases.c" -o cases.o
objects+=(time_stat.o cases.o)
link=(-fsanitize=fuzzer -fprofile-instr-generate)
clang++-18 "${link[@]}" "${objects[@]}" -lm -o baseline
mut="$project/mutation/rlc"
PYTHONDONTWRITEBYTECODE=1 python3 "$mut/generate_layout.py" "$project/schemas/rlc_pdu_schema.json" rlc_layout_generated.h
cpp=(-std=c++17 -O1 -I. -I"$mut" -I"$project/mutation/common/include")
clang++-18 "${cpp[@]}" -c "$mut/field_mutator.cpp" -o field.o
clang++-18 "${cpp[@]}" -DR3_RLC_PROFILE=1 -c "$project/harness/rlc/rlc_field_mutator.cpp" -o adapter.o
clang++-18 "${link[@]}" "${objects[@]}" field.o adapter.o -lm -o fa
