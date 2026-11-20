#!/usr/bin/env bash
set -euo pipefail
src=$1
driver=$2
out=$3
mkdir "$out"
cd "$out"
rlc="$src/openair2/LAYER2/nr_rlc"
flags=(-O1 -g -fprofile-instr-generate -fcoverage-mapping -D_STANDALONE_TESTING_ -I"$src" -I"$rlc/tests" -I"$rlc")
objects=()
for unit in nr_rlc_entity nr_rlc_entity_{am,um,tm} nr_rlc_pdu nr_rlc_sdu nr_rlc_rx_manager; do
    clang-18 "${flags[@]}" -c "$rlc/$unit.c" -o "$unit.o"
    objects+=("$unit.o")
done
clang-18 "${flags[@]}" -o oai-paired "$driver" "${objects[@]}" "$rlc/tests/time_stat.c" -lm
for kind in setup full split; do
    LLVM_PROFILE_FILE="$kind.profraw" ./oai-paired "$kind" > "$kind.log"
    tail -1 "$kind.log"
    llvm-profdata-18 merge -sparse "$kind.profraw" -o "$kind.profdata"
    llvm-cov-18 export -instr-profile="$kind.profdata" ./oai-paired "$rlc/nr_rlc_entity_um.c" > "$kind.json"
done
