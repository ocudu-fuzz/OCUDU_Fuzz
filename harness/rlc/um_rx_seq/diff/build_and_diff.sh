#!/usr/bin/env bash
# Differential oracle for the multi-PDU UM RX harness (R2).
# Builds two trace drivers from the SAME seq_trace.cpp — one linked against the pinned rlc_rx_um_entity,
# one against the #66-patched one — then replays a corpus through both and compares behaviour.
#   * delivered-SDU fingerprint (##FP## line): the security-relevant observable. Divergence = a PDU
#     sequence where the two versions hand different data upward (output-changing bug).
#   * semantic log-event stream (timestamps stripped): internal-state divergence (characterises O1).
# No 15-min rebuild: only the one changed .cpp is patched and relinked against the existing build.
# OCUDU source is NOT modified; the patched copy lives under the build tree.
#
# Run from the repo root. Needs an existing fuzz build (scripts/build.sh).
set -euo pipefail

REPO="$(pwd)"
BUILD="${BUILD:-build/fuzz}"
ENT="${ENT:-third_party/ocudu/lib/rlc/rlc_rx_um_entity.cpp}"
PATCH="${PATCH:-harness/rlc/um_rx_timer_fix/um-rx-timer.patch}"
DRIVER="${DRIVER:-harness/rlc/um_rx_seq/diff/seq_trace.cpp}"
CORPUS="${CORPUS:-corpus/rlc/rlc_um_rx_seq_sn12_fuzzer}"
WORK="$(mktemp -d)"

for p in "$BUILD/build.ninja" "$ENT" "$PATCH" "$DRIVER"; do
  [ -e "$p" ] || { echo "missing: $p (run from repo root; build fuzz first)"; exit 1; }
done

echo "== 1/4 patched entity =="
cp "$ENT" "$WORK/rlc_rx_um_entity_patched.cpp"
patch -s "$WORK/rlc_rx_um_entity_patched.cpp" < "$PATCH"

echo "== 2/4 compile (flags from existing build) =="
hc="$(ninja -C "$BUILD" -t commands harnesses/rlc_um_rx_seq_sn12_fuzzer | grep 'rlc_um_rx_seq_fuzzer.cpp.o' | grep -- '-c' | tail -1)"
ec="$(ninja -C "$BUILD" -t commands lib/rlc/CMakeFiles/ocudu_rlc.dir/rlc_rx_um_entity.cpp.o | grep -- '-c' | tail -1)"
# driver: harness compile flags
( cd "$BUILD" && eval "$(echo "$hc" | sed -E "s# -o [^ ]+# -o $WORK/seq_trace.o#; s# -c [^ ]+# -c $REPO/$DRIVER#; s# -MD -MT [^ ]+ -MF [^ ]+##")" )
# patched entity: entity compile flags + its own header dir
( cd "$BUILD" && eval "$(echo "$ec" | sed -E "s# -o [^ ]+# -o $WORK/patched_entity.o#; s# -c [^ ]+# -c $WORK/rlc_rx_um_entity_patched.cpp#; s# -MD -MT [^ ]+ -MF [^ ]+##") -I$REPO/$(dirname "$ENT")" )

echo "== 3/4 link two drivers (no libFuzzer) =="
lk="$(ninja -C "$BUILD" -t commands harnesses/rlc_um_rx_seq_sn12_fuzzer | grep -- '-o harnesses/rlc_um_rx_seq_sn12_fuzzer' | tail -1 \
     | sed -E 's#-fsanitize=fuzzer-no-link##g; s#-fsanitize=fuzzer,address,undefined#-fsanitize=address,undefined#g')"
( cd "$BUILD" && echo "$lk" | sed -E "s#[^ ]*rlc_um_rx_seq_fuzzer\.cpp\.o#$WORK/seq_trace.o#; s#-o harnesses/rlc_um_rx_seq_sn12_fuzzer#-o $WORK/trace_orig#" | bash )
( cd "$BUILD" && echo "$lk" | sed -E "s#[^ ]*rlc_um_rx_seq_fuzzer\.cpp\.o#$WORK/patched_entity.o $WORK/seq_trace.o#; s#-o harnesses/rlc_um_rx_seq_sn12_fuzzer#-o $WORK/trace_patched#" | bash )

echo "== 4/4 replay corpus & diff =="
fp_div=0; ev_div=0; n=0
norm() { grep -oE '\[RLC.*' | sed -E 's/du=0 ue=0 DRB1 UL: //'; }
mkdir -p "$WORK/div"
for f in "$CORPUS"/*; do
  [ -f "$f" ] || continue
  n=$((n+1))
  o_fp="$("$WORK/trace_orig" "$f" 2>/dev/null | grep '##FP##' || true)"
  p_fp="$("$WORK/trace_patched" "$f" 2>/dev/null | grep '##FP##' || true)"
  if [ "$o_fp" != "$p_fp" ]; then
    fp_div=$((fp_div+1)); cp "$f" "$WORK/div/$(basename "$f")"
    echo "  OUTPUT DIVERGE: $(basename "$f")  orig=[${o_fp#\#\#FP\#\#}] patch=[${p_fp#\#\#FP\#\#}]"
  fi
  "$WORK/trace_orig"    "$f" 2>&1 | norm > "$WORK/o.txt"
  "$WORK/trace_patched" "$f" 2>&1 | norm > "$WORK/p.txt"
  diff -q "$WORK/o.txt" "$WORK/p.txt" >/dev/null || ev_div=$((ev_div+1))
done

echo "----------------------------------------"
echo "corpus 입력 수        : $n"
echo "전달 SDU 차이 (출력)  : $fp_div   <- 0이면 두 버전 출력 동등"
echo "로그 이벤트 차이(내부): $ev_div   <- O1 등 내부 divergence"
[ "$fp_div" -gt 0 ] && echo "출력 divergence 입력 보관: $WORK/div/"
echo "(작업 디렉터리: $WORK)"
