#!/usr/bin/env bash
# R2 going-deeper 캠페인 러너 — 심화 타깃 전부 + 차등 오라클을 한 번에.
# 빌드: ASSERT_LEVEL=NORMAL (OCUDU 자체 ocudu_assert 오라클) + ASan/UBSan.
# 사용: repo 루트에서  nohup bash harness/rlc/run_deepening_campaign.sh > campaign.log 2>&1 &
# 노브: PER_TARGET_SEC(주요 타깃당 초, 기본 7200=2h), UM12_SEC(um sn12 차등 코퍼스용, 기본 1800), FORKS(기본 18).
#   예상 시간 ≈ 6*PER_TARGET_SEC + UM12_SEC + 빌드/차등(~25분). 기본 ≈ 13h. ~8h 원하면 PER_TARGET_SEC=4000.
set -u
PER=${PER_TARGET_SEC:-7200}
UM12_SEC=${UM12_SEC:-1800}
FORKS=${FORKS:-18}
ROOT=$(pwd)
B="$ROOT/build/fuzz_assert/harnesses"

# 중복 실행 방지 — 두 캠페인이 같은 build/camp에 쓰면 OOM·결과 오염.
LOCK=/tmp/ocudu_campaign.lock
if [ -e "$LOCK" ]; then
  echo "이미 캠페인이 실행 중인 듯 (lock: $LOCK). 중복 방지로 종료. 정말 없으면 'rm $LOCK' 후 재시도."
  exit 1
fi
touch "$LOCK"; trap 'rm -f "$LOCK"' EXIT

echo "[build] ASSERT_LEVEL=NORMAL, layers: am_tx_seq + am_rx_seq + um_rx_seq (sn12+sn18+sn6)"
ASSERT_LEVEL=NORMAL BUILD_DIR="$ROOT/build/fuzz_assert" \
  OCUDU_FUZZ_EXTRA_LAYERS="$ROOT/harness/rlc/am_tx_seq;$ROOT/harness/rlc/am_rx_seq;$ROOT/harness/rlc/um_rx_seq" \
  ./scripts/build.sh || { echo "빌드 실패"; exit 1; }

echo "[seeds]"
python3 harness/rlc/am_tx_seq/am_tx_tlv_seed_gen.py                              || true
python3 harness/rlc/am_rx_seq/am_tlv_seed_gen.py harness/rlc/am_rx_seq/seeds     || true
python3 harness/rlc/um_rx_seq/tlv_seed_gen.py    harness/rlc/um_rx_seq/seeds     || true

# target : seed-dir : seconds
RUNS=(
  "rlc_am_tx_seq_deep_sn12_fuzzer:harness/rlc/am_tx_seq/seeds:$PER"   # TX 재전송 deep (config+mutator+state)
  "rlc_am_tx_seq_deep_sn18_fuzzer:harness/rlc/am_tx_seq/seeds:$PER"   # 〃 18-bit SN
  "rlc_am_rx_seq_race_sn12_fuzzer:harness/rlc/am_rx_seq/seeds:$PER"   # A7 tick/drain 레이스
  "rlc_am_rx_seq_sn12_noo2_fuzzer:harness/rlc/am_rx_seq/seeds:$PER"   # AM RX, O2 끄고 신규
  "rlc_am_rx_seq_sn18_noo2_fuzzer:harness/rlc/am_rx_seq/seeds:$PER"        # AM RX 18-bit SN
  "rlc_um_rx_seq_sn6_fuzzer:harness/rlc/um_rx_seq/seeds:$PER"         # UM 6-bit SN
  "rlc_um_rx_seq_sn12_fuzzer:harness/rlc/um_rx_seq/seeds:$UM12_SEC"   # UM 12-bit (차등 코퍼스용, 포화 빠름)
)

mkdir -p camp
for r in "${RUNS[@]}"; do
  T="${r%%:*}"; rest="${r#*:}"; SD="${rest%%:*}"; SEC="${rest##*:}"
  [ -x "$B/$T" ] || { echo "[skip] $T (바이너리 없음)"; continue; }
  mkdir -p "camp/$T/corpus" "camp/$T/crashes"
  cp $SD/* "camp/$T/corpus/" 2>/dev/null || true
  echo "=== [$T] 시작 $(date) (${SEC}s, fork=$FORKS) ==="
  "$B/$T" -fork="$FORKS" -ignore_crashes=1 -max_total_time="$SEC" \
      -artifact_prefix="./camp/$T/crashes/" "camp/$T/corpus" > "camp/$T.log" 2>&1
  C=$(ls "camp/$T/crashes/" 2>/dev/null | grep -Ec '^(crash|oom|timeout)-')
  echo "=== [$T] 종료 $(date) — 크래시/이상 $C ==="
done

# 차등 오라클: um sn12 코퍼스를 원본 핀 vs #66 패치본에 재생해 출력 divergence(O1류) 탐지
echo "=== [diff oracle] 시작 $(date) ==="
DIFF_CORPUS="$ROOT/camp/rlc_um_rx_seq_sn12_fuzzer/corpus"
if [ -d "$DIFF_CORPUS" ]; then
  BUILD="$ROOT/build/fuzz_assert" CORPUS="$DIFF_CORPUS" \
    bash harness/rlc/um_rx_seq/diff/build_and_diff.sh > camp/diff_result.log 2>&1 \
    && echo "diff 완료 → camp/diff_result.log" || echo "diff 단계 실패 (camp/diff_result.log 확인)"
else
  echo "[skip] diff — um sn12 코퍼스 없음"
fi

echo ""
echo "===== 요약 $(date) ====="
for r in "${RUNS[@]}"; do
  T="${r%%:*}"; C=$(ls "camp/$T/crashes/" 2>/dev/null | grep -Ec '^(crash|oom|timeout)-')
  echo "  $T: 크래시/이상 $C"
done
echo "  diff oracle: camp/diff_result.log 확인 (출력 divergence = O1류 로직 버그)"
