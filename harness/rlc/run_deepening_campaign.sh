#!/usr/bin/env bash
# R2 going-deeper 캠페인 러너 — 심화 타깃을 한 번에 순차 퍼징.
# 빌드는 ASSERT_LEVEL=NORMAL (OCUDU 자체 ocudu_assert 오라클) + ASan/UBSan.
# 사용: repo 루트에서  nohup bash harness/rlc/run_deepening_campaign.sh > campaign.log 2>&1 &
# 환경변수: PER_TARGET_SEC(타깃당 초, 기본 7200=2h), FORKS(기본 18).
set -u
PER=${PER_TARGET_SEC:-7200}
FORKS=${FORKS:-18}
ROOT=$(pwd)
B="$ROOT/build/fuzz_assert/harnesses"

echo "[build] ASSERT_LEVEL=NORMAL, 레이어: am_tx_seq + am_rx_seq + um_rx_seq"
ASSERT_LEVEL=NORMAL BUILD_DIR="$ROOT/build/fuzz_assert" \
  OCUDU_FUZZ_EXTRA_LAYERS="$ROOT/harness/rlc/am_tx_seq;$ROOT/harness/rlc/am_rx_seq;$ROOT/harness/rlc/um_rx_seq" \
  ./scripts/build.sh || { echo "빌드 실패"; exit 1; }

echo "[seeds]"
python3 harness/rlc/am_tx_seq/am_tx_tlv_seed_gen.py || true
python3 harness/rlc/am_rx_seq/am_tlv_seed_gen.py   || true
python3 harness/rlc/um_rx_seq/tlv_seed_gen.py       || true

# 타깃 -> 시드 디렉터리
declare -A SEEDS=(
  [rlc_am_tx_seq_deep_sn12_fuzzer]="harness/rlc/am_tx_seq/seeds"   # TX: config+mutator+state
  [rlc_am_rx_seq_race_sn12_fuzzer]="harness/rlc/am_rx_seq/seeds"   # A7 tick/drain 레이스
  [rlc_am_rx_seq_sn12_noo2_fuzzer]="harness/rlc/am_rx_seq/seeds"   # AM RX, O2 끄고 신규 사냥
  [rlc_um_rx_seq_sn6_fuzzer]="harness/rlc/um_rx_seq/seeds"         # 6비트 SN 경로
)

mkdir -p camp
for T in "${!SEEDS[@]}"; do
  if [ ! -x "$B/$T" ]; then echo "[skip] $T (바이너리 없음)"; continue; fi
  mkdir -p "camp/$T/corpus" "camp/$T/crashes"
  cp ${SEEDS[$T]}/* "camp/$T/corpus/" 2>/dev/null || true
  echo "=== [$T] 시작 $(date) (${PER}s, fork=$FORKS) ==="
  "$B/$T" -fork="$FORKS" -ignore_crashes=1 -max_total_time="$PER" \
      -artifact_prefix="./camp/$T/crashes/" "camp/$T/corpus" > "camp/$T.log" 2>&1
  C=$(ls "camp/$T/crashes/" 2>/dev/null | grep -Ec '^(crash|oom|timeout)-')
  echo "=== [$T] 종료 $(date) — 크래시/이상 $C개 ==="
done

echo "[완료] 크래시 요약:"
for T in "${!SEEDS[@]}"; do
  C=$(ls "camp/$T/crashes/" 2>/dev/null | grep -Ec '^(crash|oom|timeout)-')
  echo "  $T: $C"
done
