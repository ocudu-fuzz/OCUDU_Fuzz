#!/usr/bin/env bash
# 캠페인 진행 상태 + ETA 한눈에. 수시 확인:  watch -n 60 bash harness/rlc/campaign_status.sh
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)" || exit 0
budgets=(4000 4000 4000 4000 4000 4000 1800); total=7   # run_deepening_campaign.sh의 타깃 예산(초)
running=$(pgrep -f run_deepening_campaign >/dev/null && echo 실행중 || echo 멈춤)
done=$(grep -c '종료' campaign.log 2>/dev/null); done=${done:-0}
echo "[$(date +%H:%M:%S)] 상태: $running    완료: $done/$total 타깃"

if [ "$done" -ge "$total" ]; then
  if grep -q '요약' campaign.log 2>/dev/null; then
    echo "→ 전체 완료 ✅  (campaign.log 맨아래 요약 / camp/diff_result.log 확인)"
  else
    echo "→ 퍼징 끝, diff 오라클 단계 진행 중 (~10분)"
  fi
else
  cur=$(grep '시작' campaign.log 2>/dev/null | tail -1 | grep -oE 'rlc_[a-z0-9_]+_fuzzer')
  el=$(tail -1 "camp/$cur.log" 2>/dev/null | grep -oE 'time: [0-9]+' | grep -oE '[0-9]+'); el=${el:-0}
  es=$(tail -1 "camp/$cur.log" 2>/dev/null | grep -oE 'exec/s: [0-9]+' | grep -oE '[0-9]+')
  cb=${budgets[$done]}
  echo "현재 타깃: $cur"
  echo "  진행: ${el}/${cb}s   exec/s ${es:-?}  $([ "${es:-0}" -ge 500 ] 2>/dev/null && echo '(정상)' || echo '(느림-확인)')"
  rem=$(( cb - el )); [ $rem -lt 0 ] && rem=0
  for i in $(seq $((done+1)) $((total-1))); do rem=$(( rem + budgets[i] )); done
  rem=$(( rem + 600 ))  # diff ~10분
  eta=$(date -d "+$rem seconds" +%H:%M 2>/dev/null)
  printf "남은: 약 %d시간 %d분  (종료 ~%s)\n" $((rem/3600)) $(((rem%3600)/60)) "${eta:-?}"
fi
tot=0; for d in camp/*/crashes; do [ -d "$d" ] || continue; n=$(ls "$d" 2>/dev/null | grep -Ec '^(crash|oom|timeout)-'); tot=$((tot+n)); done
echo "크래시/이상 누적: $tot"
