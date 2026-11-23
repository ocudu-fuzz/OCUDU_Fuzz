#!/usr/bin/env bash
# 캠페인 상태 스냅샷. 수시 확인:  watch -n 60 bash harness/rlc/campaign_status.sh
cd "$(git rev-parse --show-toplevel 2>/dev/null || pwd)" || exit 0
echo "[$(date +%H:%M:%S)] 캠페인 프로세스: $(pgrep -f run_deepening_campaign >/dev/null && echo 실행중 || echo 없음)   퍼저: $(pgrep -f _fuzzer >/dev/null && echo 실행중 || echo 없음)"
echo "--- 진행(campaign.log) ---"
grep -E "시작|종료|diff|요약|빌드" campaign.log 2>/dev/null | tail -3
cur=$(ls -t camp/*.log 2>/dev/null | head -1)
if [ -n "$cur" ]; then
  echo "--- 현재 타깃: $(basename "$cur" .log) ---"
  tail -1 "$cur"   # exec/s가 수천이면 정상, 한 자리면 쓰레싱
fi
echo "--- 크래시/이상 ---"
found=0
for d in camp/*/crashes; do
  [ -d "$d" ] || continue
  n=$(ls "$d" 2>/dev/null | grep -Ec '^(crash|oom|timeout)-')
  [ "${n:-0}" -gt 0 ] && { echo "  $(dirname "$d" | xargs basename): $n"; found=1; }
done
[ "$found" = 0 ] && echo "  없음"
[ -f camp/diff_result.log ] && echo "--- diff: 완료 (camp/diff_result.log) ---"
