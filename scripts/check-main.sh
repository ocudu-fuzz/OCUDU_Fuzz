#!/usr/bin/env bash
# 주간 점검: PR(squash)을 거치지 않고 main에 들어간 커밋 찾기
# squash merge 커밋은 제목 끝에 "(#번호)"가 붙음 → 그게 없는 커밋 = 직접 push
git fetch -q origin
echo "== PR 없이 main에 들어간 커밋 (초기 세팅 2개는 정상) =="
git log origin/main --first-parent --format='%h  %ad  %an  %s' --date=short \
  | grep -vE '\(#[0-9]+\)$' || echo "없음 ✅"
