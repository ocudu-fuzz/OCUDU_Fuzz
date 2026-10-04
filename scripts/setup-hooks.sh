#!/usr/bin/env bash
# clone 후 한 번만 실행: main 직접 push 차단 hook 켜기
git config core.hooksPath .githooks
echo "✅ hook 설정 완료 (main 직접 push 차단)"
