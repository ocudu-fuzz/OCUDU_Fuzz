# findings (민감)

⚠️ 외부 공유 금지.

케이스 하나당 폴더 하나:
```
findings/YYYYMMDD-<대상>-<짧은이름>/
  input.bin      최소화된 재현 입력
  report.md      sanitizer 출력 요약, 스택, 재현 명령, 상태(후보/확인/오탐)
```

## 케이스

| 폴더 | 대상 | triage 단계 |
|---|---|---|
| [`20261018-mac-decode_lbsr/`](20261018-mac-decode_lbsr/) | MAC `decode_lbsr` 빈/소진 payload (MAC-LBSR-A/B) | ④ 도달성 |
