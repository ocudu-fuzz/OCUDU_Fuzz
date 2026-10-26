# oracle

주인: R1

sanitizer(ASan/UBSan) 설정, 크래시 분류·중복 제거.

| 파일 | 용도 |
|---|---|
| `sanitizer.env` | 모든 실행에 쓰는 `ASAN_OPTIONS`/`UBSAN_OPTIONS` (계약 §2) |
| `triage.py` | 종료코드 + 로그 → class / kind / 시그니처 프레임 / `stack_hash` / known 여부 (계약 §3·§4) |
| `known_signatures.json` | 알려진 크래시 시그니처 (현재 `MAC-LBSR-A`, `MAC-LBSR-B`). OCUDU 프레임으로 매칭 |
| `noise_baseline.py` | 노이즈 기준선 측정: 시드 재실행 결정성 + 짧은 퍼징 |
| [`noise-baseline.md`](noise-baseline.md) | 2026-10-12 기준선 결과와 판정 규칙 |

```bash
# 크래시 입력 하나 재현 + 분류
python3 oracle/triage.py repro --binary build/fuzz/harnesses/<target> --input <crash-file> --show-log
# 저장된 로그 분류
python3 oracle/triage.py classify --log <segment.log> --exit-code 86
```

`stack_hash` = `sha1(kind | 상위 3개 프레임)` — sanitizer·libFuzzer·libc 프레임과 하니스 함수(`LLVMFuzzerTestOneInput`)는 제외하고
`함수@파일:줄` 로 정규화. M3 crash dedup 의 기준.

종료코드 124(러너 강제 종료)라도 로그의 줄 맨 앞에 sanitizer/libFuzzer 리포트 헤더가 있으면 그 finding 으로 분류하고
`report_despite_kill` 경고를 단다 (계약 §3.1, v1.2 제안 — WSL2 에서 리포트 도중 멈추는 문제). 러너는 그 record 를
`timing_valid: false` 로 표시해 시간 지표에서 뺀다.
테스트: `python3 -m unittest oracle/test_triage.py`
