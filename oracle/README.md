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

## 크래시 최소화 (`minimize.py`, M3)

```bash
# 입력 하나: libFuzzer -minimize_crash=1 → 결과를 oracle 로 3회 재현해 stack_hash 가 같을 때만 채택
python3 oracle/triage.py minimize --binary build/fuzz/harnesses/<target> --input crash-<sha1> --out min.bin [--max-total-time 60]
# 실행 하나: summary.json 의 finding 마다 대표 artifact 를 <run>/<target>/minimized/<sha1>.{bin,json} 으로
python3 oracle/triage.py minimize-run out/runs/<run_id> --build-dir build/fuzz [--include-known] [--include-slow]
```
`status`: `minimized`(더 짧고 stack_hash 3/3 일치) · `already_minimal` · `slipped`(줄이니 다른 버그 → 원본 유지, 후보는 `<out>.slipped`) ·
`not_reproduced` · `stackless` · `skipped_slow`(timeout/oom/leak, `--include-slow`) · `skipped_known`(`--include-known`).
바깥 시간 제한은 필수다(WSL2 에서 리포트 도중 멈출 수 있음, 계약 §3.1). `artifacts/` 에는 쓰지 않는다.
`oracle/sanitizer.env` 에 `dedup_token_length` 가 없어 libFuzzer 자체의 "다른 버그로 미끄러짐" 검사가 꺼져 있으므로 보조로 켜지만(`--dedup-token-length`),
최종 판정은 항상 stack_hash 재현이다 (MAC `3E003E00`: 토큰 끄면 B → A 로 미끄러지고 `slipped` 로 잡힘, 실측).
**unique crash 를 최소화 전/후 어느 쪽으로 집계할지는 R4 결정**이라 `metrics.py` 는 여전히 최소화 전 stack_hash 기준이다.
