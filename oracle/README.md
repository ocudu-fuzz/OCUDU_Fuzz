# oracle

주인: R1

sanitizer(ASan/UBSan) 설정, 크래시 분류·중복 제거.

| 파일 | 용도 |
|---|---|
| `sanitizer.env` | 모든 실행에 쓰는 `ASAN_OPTIONS`/`UBSAN_OPTIONS` (계약 §2) |
| `triage.py` | 종료코드 + 로그 → class / kind / 시그니처 프레임 / `stack_hash` / known 여부 (계약 §3·§4) |

```bash
# 크래시 입력 하나 재현 + 분류
python3 oracle/triage.py repro --binary build/fuzz/harnesses/<target> --input <crash-file> --show-log
# 저장된 로그 분류
python3 oracle/triage.py classify --log <segment.log> --exit-code 86
```

`stack_hash` = `sha1(kind | 상위 3개 프레임)` — sanitizer·libFuzzer·libc 프레임과 하니스 함수(`LLVMFuzzerTestOneInput`)는 제외하고
`함수@파일:줄` 로 정규화. M3 crash dedup 의 기준.
