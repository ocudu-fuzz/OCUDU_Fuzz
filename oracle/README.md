# oracle

주인: R1

sanitizer(ASan/UBSan) 설정, 크래시 분류·중복 제거.

| 파일 | 용도 |
|---|---|
| `sanitizer.env` | 모든 실행에 쓰는 `ASAN_OPTIONS`/`UBSAN_OPTIONS` (계약 §2) |
| `triage.py` | 종료코드 + 로그 → class / kind / 시그니처 프레임 / `stack_hash` / known 여부 (계약 §3·§4) |
| `minimize.py` | 크래시 입력 최소화(`triage.py minimize` / `minimize-run`): libFuzzer `-minimize_crash` + stack_hash 3회 재현 검증. 아래 절 |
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
`report_despite_kill` 경고를 단다 (계약 v1.2 §3.1, D20 — WSL2 에서 리포트 도중 멈추는 문제). 러너는 그 record 를
`timing_valid: false` 로 표시해 시간 지표에서 뺀다.
테스트: `python3 -m unittest oracle/test_triage.py`

## 크래시 최소화 (`minimize.py`, M3)

```bash
# 입력 하나: libFuzzer -minimize_crash=1 → 결과를 oracle 로 3회 재현해 stack_hash 가 같을 때만 채택
python3 oracle/triage.py minimize --binary build/fuzz/harnesses/<target> --input crash-<sha1> --out min.bin [--max-total-time 60] [--seed 1]
# 실행 하나: summary.json 의 finding 마다 대표 artifact 를 <run>/<target>/minimized/<sha1>.{bin,json} 으로 (빌드 디렉터리는 run.json 에서)
python3 oracle/triage.py minimize-run out/runs/<run_id> [--build-dir build/fuzz] [--include-known] [--include-slow]
```
`status`(+`reason`): `minimized`(더 짧고 stack_hash 3/3 일치) · `already_minimal`(libFuzzer 가 정상 종료(0)했고 더 짧은 입력이 없음: `no_shorter_input`/`no_candidate`) ·
`minimizer_timeout`(전체 deadline 에 걸려 kill 됐고 검증할 더 짧은 후보도 없음) · `minimizer_error`(종료코드 0/1 이 아니거나, 1 인데 "did not crash" 문자열이 없거나(잘못된 플래그·입력 없음), 죽음/-9, "caused a crash" 없음) ·
`stopped_dedup_mismatch`(libFuzzer 가 "mismatch in dedup tokens" 로 다른 버그라며 중단) · `original_not_crashing`(libFuzzer 종료코드 1 + "ERROR: the input … did not crash") ·
`slipped`(줄인 입력이 3회 모두 다른 해시 → 원본 유지, 후보는 `<out>.slipped`) · `flaky`(1~2/3 만 재현 → 원본 유지, `<out>.flaky`) ·
`not_reproduced` · `stackless` · `skipped_slow`(timeout/oom/leak, `--include-slow`) · `skipped_known`(`--include-known`).
시간 만료 시 이미 더 짧은 후보가 써져 있었다면 일반 후보처럼 3회 검증한다(`libfuzzer_exit: "timeout"`).
인자 검증: `--max-total-time`/`--max-steps`/`--runs` ≥ 1, `--out` ≠ `--input`(원본 덮어쓰기 방지), 시작 시 이전 `<out>.slipped`/`.flaky`/`.candidate` 정리. `minimize-run` 은
run.json 의 상대 `build_dir` 를 저장소 루트 기준으로 해석하고 manifest 가 없으면 `--build-dir` 를 안내하며 종료한다(종료코드 2).
JSON 에는 minimizer 의 `seed`(기본 1, `--seed`), 단계 상한 `max_steps`, `custom_mutator`, libFuzzer 종료코드·로그 경로가 남는다.
`minimize-run` 은 finding 의 `finding_stack_hash`(summary.json)를 함께 기록하고 재실행 해시와 다르면 `warnings` 에 `stack_hash_mismatch`
(빌드가 다르면 해시를 직접 비교할 수 없다, noise-baseline N2).

**시간 제한**: libFuzzer 의 `-max_total_time` 은 최소화 **단계마다** 적용되고 단계가 줄어드는 동안 계속 반복되므로, 이 도구가 전체 deadline 을 직접 관리한다:
단계당 시간 × `--max-steps`(기본 10) + 30초 (`--runs` 이면 600초 + 30초). 만료하면 libFuzzer 와 그 단계 자식 프로세스까지 **프로세스 그룹 전체를 SIGKILL** 한다
(바깥 제한은 필수: 리포트 도중 멈출 수 있음, 계약 §3.1/WSL2). `artifacts/` 에는 쓰지 않는다.
**field-aware 바이너리**: `LLVMFuzzerCustomMutator` 가 있으면 libFuzzer 의 최소화도 그 mutator 를 쓸 것으로 보인다 (libFuzzer 소스가 컨테이너에 없어 [추정]) — JSON 에
`custom_mutator: true` 와 경고를 남긴다. 같은 논리 타깃의 **baseline 바이너리로 최소화**하고 FA 바이너리에서는 `repro` 로 재확인하는 것을 권장한다.
`oracle/sanitizer.env` 에 `dedup_token_length` 가 없어 libFuzzer 자체의 "다른 버그로 미끄러짐" 검사가 꺼져 있으므로 보조로 켜지만(`--dedup-token-length`),
최종 판정은 항상 stack_hash 재현이다 (MAC `3E003E00`: 토큰을 끄면 B → A 로 미끄러지고 `slipped` 로 잡힘, 실측).
unique crash 는 **최소화 전 stack_hash** 로 집계하기로 확정됐고(D18 ⑤) `metrics.py` 가 그대로 그렇게 센다. 최소화 결과는 집계에 쓰지 않는다.
