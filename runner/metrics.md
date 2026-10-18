# 지표 수집기

주인: R1 · M2 "지표 수집기 구현" · 지표 정의 원본: R4 `eval/metrics-definitions.md`

`runner/metrics.py` 가 러너 출력(`results.jsonl`, `summary.json`, `coverage.json`)에서 R4 지표를 계산한다.
`runner/experiment.py` 는 실험이 끝나면 자동으로 호출한다.

```bash
python3 runner/metrics.py out/experiments/<name>-<stamp>   # 실험: 반복 평균 ± 표준편차 + baseline delta
python3 runner/metrics.py out/runs/<run_id>                # 러너 실행 1회
```

출력: 입력 폴더에 `metrics.json` (전체), `metrics.csv` (arm × rep × target 한 줄씩, 스프레드시트·그래프용), `metrics.md` (표).

## R4 지표 ↔ 계산 방법

| R4 지표 | 여기서 계산하는 값 | 출처 | 비고 |
|---|---|---|---|
| Valid ratio | 하니스가 보고한 accepted / inputs | 계약 H10 `count_input()` | 하니스가 호출하지 않으면 `–` (현재 R3 하니스는 미호출) |
| Exec/s | 케이스 수 / 재시작 포함 wall-clock | `cases_total`, `elapsed_s` | "mutation·실행·판정 전체 포함" 정의대로 크래시 재시작 비용까지 포함 |
| Coverage | llvm-cov line/branch/function %, MAC/RLC 파일 한정 | `coverage.json` (`--coverage`) | `runner/coverage-baseline.md` |
| Unique crash | finding 의 고유 `stack_hash` 수 (전체 / 신규 / known) | `results.jsonl` | **minimization 전**. tmin 은 M3 "크래시 최소화 + dedup" |
| 첫 crash까지 걸린 시간 | 첫 finding 이 나온 segment 끝의 누적 시간 (전체 / 신규) | `elapsed_s` | 초 단위, 재시작 포함 |
| Baseline delta | arm 평균 − baseline 평균 (valid ratio, coverage, unique crash) | 집계 | arm 이름이 `baseline` 인 쪽이 기준 |
| 재현율 | (M6, 축2) | — | 아직 없음. `oracle/triage.py repro` 가 기반 |

## 시험 실행 결과 (예시, 2026-10-12)

로컬 임시 MAC 하니스 + R3 RLC 하니스, 100,000 케이스 × 3회, `--coverage`.

| arm | target | valid ratio | exec/s | line % | branch % | func % | unique crash (new/known) | 첫 crash (s) |
|---|---|---|---|---|---|---|---|---|
| baseline | `mac_ul_sch` | 0.317 ± 0.023 | 7813 ± 3374 | 79.3 ± 0.0 | 60.5 ± 0.0 | 68.3 ± 0.0 | 2 (0/2) | 0.18 ± 0.03 |
| baseline | `rlc_am_status_sn12` | – | 150692 ± 12585 | 33.2 ± 0.0 | 42.8 ± 0.0 | 40.0 ± 0.0 | 0 | – |
| baseline | `rlc_um_data_sn12` | – | 277777 ± 0 | 41.9 ± 0.0 | 71.0 ± 0.0 | 40.0 ± 0.0 | 0 | – |
| skip-known | `mac_ul_sch` | 0.269 ± 0.014 | 149253 ± 0 | 79.3 ± 0.0 | 60.5 ± 0.0 | 68.3 ± 0.0 | 0 | – |

## R4 에 전달할 실측 사항

1. **케이스 예산이 실측 속도에 비해 매우 작다.** 위 속도로 계산하면
   | 예산 | RLC data (~280K exec/s) | RLC STATUS (~150K) | MAC, known 크래시 그대로 (~8K) |
   |---|---|---|---|
   | M4 10,000 케이스 | 0.04초 | 0.07초 | 약 1.3초 |
   | M6 100,000 케이스 | 0.4초 | 0.7초 | 약 13초 |
   이 정도로는 coverage 가 시드 수준에서 거의 움직이지 않는다(위 표에서 3회 모두 표준편차 0).
   → **시간 예산(예: 타깃당 600초 × 3회)으로 바꾸거나 케이스 수를 10⁸ 단위로 올리는 것을 제안.** `experiments/*.json` 의 `budget` 에서 `{"seconds": 600}` 으로 바꾸면 된다.
2. **MAC exec/s 분산이 크다** (±43%). known 크래시 재시작(프로세스 재기동) 비용 때문이다. 처리량 비교를 하려면 noise-baseline N1 의 skip 결정이 먼저 필요하다.
3. **valid ratio 는 하니스 협조가 필요하다** (H10). R2·R3 하니스에 `ocudu_fuzz::count_input()` 호출이 들어가야 값이 나온다.
4. coverage 는 llvm-cov `line/branch/function` 을 쓰고, libFuzzer `cov`(edge) 는 참고용으로만 `metrics.csv` 의 `libfuzzer_cov` 에 남긴다.
