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
| Fallback ratio (H11, D21) | field-aware mutator 의 fallback `mutate()` 호출 / 전체 호출 (Σ segment) | 계약 v1.2 H11 `count_mutation(bool fallback)` (D21), record `mutation` | **field-aware arm 만**. baseline·미보고 바이너리는 빈칸(0 아님), delta 열 아님. 호출 위치는 공통 `mutate()` 안으로 결정됨 (D21). main 의 `mutation/common` `mutate()` 는 아직 자체 임시 카운터(`ocudu_mutate::count_mutation`)만 부르고 `ocudu_fuzz::count_mutation` 으로 이관되기 전이라, 이관 전에는 이 열이 비어 있음 |
| Exec/s | 케이스 수 / 재시작 포함 wall-clock | `cases_total`, `elapsed_s` | "mutation·실행·판정 전체 포함" 정의대로 크래시 재시작 비용까지 포함. 케이스 수는 libFuzzer 실행 수(final stats)이고 `valid.inputs` 가 아니다. final stats 가 없는 segment 와 `-jobs`·`-workers`·`-fork`(0 이 아닌 값) 실행은 추정값이다 (`runner/README.md` 의 케이스 수 문단) |
| Coverage | llvm-cov line/branch/function %, MAC/RLC 파일 한정 | `coverage.json` (`--coverage`) | `runner/coverage-baseline.md` |
| Unique crash | finding 의 고유 `stack_hash` 수 (전체 / 신규 / known) | `results.jsonl` | **minimization 전** (D18 ⑤). tmin 은 M3 "크래시 최소화 + dedup" |
| 첫 crash까지 걸린 시간 | 첫 finding 이 나온 segment 끝의 누적 시간 (전체 / 신규) | `elapsed_s` | 초 단위, 재시작 포함 |
| 발견 여부·관측 시간 | 실행별 `crash_found`, `new_crash_found`, `wall_s` 및 발견/미발견 실행 수 | JSON rows·CSV·Markdown | 첫 crash 보고 방식은 D18 ⑦ (발견 k/n + 발견 run 중앙값) 로 확정 |
| Baseline delta | arm 평균 − baseline 평균 (valid ratio, coverage, unique crash) | 집계 | arm 이름이 `baseline` 인 쪽이 기준 |
| (재현 정보) seed | run 의 libFuzzer `-seed` (rep seed; 재시작 n 번째 segment 는 seed+n) | `experiment.json` `runs[].seed` (단일 run 은 첫 record) | CSV `seed` 열(rep 다음), JSON rows, Markdown "재현 정보". 이전 기록에는 없으면 빈칸 |
| (재현 정보) seed corpus 해시 | 초기 시드 corpus sha256 | 실험: `experiment.json` `seed_corpora`, 단일 run: 첫 record 의 `seed_corpus_sha256` | CSV `seed_corpus_sha256` 열 (실험은 experiment.json 값이 우선, 단일 run 도 첫 record 값을 냄) |
| 재현율 | (M6, 축2) | — | 아직 없음. `oracle/triage.py repro` 가 기반 |

## 첫 crash 시간의 해석

**보고 형식 (D18 ⑦ 확정, 10-26; 출처 R4 `eval/metrics-definitions.md`).** Markdown 은 첫 신규 crash(`first_new_crash_s`, known 제외)를
"발견 k/n(run 수) · 발견된 실행의 중앙값"으로 보여 주고 평균·표준편차는 쓰지 않는다. known 포함 `first_crash_s` 는 참고 열(중앙값)이다.
JSON `observations[arm][target]` 에 `first_new_crash_median_s`·`first_crash_median_s` 가 있고, `aggregated` 의 평균·표준편차(발견된 실행만)는
이전처럼 남아 있다 (보고 형식은 D18 ⑦ 로 확정, JSON 평균·표준편차는 호환용).
중앙값은 **시간 값이 있는 run 수 m** 에 대한 값이므로 발견 k 와 다를 수 있다(발견했지만 시간을 알 수 없는 run 이 있을 때, 예: 시간 지표가 무효화된
run). 이때 Markdown 은 `k/n · 중앙값 (시간 확인 m) ⚠`, JSON 은 `first_new_crash_timed`·`first_crash_timed`(m) 를 함께 낸다.
**"신규"(known 제외)는 현재 `FINDING_CLASSES` 전체(sanitizer·abort·leak·timeout·oom·deadly_signal·target_exited·libfuzzer) 기준이라, 재현 여부와 무관하게 timeout·oom·leak·target_exited·libfuzzer 도 신규 finding 으로 들어간다 — D18 ⑥ 은 sanitizer·abort·deadly_signal 만 신규로 세고 그 외 모든 class 를 '기타 finding' 열로 분리하기로 했으나 아직 구현하지 않음(미구현)**
(noise-baseline 규칙 4: 재현 안 되는 timeout·oom 은 flaky 로 본다).

현재 JSON `aggregated` 의 반복 평균·표준편차는 **발견된 실행에 한해서만** 계산한다. 예를 들어 5회 중 1회만 10초에
발견됐다면 평균은 10초, n=1이며 나머지 4회는 미발견이다. 이를 전체 5회에서 10초에 발견한 결과로
해석하면 안 된다. 미발견 값을 0초나 예산값으로 대체하지 않는다.

`metrics.json`의 `observations[arm][target]`에는 실제 실행 수, 전체/신규 finding 각각의 발견·미발견
횟수와 관측 시간 요약이 있다. 각 실행의 실제 관측 시간은 rows 및 CSV의 `wall_s`, 발견 여부는
`crash_found`·`new_crash_found`에 기록한다. Markdown에도 별도 관측 표와 위 해석을 표시한다.
JSON `aggregated` 의 기존 첫 crash 평균·표준편차 계산(발견된 실행만, 호환용)과 unique crash의 해시/종류 기반 중복 제거 규칙은 유지한다.
Markdown 의 첫 crash 는 중앙값(발견 k/n)이다.

**보고 형식은 D18 ⑦ 로 확정**됐다(발견 k/n + 발견 run 중앙값). 유의성 검정 등 추가 통계는 R4 몫이며 이 수집기는 하지 않는다.
현재 제공하는 관측 건수·시간(`observations`, `wall_s`)은 그 추가 분석을 위한 자료다.

`timing_valid: false` 인 record(리포트 도중 강제 종료, 계약 §3.1)는 finding·unique crash 로는 집계하지만
발견 시각을 알 수 없으므로 `first_crash_s`·`first_new_crash_s`·`exec_per_sec` 에 쓰지 않는다. 그 실행의 값은 빈칸이고
`timing_invalid` 열(CSV 포함)과 Markdown 절에 사유가 남는다.
**종료코드 124 로 구제된 실행은 시간 지표뿐 아니라 그 실행 전체가 크래시 시점에서 멈춘 절단 캠페인**(`truncated`)이므로 cases·coverage·valid ratio·fallback ratio·unique crash 도
다른 실행과 비교할 수 없다 (`--allow-salvaged` 로 실험을 끝까지 돌렸더라도 비교 통계에 쓰지 말 것). Markdown 표와
delta 의 해당 (arm, target) 에 ⚠절단을 붙이고 `metrics.json` 에는 `truncated` 목록·실행별 `truncated`·delta 의 `truncated` 플래그를 둔다
(**CSV 에는 `truncated` 열이 없고 `timing_invalid` 로만 구분**; `eval/plot_results.py` 는 CSV 만 읽고 `metrics.json` 의 delta 는 쓰지 않아 영향 없음).
-9/137 로 구제된 실행은 러너가 재시작하므로 절단이 아니라 "시간 지표 무효" 절에만 나온다.
`observations` 의 `crash 발견` 횟수에는 이 실행이 들어가지만 첫 crash 중앙값·평균의 시간 확인 m 에는 빠지므로(Markdown `(시간 확인 m) ⚠`, JSON `first_*_timed`) 발견 k 와 어긋날 수 있다.
CSV 의 `first_crash_s` 가 빈칸이어도 `crash_found=True` 이면 "미발견"이 아니다 (표시 도구는 `crash_found` 를 같이 볼 것).

스택이 없는 finding은 `stack_hash=null`을 보존하면서 정렬한다. timeout 등 스택이 없는 결과와
심볼이 있는 sanitizer 결과가 섞여도 JSON/CSV/Markdown 생성을 중단하지 않는다.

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
   → **시간 예산(예: 타깃당 600초 × 3회)으로 바꾸거나 케이스 수를 10⁸ 단위로 올리는 것을 제안.** `experiments/*.json` 의 `budget` 에서 `{"seconds": 600}` 으로 바꾸면 된다. (→ 2026-10-23 `m4-prelim.json`·`m6-axis1.json` 을 600초로 전환함, `runner/README.md` "시간 예산 실험")
2. **MAC exec/s 분산이 크다** (±43%). known 크래시 재시작(프로세스 재기동) 비용 때문이다. 처리량 비교를 하려면 noise-baseline N1 의 skip 결정이 먼저 필요하다.
3. **valid ratio 는 하니스 협조가 필요하다** (H10). R2·R3 하니스에 `ocudu_fuzz::count_input()` 호출이 들어가야 값이 나온다.
4. coverage 는 llvm-cov `line/branch/function` 을 쓰고, libFuzzer `cov`(edge) 는 참고용으로만 `metrics.csv` 의 `libfuzzer_cov` 에 남긴다.
