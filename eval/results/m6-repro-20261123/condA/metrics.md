# m6-repro-mac — 20회 반복 (valid·exec/s·coverage 등은 평균 ± 표준편차, 첫 crash 는 발견 k/n · 중앙값)

| arm | target | valid ratio | fallback ratio | exec/s | line % | branch % | func % | unique crash (new/known) | 첫 신규 crash: 발견 k/n · 중앙값 (s) | 첫 crash (known 포함, 참고) 중앙값 (s) |
|---|---|---|---|---|---|---|---|---|---|---|
| baseline | `mac_ul_sch` | 0.402 ± 0.028 | – | 13372 ± 5944 | – | – | – | 2.0 ± 0.0 (0.0 ± 0.0/2.0 ± 0.0) | 0/20 · – | 0.12 |
| field-aware | `mac_ul_sch` | 0.377 ± 0.021 | – | 7813 ± 1530 | – | – | – | 2.0 ± 0.0 (0.0 ± 0.0/2.0 ± 0.0) | 0/20 · – | 0.12 |
| passthrough | `mac_ul_sch` | 0.398 ± 0.028 | – | 14235 ± 6232 | – | – | – | 2.0 ± 0.0 (0.0 ± 0.0/2.0 ± 0.0) | 0/20 · – | 0.11 |

## 재현 정보

- libFuzzer `-seed`: rep0 = 8000, rep1 = 1008000, rep2 = 2008000, rep3 = 3008000, rep4 = 4008000, rep5 = 5008000, rep6 = 6008000, rep7 = 7008000, rep8 = 8008000, rep9 = 9008000, rep10 = 10008000, rep11 = 11008000, rep12 = 12008000, rep13 = 13008000, rep14 = 14008000, rep15 = 15008000, rep16 = 16008000, rep17 = 17008000, rep18 = 18008000, rep19 = 19008000 (rep 안에서 모든 arm 동일, 재시작 n 번째 segment 는 seed+n)
- 초기 시드 corpus sha256: `mac_ul_sch` de2df358845a

## 발견 여부와 관측 시간

| arm | target | 실행 수 | crash 발견 / 미발견 | 신규 crash 발견 / 미발견 | 관측 시간 (s) |
|---|---|---|---|---|---|
| baseline | `mac_ul_sch` | 20 | 20 / 0 | 0 / 20 | 119.06 ± 0.04 |
| field-aware | `mac_ul_sch` | 20 | 20 / 0 | 0 / 20 | 119.04 ± 0.03 |
| passthrough | `mac_ul_sch` | 20 | 20 / 0 | 0 / 20 | 119.06 ± 0.04 |

첫 신규 crash(known 제외)는 "발견 k/n(run 수)"와 발견된 실행의 **중앙값**으로 보고한다 (D18 ⑦; 평균·표준편차·유의성 검정 없음).
신규 = known 제외 전체 finding 클래스 (D18 ⑥ 클래스 구분은 아직 미반영).
`first_crash_s`(known 포함)는 참고용이며 JSON `aggregated` 에는 이전처럼 평균·표준편차(발견된 실행만)가 남아 있다. 미발견 실행은 0초나 예산값으로 대체하지 않는다.
각 실행의 관측 시간은 rows/CSV의 wall_s에 남긴다. 첫 crash 보고 방식은 D18 ⑦ 로 확정.

## Baseline delta (arm 평균 − baseline 평균)

| arm | target | valid ratio | line %p | branch %p | func %p | unique crash | new crash |
|---|---|---|---|---|---|---|---|
| field-aware | `mac_ul_sch` | -0.0246 | – | – | – | +0 | +0 |
| passthrough | `mac_ul_sch` | -0.0036 | – | – | – | +0 | +0 |

unique crash = stack_hash 기준 (minimization 전). exec/s = 케이스 / 재시작 포함 wall-clock.
