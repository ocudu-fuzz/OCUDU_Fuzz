# m6-axis1 — 5회 반복 (valid·exec/s·coverage 등은 평균 ± 표준편차, 첫 crash 는 발견 k/n · 중앙값)

| arm | target | valid ratio | fallback ratio | exec/s | line % | branch % | func % | unique crash (new/known) | 첫 신규 crash: 발견 k/n · 중앙값 (s) | 첫 crash (known 포함, 참고) 중앙값 (s) |
|---|---|---|---|---|---|---|---|---|---|---|
| baseline | `mac_ul_sch` | 0.342 ± 0.024 | – | 74695 ± 8008 | 78.8 ± 0.0 | 60.5 ± 0.0 | 65.0 ± 0.0 | 0.0 ± 0.0 (0.0 ± 0.0/0.0 ± 0.0) | 0/5 · – | – |
| baseline | `rlc_am_data_sn12` | 0.744 ± 0.005 | – | 450812 ± 9961 | 27.2 ± 0.0 | 46.7 ± 0.0 | 18.2 ± 0.0 | 0.0 ± 0.0 (0.0 ± 0.0/0.0 ± 0.0) | 0/5 · – | – |
| baseline | `rlc_am_data_sn18` | 0.504 ± 0.018 | – | 450673 ± 5576 | 33.1 ± 0.0 | 60.0 ± 0.0 | 18.2 ± 0.0 | 0.0 ± 0.0 (0.0 ± 0.0/0.0 ± 0.0) | 0/5 · – | – |
| baseline | `rlc_am_status_sn12` | 0.423 ± 0.040 | – | 77459 ± 8747 | 33.6 ± 0.0 | 44.9 ± 0.0 | 40.0 ± 0.0 | 0.0 ± 0.0 (0.0 ± 0.0/0.0 ± 0.0) | 0/5 · – | – |
| baseline | `rlc_am_status_sn18` | 0.330 ± 0.045 | – | 83652 ± 30195 | 34.2 ± 0.0 | 44.9 ± 0.0 | 40.0 ± 0.0 | 0.0 ± 0.0 (0.0 ± 0.0/0.0 ± 0.0) | 0/5 · – | – |
| baseline | `rlc_um_data_sn12` | 0.492 ± 0.011 | – | 444249 ± 5982 | 41.9 ± 0.0 | 71.0 ± 0.0 | 40.0 ± 0.0 | 0.0 ± 0.0 (0.0 ± 0.0/0.0 ± 0.0) | 0/5 · – | – |
| baseline | `rlc_um_data_sn6` | 0.588 ± 0.017 | – | 453453 ± 7866 | 30.2 ± 0.0 | 47.4 ± 0.0 | 40.0 ± 0.0 | 0.0 ± 0.0 (0.0 ± 0.0/0.0 ± 0.0) | 0/5 · – | – |
| field-aware | `mac_ul_sch` | 0.248 ± 0.026 | – | 18636 ± 4698 | 78.8 ± 0.0 | 60.5 ± 0.0 | 65.0 ± 0.0 | 0.0 ± 0.0 (0.0 ± 0.0/0.0 ± 0.0) | 0/5 · – | – |
| field-aware | `rlc_am_data_sn12` | 0.690 ± 0.005 | – | 400255 ± 6353 | 27.2 ± 0.0 | 46.7 ± 0.0 | 18.2 ± 0.0 | 0.0 ± 0.0 (0.0 ± 0.0/0.0 ± 0.0) | 0/5 · – | – |
| field-aware | `rlc_am_data_sn18` | 0.492 ± 0.009 | – | 396057 ± 2840 | 33.1 ± 0.0 | 60.0 ± 0.0 | 18.2 ± 0.0 | 0.0 ± 0.0 (0.0 ± 0.0/0.0 ± 0.0) | 0/5 · – | – |
| field-aware | `rlc_am_status_sn12` | 0.489 ± 0.053 | – | 14718 ± 2956 | 33.6 ± 0.0 | 44.9 ± 0.0 | 40.0 ± 0.0 | 0.0 ± 0.0 (0.0 ± 0.0/0.0 ± 0.0) | 0/5 · – | – |
| field-aware | `rlc_am_status_sn18` | 0.456 ± 0.036 | – | 16819 ± 5313 | 34.2 ± 0.0 | 44.9 ± 0.0 | 40.0 ± 0.0 | 0.0 ± 0.0 (0.0 ± 0.0/0.0 ± 0.0) | 0/5 · – | – |
| field-aware | `rlc_um_data_sn12` | 0.516 ± 0.006 | – | 405797 ± 7752 | 41.9 ± 0.0 | 71.0 ± 0.0 | 40.0 ± 0.0 | 0.0 ± 0.0 (0.0 ± 0.0/0.0 ± 0.0) | 0/5 · – | – |
| field-aware | `rlc_um_data_sn6` | 0.604 ± 0.016 | – | 414230 ± 8594 | 30.2 ± 0.0 | 47.4 ± 0.0 | 40.0 ± 0.0 | 0.0 ± 0.0 (0.0 ± 0.0/0.0 ± 0.0) | 0/5 · – | – |

## 재현 정보

- libFuzzer `-seed`: rep0 = 6000, rep1 = 1006000, rep2 = 2006000, rep3 = 3006000, rep4 = 4006000 (rep 안에서 모든 arm 동일, 재시작 n 번째 segment 는 seed+n)
- 초기 시드 corpus sha256: `mac_ul_sch` de2df358845a, `rlc_am_data_sn12` 7691da4c4170, `rlc_am_data_sn18` 59dd2388ea36, `rlc_am_status_sn12` 7c2473db43eb, `rlc_am_status_sn18` e53eb54eb060, `rlc_um_data_sn12` e81cea9c035f, `rlc_um_data_sn6` 7ce730aa3570

## 발견 여부와 관측 시간

| arm | target | 실행 수 | crash 발견 / 미발견 | 신규 crash 발견 / 미발견 | 관측 시간 (s) |
|---|---|---|---|---|---|
| baseline | `mac_ul_sch` | 5 | 0 / 5 | 0 / 5 | 600.23 ± 0.02 |
| baseline | `rlc_am_data_sn12` | 5 | 0 / 5 | 0 / 5 | 600.39 ± 0.02 |
| baseline | `rlc_am_data_sn18` | 5 | 0 / 5 | 0 / 5 | 600.34 ± 0.01 |
| baseline | `rlc_am_status_sn12` | 5 | 0 / 5 | 0 / 5 | 600.16 ± 0.01 |
| baseline | `rlc_am_status_sn18` | 5 | 0 / 5 | 0 / 5 | 600.15 ± 0.00 |
| baseline | `rlc_um_data_sn12` | 5 | 0 / 5 | 0 / 5 | 600.38 ± 0.01 |
| baseline | `rlc_um_data_sn6` | 5 | 0 / 5 | 0 / 5 | 600.39 ± 0.01 |
| field-aware | `mac_ul_sch` | 5 | 0 / 5 | 0 / 5 | 600.18 ± 0.02 |
| field-aware | `rlc_am_data_sn12` | 5 | 0 / 5 | 0 / 5 | 600.41 ± 0.02 |
| field-aware | `rlc_am_data_sn18` | 5 | 0 / 5 | 0 / 5 | 600.39 ± 0.02 |
| field-aware | `rlc_am_status_sn12` | 5 | 0 / 5 | 0 / 5 | 600.14 ± 0.02 |
| field-aware | `rlc_am_status_sn18` | 5 | 0 / 5 | 0 / 5 | 600.15 ± 0.02 |
| field-aware | `rlc_um_data_sn12` | 5 | 0 / 5 | 0 / 5 | 600.40 ± 0.01 |
| field-aware | `rlc_um_data_sn6` | 5 | 0 / 5 | 0 / 5 | 600.41 ± 0.02 |

첫 신규 crash(known 제외)는 "발견 k/n(run 수)"와 발견된 실행의 **중앙값**으로 보고한다 (D18 ⑦; 평균·표준편차·유의성 검정 없음).
신규 = known 제외 전체 finding 클래스 (D18 ⑥ 클래스 구분은 아직 미반영).
`first_crash_s`(known 포함)는 참고용이며 JSON `aggregated` 에는 이전처럼 평균·표준편차(발견된 실행만)가 남아 있다. 미발견 실행은 0초나 예산값으로 대체하지 않는다.
각 실행의 관측 시간은 rows/CSV의 wall_s에 남긴다. 첫 crash 보고 방식은 D18 ⑦ 로 확정.

## Baseline delta (arm 평균 − baseline 평균)

| arm | target | valid ratio | line %p | branch %p | func %p | unique crash | new crash |
|---|---|---|---|---|---|---|---|
| field-aware | `mac_ul_sch` | -0.094 | +0 | +0 | +0 | +0 | +0 |
| field-aware | `rlc_am_data_sn12` | -0.0537 | +0 | +0 | +0 | +0 | +0 |
| field-aware | `rlc_am_data_sn18` | -0.0117 | +0 | +0 | +0 | +0 | +0 |
| field-aware | `rlc_am_status_sn12` | +0.0664 | +0 | +0 | +0 | +0 | +0 |
| field-aware | `rlc_am_status_sn18` | +0.126 | +0 | +0 | +0 | +0 | +0 |
| field-aware | `rlc_um_data_sn12` | +0.0234 | +0 | +0 | +0 | +0 | +0 |
| field-aware | `rlc_um_data_sn6` | +0.0158 | +0 | +0 | +0 | +0 | +0 |

unique crash = stack_hash 기준 (minimization 전). exec/s = 케이스 / 재시작 포함 wall-clock.
