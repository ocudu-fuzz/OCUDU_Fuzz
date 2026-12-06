# 재현축 결과: m6-repro-mac-20261123-025856 (run 60개, eval/repro_analysis.py --budget-s 120)

### MAC-LBSR-A

| arm | 발견 k/n | 시각 중앙값(s) | 누적 실행 수 중앙값 | 시각 불명 |
|---|---|---|---|---|
| baseline | 20/20 | 0.235 | 4480 | 0 |
| field-aware | 20/20 | 0.12 | 1516 | 0 |
| passthrough | 20/20 | 0.175 | 3738 | 0 |

- baseline vs field-aware
- log-rank p (실행 수, 중단 반영): 8.72e-05
- log-rank p (시각, 중단 반영): 0.432
- Mann-Whitney p (발견 run 만, 실행 수, 참고): 7.41e-05

### MAC-LBSR-B

| arm | 발견 k/n | 시각 중앙값(s) | 누적 실행 수 중앙값 | 시각 불명 |
|---|---|---|---|---|
| baseline | 20/20 | 0.12 | 3227 | 0 |
| field-aware | 20/20 | 0.23 | 939 | 0 |
| passthrough | 20/20 | 0.2 | 3890 | 0 |

- baseline vs field-aware
- log-rank p (실행 수, 중단 반영): 0.0183
- log-rank p (시각, 중단 반영): 0.0598
- Mann-Whitney p (발견 run 만, 실행 수, 참고): 0.0133
