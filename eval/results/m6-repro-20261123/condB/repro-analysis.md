# 재현축 결과: m6-repro-mac-20261123-045910 (run 60개, eval/repro_analysis.py --budget-s 120)

### MAC-LBSR-A

| arm | 발견 k/n | 시각 중앙값(s) | 누적 실행 수 중앙값 | 시각 불명 |
|---|---|---|---|---|
| baseline | 20/20 | 0.12 | 5500 | 0 |
| field-aware | 20/20 | 0.195 | 3614 | 0 |
| passthrough | 20/20 | 0.23 | 6113 | 0 |

- baseline vs field-aware
- log-rank p (실행 수, 중단 반영): 0.282
- log-rank p (시각, 중단 반영): 0.948
- Mann-Whitney p (발견 run 만, 실행 수, 참고): 0.176

### MAC-LBSR-B

| arm | 발견 k/n | 시각 중앙값(s) | 누적 실행 수 중앙값 | 시각 불명 |
|---|---|---|---|---|
| baseline | 20/20 | 0.23 | 7659 | 0 |
| field-aware | 20/20 | 0.275 | 5432 | 0 |
| passthrough | 20/20 | 0.17 | 7075 | 0 |

- baseline vs field-aware
- log-rank p (실행 수, 중단 반영): 0.0612
- log-rank p (시각, 중단 반영): 0.124
- Mann-Whitney p (발견 run 만, 실행 수, 참고): 0.0207
