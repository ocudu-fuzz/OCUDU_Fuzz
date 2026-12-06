# eval/results — 실험 결과

공식 실행은 모두 공식 Docker 머신에서 했다(D28). 폴더마다 실행 메모(`run-memo.md`), 지표(`metrics.md`·`metrics.csv`), 실행 설정 기록(`experiment.json`), 정상 종료 확인(`check-*.json`)이 있다.
segment 로그·corpus·profdata 같은 원본 데이터는 GitHub 릴리스에 있다.

| 폴더 | 실험 | 원본 데이터 |
|---|---|---|
| [`m4-20261031/`](m4-20261031/) | M4 예비 배치: 7타깃 × baseline/FA × 1회 × 600초 (+ passthrough) | — |
| [`m6-axis1-20261123/`](m6-axis1-20261123/) | M6 축1: 7타깃 × baseline/FA × 5회 × 600초, coverage 포함 | 릴리스 `data-m6-axis1-20261123` |
| [`m6-repro-20261123/`](m6-repro-20261123/) | M6 재현축: MAC 1타깃 × baseline/FA/passthrough × 20회 × 120초, 조건 A(시드 13개)·B(Long BSR 시드 2개 제외) | 릴리스 `data-m6-repro-20261123` |

공통 조건: OCUDU `ef6f83ce`, 실험 기준 커밋 `2b940c2`, FA 비율 50(blend, D25). 축1은 skip-known ON 빌드, 재현축은 skip-known OFF 빌드(알려진 crash가 정답지).
설정 파일(`runner/experiments/*.json`)은 실행 뒤 `note` 문구만 고쳤다. 실행에 쓴 값은 각 폴더의 `experiment.json`이 기록이다.

## M6 축1 — baseline vs FA (7타깃, 5회 × 600초)

출처: [`m6-axis1-20261123/metrics.md`](m6-axis1-20261123/metrics.md)

- **신규 crash: 두 arm 모두 0/5** (7타깃 전부). 70개 run 모두 class `ok`.
- **최종 coverage(line·branch·function): 7타깃 모두 두 arm이 같고 5회 사이 편차도 0.** 작은 단일 PDU 파서는 600초 안에 포화한다(D30과 같은 결론).
- exec/s는 FA가 낮다. MAC 74,695 → 18,636, AM STATUS 약 8만 → 약 1.5만, data 타깃은 약 45만 → 약 40만 (평균).
- valid ratio 차이(FA − baseline)는 −0.094(MAC) ~ +0.126(AM STATUS sn18).

해석: 이 조건(작은 파서, 600초)에서는 최종 coverage와 신규 crash로 두 arm을 구분할 수 없다. 그래서 FA 효과는 아래 재현축으로 본다(D31).

## M6 재현축 — 알려진 crash에 얼마나 빨리 닿는가 (MAC, 20회 × 120초)

출처: `m6-repro-20261123/cond{A,B}/repro-analysis.md` (`python3 eval/repro_analysis.py <실험 폴더> --budget-s 120`으로 원본 데이터에서 다시 계산)
지표 = 첫 적중까지 누적 실행 수 중앙값(시각은 모든 arm이 0.3초 안이라 구분력이 낮다). 검정 = log-rank(중단 반영), 참고로 Mann-Whitney.

| 조건 | 정답지 | baseline | field-aware | passthrough | baseline vs FA log-rank p (실행 수) |
|---|---|---|---|---|---|
| A (시드 13개) | MAC-LBSR-A | 4,480 | **1,516** | 3,738 | 8.7e-05 |
| A | MAC-LBSR-B | 3,227 | **939** | 3,890 | 0.018 |
| B (Long BSR 시드 제외) | MAC-LBSR-A | 5,500 | 3,614 | 6,113 | 0.28 |
| B | MAC-LBSR-B | 7,659 | 5,432 | 7,075 | 0.061 |

- 모든 arm·조건에서 20/20 적중. 신규 crash 0.
- 조건 A에서 FA는 baseline보다 적은 실행 수로 두 정답지에 닿았고 차이는 유의했다. passthrough(FA 바이너리, FA 비율 0)는 baseline과 비슷해서, 차이는 바이너리가 아니라 변형 전략에서 온 것으로 본다.
- 조건 B(Long BSR 시드를 뺀 ablation)에서는 FA 쪽 중앙값이 여전히 작지만 유의하지 않다(LBSR-A p=0.28, LBSR-B p=0.061). 즉 조건 A의 효과 일부는 Long BSR 시드에 기대고 있다.
- 한계: MAC 한 타깃, 알려진 crash 2개가 정답지다. 정답지 편향(스키마의 L 필드 경계값 연산자) 논의는 [repro-axis-design.md](../repro-axis-design.md)와 D34.
