# Baseline 설계 (R4)

목적: 두 비교 축으로 "왜 이렇게 설계했나"를 정량 증명.

## 축 1 — libFuzzer 기본 바이트 mutation vs field-aware mutation
(둘 다 동일 coverage-guided 엔진 위에서 비교 — "coverage feedback 없는 순수 랜덤 대비"라고 쓰면 틀림)

| 항목 | 설정 |
|---|---|
| 비교 대상 | (a) libFuzzer 기본 바이트 단위 mutation (b) field-aware mutation(schemas/config_schema.json 기반) — 둘 다 coverage feedback을 받는 동일 엔진 |
| 고정 조건 | 동일 seed corpus, 동일 실행 시간(또는 동일 케이스 수) |
| 측정 지표 | valid ratio, unique crash 수, coverage(line/branch), 첫 crash까지 걸린 시간 |
| 가설 | field-aware가 같은 시간 내 valid ratio·coverage·crash 발견 모두 우세 — "파서 앞단 즉시 discard" 회피 여부가 관건 |
| 위험 | random이 우연히 먼저 터지는 case 존재 가능 → 반복 실행(N회) 후 평균·분산으로 판단, 1회 비교는 근거로 못 씀 |

## 축 2 — 우리 crash를 오픈소스가 잡아내나

| 항목 | 설정 |
|---|---|
| 절차 | 우리가 찾은 crash 입력을 (1) OCUDU 기존 유닛테스트로 재현 시도 (2) OSS-Fuzz 공개 corpus/integration 있으면 대조 |
| 측정 | 재현율(%) = 우리 crash 중 기존 인프라로 잡히는 비율 |
| 해석 | 재현율 낮음 → 우리 접근이 기존 테스트가 못 보는 영역을 본다는 증거. 높음 → 결과가 새롭지 않다는 뜻, 발표 프레이밍 주의 |
| 선행조건 | M6 이전엔 불가 — crash 자체가 M3~M4에서 나와야 함 |

## 측정 조건 고정
- 동일 머신, 동일 sanitizer 빌드
- 동일 corpus로 시작해서 갈라지게
- 최소 3회 실행 평균(분산 보고)
- crash dedup: ASan stack hash 기준, minimization 후 집계
- "원인 불명 UE 종료"는 root cause 규명 전까지 unique crash로 집계 안 함

## 실행 파라미터 (R1 실측 반영, 2026-10-14) — 초안, decision-log 기록 전

### 왜 케이스 수에서 시간으로 바꿨나
R1 실측(#15, #18): RLC 52K~429K exec/s, MAC 8,174 exec/s(known 크래시 skip 시 78,436).
이전 초안의 100,000 케이스는 RLC에서 0.4~0.7초라 실험이 성립하지 않는다. 예산 단위를 시간으로 한다.

### 실험 규모
| 항목 | M4 예비 | M6 본 실험 |
|---|---|---|
| 예산 | 타깃·arm당 10분 | 타깃·arm당 10분 |
| 반복 | 1회 | 5회 |
| 타깃 | MAC 1 + RLC 6 = 7개 | 동일 |
| arm | default 바이트 변형 vs field-aware | 동일 |
| 총 소요(순차) | 7×2×10분 = 140분 | 7×2×5×10분 = 700분(약 11.7시간) |

- 연장 규칙: 10분 시점에도 coverage가 계속 오르는 타깃만 연장하되, 두 arm에 동일하게 적용한다.
- 값은 R1 머신 기준 잠정치. 머신·코어 수가 확정되면 재계산한다.

### 공정성 규칙 (두 arm 공통)
1. 동일 seed 목록, 동일 시간 예산, 동일 머신, arm 순차 실행(exec/s 오염 방지)
2. MAC의 known 크래시 skip 정책은 두 arm 모두 동일하게 적용(제안: ON). R2 동의 + decision-log 대기.
   known 적중 횟수·첫 적중 시각은 arm별로 기록한다.
3. field-aware arm이 기본 바이트 변형(LLVMFuzzerMutate)으로 되돌아가는 비율 p를 고정하고 기록한다.
   p 값은 R2의 mutator 구현 후 확정한다. 기록하지 않으면 두 arm 차이를 'mutation 전략'만의 효과라고 주장할 수 없다.
4. 난수는 libFuzzer가 넘기는 Seed로만 초기화한다(결정론, #7 질문 3).

### 통계 보고
- 5회 반복: 평균 ± 표준편차 + 최솟값~최댓값을 함께 표기한다.
- 5 vs 5이면 Mann-Whitney 정확검정의 최소 양측 p ≈ 0.008로 유의성 판단이 가능하다.
  (3 vs 3은 최소 p = 0.1이라 유의성을 주장할 수 없다.)

### 포화 타깃 처리
RLC UM/AM data는 시드만으로 coverage가 포화한다(#16). 이 타깃은 coverage 차이로 arm을 가릴 수 없으므로
첫 crash 시각·unique crash 수로 판정한다. 최종 판정 지표는 회의에서 확정한다.

### 축2(재현율)
M2 회의에서 시간 부족 시 축2부터 자르기로 한 원칙 유지. 자르면 이 절의 축2 관련 행을 삭제한다.
