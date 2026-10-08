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

## 실행 파라미터

### M4 예비 실험
| 항목 | 값 | 근거 |
|---|---|---|
| 케이스 수 | 10,000 / run | M4 "수천~수만" 하한 근처 |
| 반복 | 1회 | 예비 수치는 재현성보다 파이프라인 동작 확인 목적 |
| 대상 | MAC 단독(RLC는 M3 완료 시점 따라 추가) | |
| 측정 | valid ratio, exec/s | |

### M6 본 실험
| 항목 | 값 | 근거 |
|---|---:|---|
| 케이스 수 | 최소 100,000 / run | M4의 10배 이상 |
| 반복 | 3회(평균+분산) | 1회 비교는 근거 불가 |
| 대상 | MAC + RLC | M5 통합 완료 전제 |
| 축1 규모 | 각 3회 × 100K = 총 600K | |
| 축2 규모 | 축1 unique crash 전체, 1회성 | |
| 환경 | 동일 머신 단독 실행 | exec/s 오염 방지 |

**주의**: 위 숫자는 R1 실제 exec/s 나오기 전 임의값 — 실측치 확보 즉시 재계산.
