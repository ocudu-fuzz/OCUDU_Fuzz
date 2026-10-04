# R4 State·Config + 평가

담당: R4 (@yjudy0531)

## 범위
- 5G NR state 모델 (S1~S4), config 축
- baseline 설계(A-10), 지표 정의(A-09)
- 중간·최종 발표, 최종 보고서

## baseline 설계 — 완료한 것 (A-10)

| 항목 | 내용 |
|---|---|
| 비교 축 설계 | 축1(mutation 전략 비교) + 축2(재현율) 구조, 각각 측정 지표·해석 방향까지 |
| 측정 조건 고정 | 동일 머신·sanitizer, 동일 seed, 3회 반복, crash dedup 기준 |
| 용어 정합성 | "coverage-guided 엔진 위 mutation 전략 비교"로 정의 (R3 요청 반영) — "coverage feedback 없는 순수 랜덤 대비"라고 쓰지 않음 |
| 실행 파라미터 초안 | M4 1만 케이스, M6 10만 케이스×3회 — R1 exec/s 실측 전 추정치 |
| 지표 정의 | valid ratio, exec/s, coverage(MAC/RLC 대상 파일 한정), unique crash(root cause 기준), 재현율, delta |

## 앞으로 해야 할 것
선행조건(누가 무엇을 풀어줘야 하는지)은 [milestones.md — 누가 누구를 기다리나](../../milestones.md) 참고.

## 산출물
[OWNERS.md](../../OWNERS.md) B표 A-02, A-09, A-10.
