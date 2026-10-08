# 지표 정의서 (R4)

| 지표 | 정의 | 측정 시점 |
|---|---|---|
| Valid ratio | mutation된 입력 중 파서 초기 검증을 통과해 타깃 함수까지 도달한 비율 | M3부터 |
| Exec/s | 초당 처리 케이스 수(mutation·실행·판정 전체 포함) | M4 예비 수치 |
| Coverage | line/branch/function, llvm-cov 기준, MAC/RLC 대상 파일 한정(전체 OCUDU 아님) | M3~M5 |
| Unique crash | ASan/UBSan stack hash dedup 후 crash 종류 수(minimization 적용) | M4 이후 |
| 재현율 | 우리 crash 중 OCUDU 기존 테스트/OSS-Fuzz로 재현되는 비율(%) | M6 |
| Baseline delta | field-aware 지표 − random 지표, coverage·crash·valid ratio 각각 | M6 |

## 설계 근거
- Coverage는 MAC/RLC 파일로 스코프 한정 — 전체 OCUDU 기준이면 비중 희석돼 숫자가 작아 보임
- Exec/s와 valid ratio를 분리 측정 — 처리량 높아도 valid ratio 낮으면 "빠르지만 대부분 버려지는" 파이프라인
- Unique crash는 "몇 개 찾았나"가 아니라 "root cause 몇 종류인가"로 발표 — minimization(엔진 기능)과 triage(직접 분석)는 다른 작업
