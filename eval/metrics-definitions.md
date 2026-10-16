# 지표 정의서 (R4)

> 갱신: 2026-10-16 (R1 실측 #15·#16·#17·#18 반영). 값·정책 중 decision-log 기록 전인 것은 "(제안)"으로 표시.

| 지표 | 정의 | 측정 시점 |
|---|---|---|
| Valid ratio | 하니스가 파서 판정 직후 호출하는 `count_input(ok)`에서 `ok == true`인 케이스 수 / 전체 케이스 수. `ok` = 파서가 오류 없이 PDU(헤더)를 파싱함. MAC·RLC, 두 arm 모두 같은 기준 | M3부터 |
| Exec/s | 초당 처리 케이스 수(mutation·실행·판정 전체 포함, 크래시 재시작 시간 포함 wall-clock). skip 정책(ON/OFF)을 반드시 함께 표기 | M4 예비 수치 |
| Coverage | llvm-cov line/branch/function/region. 분모는 하니스별 타깃 파일 목록 기준 %를 주 지표로, lib/mac·lib/rlc 디렉터리 기준 %는 참고용으로 함께 기록(전체 OCUDU 아님). libFuzzer cov/ft는 노이즈 판단·진행 추이용 보조 | M3~M5 |
| Unique crash | 자동 집계: stack_hash 기준 dedup 후 종류 수(known 시그니처 제외). 원인 규명: root cause 묶음 수를 수동 컬럼으로 별도 보고 | M4 이후 |
| 첫 crash 시각 | 실험 시작부터 첫 unique crash(known 제외)까지의 wall-clock. 없으면 "미발견(예산 소진)" | M4 이후 |
| 재현율 | 우리 crash 중 OCUDU 기존 테스트/OSS-Fuzz로 재현되는 비율(%) | M6 |
| Baseline delta | field-aware 지표 − default 바이트 변형 지표(libFuzzer 기본 mutation), coverage·crash·valid ratio 각각. 5회 반복의 평균±표준편차·범위로 표기, 타깃별로 따로 보고(타깃 간 합산 평균은 내지 않음) | M6 |

## 설계 근거
- Coverage는 MAC/RLC 파일로 스코프 한정 — 전체 OCUDU 기준이면 비중 희석돼 숫자가 작아 보임. 한 단계 더 나아가 하니스별 타깃 파일 기준을 주 지표로 쓴다: 파서 하니스가 닿을 수 없는 파일이 분모에 섞이면 절대값 해석이 왜곡되기 때문
- Coverage가 시드만으로 포화하는 타깃(RLC UM/AM data, #16)은 이 지표로 arm을 가르지 않고 첫 crash 시각·unique crash로 판정
- Exec/s와 valid ratio를 분리 측정 — 처리량 높아도 valid ratio 낮으면 "빠르지만 대부분 버려지는" 파이프라인
- Valid ratio의 ok=true는 "구조적으로 파싱 가능"이지 "의미상 정상"이 아님 → 타깃 간 절대값 비교는 하지 않고 arm 간 비교에만 사용
- Unique crash는 "몇 개 찾았나"가 아니라 "root cause 몇 종류인가"로 발표 — minimization(엔진 기능)과 triage(직접 분석)는 다른 작업. stack_hash는 1차 자동 집계일 뿐, 같은 원인이 다른 해시로 중복 집계될 수 있어 원인 묶음을 별도로 둠
- known 크래시(#15 known_signatures)는 unique crash에 넣지 않고 적중 횟수·첫 적중 시각을 arm별로 따로 기록. 원인 불명 UE 종료는 규명 전까지 성과로 집계하지 않음
- Baseline delta 통계: 5 vs 5이면 Mann-Whitney 정확검정의 최소 양측 p ≈ 0.008로 유의성 판단 가능, 3 vs 3은 최소 p = 0.1이라 유의성을 주장하지 않음
