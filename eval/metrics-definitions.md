# 지표 정의서 (R4)

> 갱신: 2026-11-02 (D27~D33 반영: 재현축·triage 단계·fallback/fa_pick 분리, M4 결과 반영). 컬럼명은 runner/metrics.py 기준. 값·정책 중 decision-log 기록 전인 것은 "(제안)"으로 표시.

| 지표 | 정의 | 측정 시점 |
|---|---|---|
| Valid ratio | 하니스가 파서 판정 직후 호출하는 `count_input(ok)`에서 `ok == true`인 케이스 수 / 전체 케이스 수. `ok` = 파서가 오류 없이 PDU(헤더)를 파싱함. MAC·RLC, 두 arm 모두 같은 기준 | M3부터 |
| Exec/s | 초당 처리 케이스 수(mutation·실행·판정 전체 포함, 크래시 재시작 시간 포함 wall-clock). skip 정책(ON/OFF)을 반드시 함께 표기 | M4 예비 수치 |
| Coverage | llvm-cov line/branch/function/region. 분모는 하니스별 타깃 파일 목록 기준 %를 주 지표로, lib/mac·lib/rlc 디렉터리 기준 %는 참고용으로 함께 기록(전체 OCUDU 아님). libFuzzer cov/ft는 노이즈 판단·진행 추이용 보조이며, "coverage가 같다"고 쓸 때는 어느 기준인지 밝힌다(M4: llvm-cov는 7타깃 모두 같고 libFuzzer cov는 STATUS SN18만 달랐다) | M3~M5 |
| Unique crash | 자동 집계: **최소화 전 stack_hash** 기준 dedup 후 종류 수(known 시그니처 제외). "신규" 대표 지표는 sanitizer·abort·deadly_signal 클래스만 센다. timeout·oom·leak·target_exited·libfuzzer는 합산하지 않고 "기타 finding" 열로 따로 보고한다. 원인 규명: root cause 묶음 수를 수동 컬럼으로 별도 보고 | M4 이후 |
| 기타 finding | 신규(known 제외)이지만 sanitizer·abort·deadly_signal이 아닌 클래스(timeout, oom, leak, target_exited, libfuzzer)의 stack_hash 기준 종류 수. 대표 지표와 합산하지 않고 클래스별로 나눠 적는다. 러너 구현(#42)은 아직 클래스 구분이 미반영이라 R4가 수동으로 나눈다. 클래스 의미는 R1 확인 대기 | M4 이후 |
| Triage 단계 (D32) | crash마다 ①발견(sanitizer) ②재현(3/3 + stack_hash) ③원인(코드 근거) ④도달성(악성 UE가 실제 UL로 그 입력을 보낼 수 있는가, 하니스가 production 필터를 우회하지 않았는가) ⑤영향(DoS·R/W 범위) 중 어디까지 확인했는지를 적는다. '취약점'이라는 호칭은 ⑤까지 확인한 crash에만 쓴다. 수동 컬럼 | crash 발견 시 |
| 첫 crash 시각 (D18⑦) | skip-known ON 실험에서 실험 시작부터 첫 신규 crash(known 제외)까지의 wall-clock. metrics.csv의 `first_new_crash_s`를 쓴다(known 포함 `first_crash_s`는 이 실험에서는 참고용). 미발견 run은 0초나 예산값으로 대체하지 않고 값을 비워 둔다. 보고는 "발견 k/n(run 수)"와 발견된 run의 중앙값으로 하며, 평균·표준편차·유의성 검정은 하지 않는다 | M4 이후 |
| Known crash 도달 시간·exec 수 (재현축 ③, D28·D31) (제안) | skip-known OFF 빌드에서 동결 known 시그니처(MAC-LBSR-A·B)에 처음 적중하기까지의 wall-clock과 exec 수. 같은 실험 안에서 arm(baseline·FA·필요 시 passthrough)별로 비교한다. 시간은 `first_crash_s`(known 포함)를 쓰되 정답지 시그니처의 첫 적중 시각으로 한정해야 하므로 시그니처별 시각은 results.jsonl 기준으로 집계한다(R1 확인). exec 수 열은 아직 없다(`cases`는 run 전체 합) — R1 확인 필요. 시간은 exec/s 차이를 포함하고 exec 수는 속도와 무관한 mutation 효율이므로 둘을 함께 적는다. 미도달 run은 예산값으로 대체하지 않고 "도달 k/n + 도달한 run의 중앙값 + 개별 값"으로 보고한다. 파일럿(1회)은 값만 제시한다 | 중간발표 전 MAC 파일럿, M6 |
| 포화 도달 시각 (D28, 제안, 재현축보다 후순위(D31)) | run의 libFuzzer 로그에서 마지막 `NEW cov` 이벤트의 시각과 그때까지의 exec 수. 예산 안에서 coverage가 계속 오르던 run은 포화하지 않은 것으로 표기하고 예산값으로 대체하지 않는다. 로그에서 cov 시계열을 뽑을 수 있는지 R1 확인 필요 | M6 |
| Fallback 비율 p (D21·D33) | FA를 시도했으나 적용하지 못해 libFuzzer 기본 변형으로 넘긴 `mutate()` 호출 수 / 전체 `mutate()` 호출 수(FA 실패율). blend(D25)가 설계상 기본 변형을 고른 호출은 포함하지 않는다. FA arm에만 해당. 카운터는 `count_mutation` 이관(D21, R2 MAC·R3 RLC)으로 기록하고 metrics.csv의 `fallback_ratio` 열에 남긴다(정의는 R4, 열은 R1). 이관 전 배치(M4)는 "미집계"로 표기한다. 현재 구현(#51)은 blend 호출도 fallback으로 세므로 그 값은 해석하지 않는다 | 이관 후 |
| FA 혼합 비율 `fa_pick_ratio` (D33) | blend(D25)가 설계상 기본 변형을 고른 호출의 비율. `fallback_ratio`와 합산하지 않는다. 합치면 blend는 약 0.5로 고정돼 지표 의미가 없어진다. 실행 조건 확인용 값이고 arm 비교 지표는 아니다. 열 이름과 달리 "기본 변형을 고른 비율"로 정의돼 있어(D33) 값의 방향은 R1·R2 확인 필요 | 이관 후 |
| FA arm 유효성 (제안) | FA run이 실제로 field-aware로 돌았는지 확인하는 조건. (1) 러너 로그에 `[ocudu_mutate] MAC schema: <경로> sha256=<앞12>`가 1회 있고 run.json에 스키마 경로·해시가 기록됨 (2) `fallback_ratio`가 기록됨 (3) fallback_ratio가 사전에 정한 상한 이하(상한 값은 이관 후 첫 실측을 보고 정함). 하나라도 어긋나면 그 run은 FA 비교에서 제외하고 사유를 적는다. 단 (2)(3)은 카운터 이관 전에는 적용하지 않고 (1)만 적용한다(해당 run은 "fallback 미집계"로 표기). M6부터는 run.json 기록이 없는 FA run을 제외한다(D27) | field-aware 연결 후 |
| 기존 테스트 재현율 (축 2) | 우리 crash 중 OCUDU 기존 테스트/OSS-Fuzz로 재현되는 비율(%). 재현축 ③(known crash 도달 시간)과는 다른 실험이다 | M6 |
| Baseline delta | field-aware 지표 − default 바이트 변형 지표(libFuzzer 기본 mutation). coverage·crash·valid ratio 각각, 재현축 도달 시간·exec 수. 5회 반복의 평균±표준편차·범위로 표기(재현축은 위의 k/n + 중앙값 규칙), 타깃별로 따로 보고(타깃 간 합산 평균은 내지 않음) | M6 |

## 설계 근거
- Coverage는 MAC/RLC 파일로 스코프 한정 — 전체 OCUDU 기준이면 비중 희석돼 숫자가 작아 보임. 한 단계 더 나아가 하니스별 타깃 파일 기준을 주 지표로 쓴다: 파서 하니스가 닿을 수 없는 파일이 분모에 섞이면 절대값 해석이 왜곡되기 때문
- M4에서 7타깃 모두 llvm-cov coverage가 두 arm 같고 신규 crash가 0건이었다(D27·D30). 이 파서들은 coverage·신규 crash로 arm을 가를 수 없으므로 arm 판정은 재현축(D31)에서 한다
- Exec/s와 valid ratio를 분리 측정 — 처리량 높아도 valid ratio 낮으면 "빠르지만 대부분 버려지는" 파이프라인
- Valid ratio의 ok=true는 "구조적으로 파싱 가능"이지 "의미상 정상"이 아님 → 타깃 간 절대값 비교는 하지 않고 arm 간 비교에만 사용
- Unique crash는 "몇 개 찾았나"가 아니라 "root cause 몇 종류인가"로 발표 — minimization(엔진 기능)과 triage(직접 분석)는 다른 작업. stack_hash는 1차 자동 집계일 뿐, 같은 원인이 다른 해시로 중복 집계될 수 있어 원인 묶음을 별도로 둠
- Triage 단계를 기록하는 이유(D32): 같은 "crash"라도 sanitizer가 잡은 것(①)과 실제 공격자가 도달해 영향을 주는 것(⑤)은 의미가 다르다. 하니스가 production의 입력 필터를 우회했다면 ④에서 걸러진다
- known 크래시(#15 known_signatures)는 skip-known ON 배치에서는 unique crash에 넣지 않고 적중 횟수·첫 적중 시각을 arm별로 따로 기록한다. 재현축(skip-known OFF)에서는 반대로 known이 정답지이므로 도달 시간·exec 수가 대표 지표다. 두 실험의 해석을 섞지 않는다. 원인 불명 UE 종료는 규명 전까지 성과로 집계하지 않음
- 첫 crash 시각을 신규 기준으로 두는 이유(D18⑦): known 시그니처는 매 run 초반에 즉시 나와서 arm 간 정보가 없다. 미발견 run을 예산값(예: 600초)으로 대체해 평균을 내면 "못 찾음"이 "늦게 찾음"으로 바뀌어 평균이 왜곡되므로, 발견 비율과 발견된 run의 중앙값만 보고한다. 재현축 도달 시간도 같은 규칙을 쓴다
- 재현축에서 시간과 exec 수를 함께 적는 이유(D28): MAC FA의 exec/s는 baseline의 8%였다(M4). 도달 시간만 보면 mutation 전략의 효과와 호출 비용이 섞이고, exec 수는 속도와 무관하게 "몇 번 변형해서 닿았나"를 보여 준다
- 재현축의 한계(제안): known 시그니처는 스키마 작성 이후에 알려진 버그일 수 있다. 스키마 필드 정의 시점과 LBSR 버그 인지 시점을 기록해 두지 않으면 "FA가 알려진 답에 유리하게 만들어졌다"는 반론에 답하기 어렵다
- Fallback 비율을 함께 보고하는 이유: p가 높으면 field-aware arm이 실제로는 기본 변형에 가깝게 돌았다는 뜻이라 두 arm의 차이가 희석된다. 그래서 arm 간 비교 결과를 해석할 때 p를 반드시 같이 적는다
- Unique crash를 최소화 전 해시로 세는 이유(D18): 최소화는 3/3 같은 해시일 때만 채택되므로 해시가 바뀌지 않는다. 최소화는 재현·보고용 산출물이고 집계 기준은 아니다
- timeout·oom·leak 등을 대표 지표에서 빼는 이유: 파서 정확성 버그와 자원 한도 초과는 성격이 달라 한 숫자로 합치면 "크래시 몇 개"의 의미가 흐려진다. 숨기지 않고 별도 열로 둔다
- fallback과 혼합 비율을 나누는 이유(D33): blend(P11, M4 채택: FA 비율 50)는 기본 변형을 설계상 절반 호출한다. 이를 fallback에 합치면 값이 약 0.5로 고정되어 "필드 변형이 안 된 비율"로 읽을 수 없다. 그래서 FA 적용 실패율(`fallback_ratio`)과 설계상 선택 비율(`fa_pick_ratio`)을 별도 열로 둔다. 분리 전 배치(M4)의 값은 해석하지 않는다
- FA arm 유효성을 따로 두는 이유: FA mutator는 스키마를 못 읽으면 조용히 libFuzzer 기본 변형으로 돌아갈 수 있어, 확인 없이는 FA arm이 baseline과 같이 돌아도 알아채기 어렵다. R2가 스키마 경로를 빌드에 고정하고 로드 실패 시 abort하게 했으므로(#50) 로그·run.json 기록이 그 확인 수단이다
- skip-known ON 배치에서 known 적중(FA가 시드에서 known MAC-LBSR-A에 도달한 것 포함)은 FA 동작 확인 근거일 뿐, 신규 crash나 성과로 집계하지 않는다
- Baseline delta 통계: 5 vs 5이면 Mann-Whitney 정확검정의 최소 양측 p ≈ 0.008로 유의성 판단 가능, 3 vs 3은 최소 p = 0.1이라 유의성을 주장하지 않음. 재현축처럼 미도달 run이 생길 수 있는 지표는 검정 방식을 M6 전에 따로 정한다
