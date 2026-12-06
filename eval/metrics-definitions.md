# 지표 정의서 (평가)

> 갱신: 2026-11-12 (11/09 이후 재정리 반영: 재현축·커버리지 시간축·연산자별 기여도·유의성 추가, 기존 "재현율"은 이름 정리). 이전 갱신 2026-10-28 (D18·D21·D24 반영, FA arm 유효성·blend 해석 추가). 컬럼명은 runner/metrics.py 기준. 값·정책 중 decision-log 기록 전인 것은 "(제안)"으로 표시.
> 용어: 이 문서의 "재현축 지표"(알려진 crash에 arm별로 얼마나 빨리 닿는가)와 "기존 인프라 재현율"(우리 crash를 OCUDU 기존 테스트가 재현하는 비율)은 다른 지표다. 설계는 `eval/repro-axis-design.md`, 집계는 `eval/repro_analysis.py`.

| 지표 | 정의 | 측정 시점 |
|---|---|---|
| Valid ratio | 하니스가 파서 판정 직후 호출하는 `count_input(ok)`에서 `ok == true`인 케이스 수 / 전체 케이스 수. `ok` = 파서가 오류 없이 PDU(헤더)를 파싱함. MAC·RLC, 두 arm 모두 같은 기준. 다중 PDU 시퀀스 하니스(계약 국면 2)는 **PDU 이벤트마다** 호출해 PDU 단위로 센다(D35, 시간 이벤트는 세지 않음). 시퀀스 단위로 세면 어떤 바이트열도 유효 시퀀스라 항상 100%가 된다 | M3부터 |
| Exec/s | 초당 처리 케이스 수(mutation·실행·판정 전체 포함, 크래시 재시작 시간 포함 wall-clock). skip 정책(ON/OFF)을 반드시 함께 표기 | M4 예비 수치 |
| Coverage | llvm-cov line/branch/function/region. 분모는 하니스별 타깃 파일 목록 기준 %를 주 지표로, lib/mac·lib/rlc 디렉터리 기준 %는 참고용으로 함께 기록(전체 OCUDU 아님). libFuzzer cov/ft는 노이즈 판단·진행 추이용 보조 | M3~M5 |
| Unique crash | 자동 집계: **최소화 전 stack_hash** 기준 dedup 후 종류 수(known 시그니처 제외). "신규" 대표 지표는 sanitizer·abort·deadly_signal 클래스만 센다. timeout·oom·leak·target_exited·libfuzzer는 합산하지 않고 "기타 finding" 열로 따로 보고한다. 원인 규명: root cause 묶음 수를 수동 컬럼으로 별도 보고 | M4 이후 |
| 기타 finding | 신규(known 제외)이지만 sanitizer·abort·deadly_signal이 아닌 클래스(timeout, oom, leak, target_exited, libfuzzer)의 stack_hash 기준 종류 수. 대표 지표와 합산하지 않고 클래스별로 나눠 적는다. 러너 구현(#42)은 아직 클래스 구분이 미반영이라 M4 표에서는 평가 담당이 수동으로 나눈다. 클래스 의미는 인프라 확인 대기 | M4 이후 |
| 첫 crash 시각 (D18⑦) | 실험 시작부터 첫 신규 crash(known 제외)까지의 wall-clock. metrics.csv의 `first_new_crash_s`를 쓴다(known 포함 `first_crash_s`는 참고용으로만 기록). 미발견 run은 0초나 예산값으로 대체하지 않고 값을 비워 둔다. 보고는 "발견 k/n(run 수)"와 발견된 run의 중앙값으로 하며, 평균·표준편차·유의성 검정은 하지 않는다 | M4 이후 |
| Fallback 비율 p (D21) | field-aware `mutate()`가 필드 변형을 적용하지 못해 libFuzzer 기본 변형으로 되돌린(fallback) 호출 수 / 전체 `mutate()` 호출 수. field-aware arm에만 해당하고 default arm은 해당 없음. 하니스가 H10 valid 카운터처럼 공유 메모리 카운터로 기록하고 metrics.csv의 `fallback_ratio` 컬럼에 남김(정의는 평가, 카운터·컬럼은 인프라). 현재 구현(#51)은 blend의 의도적 generic 호출도 fallback으로 세므로 blend 비율을 포함한 값이다 | field-aware 연결 후 |
| FA arm 유효성 (제안) | FA run이 실제로 field-aware로 돌았는지 확인하는 조건. (1) 러너 로그에 `[ocudu_mutate] MAC schema: <경로> sha256=<앞12>`가 1회 있고 run.json에 스키마 경로·해시가 기록됨 (2) `fallback_ratio`가 기록됨 (3) fallback_ratio가 사전에 정한 상한 이하(상한 값은 blend와 fallback이 분리된 뒤 정함). 하나라도 어긋나면 그 run은 FA 비교에서 제외하고 사유를 적는다. 단 (2)(3)은 H11 카운터 이관(#27 4번) 전에는 적용하지 않고 (1)만 적용한다(해당 run은 "fallback 미집계"로 표기) | field-aware 연결 후 |
| Known crash 도달 시간·exec 수 (재현축, D28·D31) | 알려진 crash(MAC-LBSR-A/B, skip-known OFF)에 arm별로 닿는 속도. 서명별로 (1) 발견률 k/n (2) 첫 적중 시각(`elapsed_s`) (3) 첫 적중까지 누적 실행 수(`cases_total`). 미적중 run은 예산값으로 바꾸지 않고 관측 중단으로 처리. 주 검정은 log-rank(중단 반영), Mann-Whitney는 발견 run만의 참고값. FA는 exec/s가 낮아 시간과 실행 수를 둘 다 본다. 시드 조건 A(기본)·B(Long BSR 시드 제외 ablation)는 따로 보고 | 6단계 (파일럿 먼저) |
| 커버리지 시간축 추이 | arm별 coverage-over-time 곡선과 포화 시점(execs/time-to-saturation). 최종 coverage가 포화로 같아도 도달 속도를 본다(D28 축1). 시간축은 로그에서 복원한 추정치라 오차를 함께 적는다(중간발표 A8 참고). 집계는 `eval/cov_curve.py`(실행 수는 로그 `#N` 이어 붙임으로 정확, 시각만 추정) | 6단계 |
| 통계적 유의성 | arm 차이가 우연이 아닌지. 반복 N회, 중앙값·분산(평균±표준편차 병기), Mann-Whitney U 정확검정. 5 vs 5 최소 p ≈ 0.008, 3 vs 3은 0.1이라 주장하지 않음. 재현축은 중단 관측이 있어 log-rank를 주로 쓴다. 주장은 반복에서 일관될 때만 | 6단계 |
| FA 연산자별 기여도 (제안) | 어느 field-aware 연산자가 coverage·crash를 끌어올렸나. 연산자별 적용 횟수와, 그 연산자가 만든 입력이 새 coverage를 만든 횟수의 집계. 현재 `count_mutation`은 호출·fallback만 세므로 **연산자 식별을 카운터에 추가해야 측정 가능**(MAC·RLC mutation 코드 변경, D21·D33 이관 이후). 정의만 두고 구현 여부는 이관 상태 확인 후 정한다 | 이관 이후 |
| 기존 인프라 재현율 | 우리 crash 중 OCUDU 기존 테스트/OSS-Fuzz로 재현되는 비율(%). 위 재현축 지표와 다름. OCUDU 기존 fuzz 하니스가 MAC·RLC에 없다는 조사는 아직 확정 전(인프라·MAC) | 6단계 (여력 시) |
| Baseline delta | field-aware 지표 − default 바이트 변형 지표(libFuzzer 기본 mutation), coverage·crash·valid ratio 각각. 5회 반복의 평균±표준편차·범위로 표기, 타깃별로 따로 보고(타깃 간 합산 평균은 내지 않음) | M6 |

## 설계 근거
- Coverage는 MAC/RLC 파일로 스코프 한정 — 전체 OCUDU 기준이면 비중 희석돼 숫자가 작아 보임. 한 단계 더 나아가 하니스별 타깃 파일 기준을 주 지표로 쓴다: 파서 하니스가 닿을 수 없는 파일이 분모에 섞이면 절대값 해석이 왜곡되기 때문
- Coverage가 시드만으로 포화하는 타깃(RLC UM/AM data, #16)은 이 지표로 arm을 가르지 않고 첫 crash 시각·unique crash로 판정
- Exec/s와 valid ratio를 분리 측정 — 처리량 높아도 valid ratio 낮으면 "빠르지만 대부분 버려지는" 파이프라인
- Valid ratio의 ok=true는 "구조적으로 파싱 가능"이지 "의미상 정상"이 아님 → 타깃 간 절대값 비교는 하지 않고 arm 간 비교에만 사용
- Unique crash는 "몇 개 찾았나"가 아니라 "root cause 몇 종류인가"로 발표 — minimization(엔진 기능)과 triage(직접 분석)는 다른 작업. stack_hash는 1차 자동 집계일 뿐, 같은 원인이 다른 해시로 중복 집계될 수 있어 원인 묶음을 별도로 둠
- known 크래시(#15 known_signatures)는 unique crash에 넣지 않고 적중 횟수·첫 적중 시각을 arm별로 따로 기록. 원인 불명 UE 종료는 규명 전까지 성과로 집계하지 않음
- 첫 crash 시각을 신규 기준으로 두는 이유(D18⑦): known 시그니처는 매 run 초반에 즉시 나와서 arm 간 정보가 없다. 미발견 run을 예산값(예: 600초)으로 대체해 평균을 내면 "못 찾음"이 "늦게 찾음"으로 바뀌어 평균이 왜곡되므로, 발견 비율과 발견된 run의 중앙값만 보고한다
- Fallback 비율을 함께 보고하는 이유: p가 높으면 field-aware arm이 실제로는 기본 변형에 가깝게 돌았다는 뜻이라 두 arm의 차이가 희석된다. 그래서 arm 간 비교 결과를 해석할 때 p를 반드시 같이 적는다
- Unique crash를 최소화 전 해시로 세는 이유(D18): 최소화는 3/3 같은 해시일 때만 채택되므로 해시가 바뀌지 않는다. 최소화는 재현·보고용 산출물이고 집계 기준은 아니다
- timeout·oom·leak 등을 대표 지표에서 빼는 이유: 파서 정확성 버그와 자원 한도 초과는 성격이 달라 한 숫자로 합치면 "크래시 몇 개"의 의미가 흐려진다. 숨기지 않고 별도 열로 둔다
- 혼합 비율(P11, M4 채택: FA 비율 50): field-aware가 의도적으로 libFuzzer 기본 변형을 부르는 호출과, 필드 변형을 적용하지 못해 되돌아간 fallback은 서로 다른 값이다. 그런데 #51 구현은 blend의 generic 호출도 `count_mutation(fallback=true)`로 세므로 현재 `fallback_ratio`는 두 가지가 섞인 값이다. 분리는 H11 이관 때 MAC 담당과 정하고(호출 위치는 MAC 결정, D21), 그 전에는 이 값을 "필드 변형이 안 된 비율"로 해석하지 않는다
- FA arm 유효성을 따로 두는 이유: FA mutator는 스키마를 못 읽으면 조용히 libFuzzer 기본 변형으로 돌아갈 수 있어, 확인 없이는 FA arm이 baseline과 같이 돌아도 알아채기 어렵다. MAC 담당이 스키마 경로를 빌드에 고정하고 로드 실패 시 abort하게 했으므로(#50) 로그·run.json 기록이 그 확인 수단이다
- known 적중(FA가 시드에서 known MAC-LBSR-A에 도달한 것 포함)은 FA 동작 확인 근거일 뿐, 신규 crash나 성과로 집계하지 않는다
- Baseline delta 통계: 5 vs 5이면 Mann-Whitney 정확검정의 최소 양측 p ≈ 0.008로 유의성 판단 가능, 3 vs 3은 최소 p = 0.1이라 유의성을 주장하지 않음
