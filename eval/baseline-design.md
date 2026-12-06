# Baseline 설계 (평가)

목적: 두 비교 축으로 "왜 이렇게 설계했나"를 정량 증명.

## 축 1 — libFuzzer 기본 바이트 mutation vs field-aware mutation
(둘 다 동일 coverage-guided 엔진 위에서 비교 — "coverage feedback 없는 순수 랜덤 대비"라고 쓰면 틀림)

| 항목 | 설정 |
|---|---|
| 비교 대상 | (a) libFuzzer 기본 바이트 단위 mutation (b) field-aware mutation(schemas/config_schema.json 기반) — 둘 다 coverage feedback을 받는 동일 엔진 |
| 고정 조건 | 동일 seed corpus, 동일 실행 시간(또는 동일 케이스 수) |
| 측정 지표 | valid ratio, unique crash 수, coverage(line/branch), 첫 crash까지 걸린 시간, 재현축 도달 시간·exec 수 |
| 가설 | field-aware가 같은 시간 내 valid ratio·coverage·crash 발견 모두 우세 — "파서 앞단 즉시 discard" 회피 여부가 관건 |
| 현황 (M4, D27·D30) | 1회 결과: 7타깃 모두 llvm-cov coverage 동일, 신규 crash 0건(libFuzzer cov는 STATUS SN18만 baseline 192 / FA 184). 단일 PDU 파서는 포화라 coverage·신규 crash로 arm을 가를 수 없다. 판정은 재현축(아래, D31)으로 한다 |
| 위험 | default(libFuzzer 기본 변형)가 우연히 먼저 터지는 case 존재 가능 → 반복 실행(N회) 후 평균·분산으로 판단, 1회 비교는 근거로 못 씀 |

## 축 2 — 우리 crash를 오픈소스가 잡아내나

| 항목 | 설정 |
|---|---|
| 절차 | 우리가 찾은 crash 입력을 (1) OCUDU 기존 유닛테스트로 재현 시도 (2) OSS-Fuzz 공개 corpus/integration 있으면 대조 |
| 측정 | 재현율(%) = 우리 crash 중 기존 인프라로 잡히는 비율 |
| 해석 | 재현율 낮음 → 우리 접근이 기존 테스트가 못 보는 영역을 본다는 증거. 높음 → 결과가 새롭지 않다는 뜻, 발표 프레이밍 주의 |
| 선행조건 | M6 이전엔 불가 — crash 자체가 M3~M4에서 나와야 함 |

이 축은 아래 "재현축 ③"(known crash 도달 시간)과 다른 실험이다. 이름이 비슷하므로 문서에서 구분해 쓴다.

## 측정 조건 고정
- 동일 머신, 동일 sanitizer 빌드. 같은 실험의 모든 arm·rep은 같은 머신(D22). 공식 머신 = 인프라 Docker로 확정, 설계는 MAC·실행은 인프라(D28)
- 동일 corpus로 시작해서 갈라지게
- M4 예비는 1회(경향 확인용, 비교 결론 없음), M6 본 실험은 5회 반복(분산 보고). 3회는 유의성을 주장할 수 없어 쓰지 않는다
- crash dedup: ASan stack hash 기준, **최소화 전 해시**로 집계(D18⑤). 최소화는 3/3 같은 해시일 때만 채택되므로 해시가 바뀌지 않고, 재현·보고용 산출물로만 쓴다
- crash는 triage 5단계(①발견 ②재현 ③원인 ④도달성 ⑤영향, D32) 중 어디까지 확인했는지로 기록하고, '취약점'이라는 호칭은 ⑤까지 확인한 것에만 쓴다
- "원인 불명 UE 종료"는 root cause 규명 전까지 unique crash로 집계 안 함

## 실행 파라미터 (인프라 실측 반영 2026-10-14, D18·D24 반영 2026-10-28, 낡은 문장 정리 2026-11-01, D27~D33 반영 2026-11-02)

> 정본은 `docs/decision-log.md`의 D18(실험 설정)·D24(M4에 FA arm 포함)·D28(M6·재현축)·D30~D33이다. 이 절은 그 값을 평가 설계 관점에서 풀어 쓴다.

### 왜 케이스 수에서 시간으로 바꿨나
인프라 실측(#15, #18): RLC 52K~429K exec/s, MAC 8,174 exec/s(known 크래시 skip 시 78,436).
이전 초안의 100,000 케이스는 RLC에서 0.4~0.7초라 실험이 성립하지 않는다. 예산 단위를 시간으로 한다.

### 실험 규모
| 항목 | M4 예비 | M6 본 실험 |
|---|---|---|
| 예산 | 타깃·arm당 600초 | 타깃·arm당 600초 |
| 반복 | 1회 | 5회 |
| 타깃 | MAC 1 + RLC 6 = 7개 | 동일 |
| arm | baseline 7개 + field-aware(D24: 원래 D18⑧의 "baseline만"을 변경. 총 7개(MAC 1 + RLC 6). RLC FA는 #45 → #55로 구현·머지됨) | baseline vs field-aware |
| 실험 구성 | 본 배치(baseline 7 + FA 7) + passthrough(별도 실험, 2타깃). 완료, 결과는 `eval/results/m4-20261031/` | 재현축 본 실험(우선, D31) + axis1 포화 곡선(후순위). 구성은 MAC 담당이 설계(D28) |
| 총 소요(병렬도 4) | 약 40분(인프라 계산값, M4 실측 1회와 일치) | 약 200분(인프라 계산값, D28 반영 전이라 바뀔 수 있음) |
| 총 소요(순차, 참고) | 7×2×10분 = 140분 | 7×2×5×10분 = 700분 |

- 연장 규칙: 10분 시점에도 coverage가 계속 오르는 타깃만 연장하되, 두 arm에 동일하게 적용한다.
- 소요 시간은 인프라 담당이 순차 소요를 병렬도 4로 나눠 계산한 값이다. M4 본 배치는 실제 약 40분으로 계산과 맞았다.
- 시드 목록·run.json의 `libfuzzer`·`parallel`·`budget` 기록은 인프라 runner(#41)를 따른다.
- STATUS FA 2종은 #55(#45 위에 적층)로 구현돼 #45 → #55 순서로 머지됐다. M4는 baseline 7 + FA 7로 실행했다.

### 고정 실행 조건 (D18, 두 arm 공통)
| 항목 | 값 | 이유·비고 |
|---|---|---|
| `-len_control` | 두 arm 모두 100 명시 | custom mutator를 링크한 바이너리는 미지정 시 기본값이 100→0으로 바뀌어 입력 길이 분포가 달라진다(인프라 #41 관측: FA 미지정 시 lim 4096 고정, baseline은 점진 증가). 비교축 1은 mutation 전략만 달라야 한다 |
| `-max_len` / `-timeout` / `-rss_limit_mb` | 4096 / 5 / 2048 | 현재 기본값 그대로 두고 JSON `libfuzzer` 키에 명시해 기록 |
| 타깃 병렬도 | 4, 모든 arm·rep 동일 | run.json에 기록. exec/s는 **같은 실험 안에서 arm 간에만** 비교하고, 병렬도가 다른 실험과는 절대값을 비교하지 않는다 |
| ASLR | 강제하지 않고 상태만 run.json에 기록 | 시간 예산 실험은 어차피 비트 단위로 재현되지 않음. 인프라 관측(표본 작음: 시드 1개·1,000케이스)에서 ASLR이 같은 시드 결과 변동의 필요조건으로 보였음 |
| 시드 corpus | `corpus/<layer>/<기본 바이너리 이름>/`에 커밋(1MB 이하) | 저장소에서 바로 재현. `seed_corpus_sha256` 기록. MAC은 `corpus/mac/mac_ul_sch_pdu_fuzzer/`(#49 머지, known 입력 `edge_long_bsr_l0` 제외). RLC는 `corpus/rlc/<기본 바이너리 이름>/`(RLC, #53, 64개) |
| skip-known | 본 비교(axis1)는 두 arm 모두 ON, 목록 실험 전 동결. 재현축은 OFF | 동결 목록 = `oracle/known_signatures.json`의 MAC-LBSR-A(ul_bsr.cpp:89)·MAC-LBSR-B(:112). 추가 시 실험 전 #27에 공지. 빌드는 `OCUDU_FUZZ_SKIP_KNOWN=1`(#51)로 하고 빌드 설정을 run.json에 기록한다. 미설정 시 OFF라 빠뜨리면 arm 간 조건이 달라진다. 재현축은 의도적으로 OFF 빌드를 쓰며 그 실험 안의 모든 arm이 같아야 한다 |
| FA 비율 | `OCUDU_MUTATE_FA_RATIO=50`, MAC·RLC 모든 FA run 동일 | 평가 결정(아래 "FA 방식"). 환경변수 값을 run.json에 기록. 0은 passthrough, 100은 필드 경로 선택 100% |

### FA arm 확인 조건
- FA mutator는 스키마를 못 읽으면 시작 단계에서 오류로 종료한다(조용한 fallback 금지, #50). 성공 시 로그 1회 `[ocudu_mutate] MAC schema: <경로> sha256=<앞12>`가 남고, 러너는 스키마 경로·해시를 run.json에 기록한다.
- 위 기록이 없거나 `fallback_ratio`가 기록되지 않은 FA run은 비교에서 제외한다. 단 `count_mutation` 이관(D21, D33) 전 배치는 스키마 로그·run.json 기록만 확인하고 "fallback 미집계"로 표기한다. M6부터는 run.json 기록이 없는 FA run을 제외한다(D27). 이관 후에는 `fallback_ratio`(FA 적용 실패율)와 `fa_pick_ratio`(설계상 기본 변형 선택 비율)를 따로 기록한다. 세부 기준은 `metrics-definitions.md`의 "FA arm 유효성".
- skip-known ON 배치에서 FA가 시드로 known MAC-LBSR-A에 도달한 것(MAC #50 보고)은 FA 동작 확인 근거일 뿐 성과나 신규 crash가 아니다. known 적중 횟수·첫 적중 시각으로만 arm별 기록한다.

### 재현축 ③ — known crash 도달 시간 (D28·D31)
FA가 baseline보다 나은지를 가르는 우선 실험이다. 단일 PDU 파서는 포화라 coverage·신규 crash로 arm을 못 가르기 때문에(D30), 알려진 버그를 정답지로 삼는다.
- **조건**: skip-known OFF 빌드를 모든 arm에 동일하게 쓴다. 정답지는 동결 known 시그니처 MAC-LBSR-A·B. 같은 실험 안에서 baseline·FA(비율 50)를 돌린다(passthrough 포함 여부는 아래).
- **지표**: arm별 known 시그니처 첫 적중까지의 wall-clock과 exec 수(`metrics-definitions.md`의 "Known crash 도달 시간·exec 수"). 시간은 exec/s 차이를 포함하고 exec 수는 속도와 무관하므로 둘을 함께 보고한다.
- **일정**: 중간발표 전 MAC 1회 파일럿(예비, 값만 제시), 본 실험은 M6(5회).
- **보고 규칙**: 미도달 run을 예산값으로 대체하지 않는다. "도달 k/n + 도달한 run의 중앙값 + 개별 값"으로 쓴다. 파일럿은 우열을 말하지 않는다.
- **한계(확인 필요)**: known 시그니처는 스키마 필드 정의 이후에 알려진 버그일 수 있다. 스키마 정의 시점과 LBSR 버그 인지 시점을 기록해 두지 않으면 FA에 유리한 순환이라는 반론에 답하기 어렵다. 정답지가 MAC 한 타깃의 두 시그니처뿐이라 일반화 범위도 좁다.
- **실행 전 인프라 확인**: results.jsonl에서 시그니처별 첫 적중 시각을 뽑을 수 있는지, exec 수 열을 둘 수 있는지.

### FA 방식 (P11 · M4 결정: 혼합 50%)
- **결정(평가, 10/28)**: 이번 M4의 FA arm은 libFuzzer 기본 변형을 섞는 blend, `OCUDU_MUTATE_FA_RATIO=50`으로 돌린다. MAC·RLC 모두 같은 값을 명시하고 run.json에 기록한다.
- 근거: MAC 통제 실험(#51, MAC, 300초 × 3 seed, skip-known ON). 기준은 "v1(100%)이 default보다 명백히 나쁠 때만 blend"였다.

| arm | coverage(3회) | ft(3회) | exec/s |
|---|---|---|---|
| base | 241·241·241 | 1035·1047·1046 | 54k~80k |
| FA v1(100%) | 226·227·226 | 492·526·488 | 45k~49k |
| FA blend(50%) | 241·241·241 | 976·991·1007 | 13k~21k |

  v1은 3회 모두 coverage가 낮고 ft가 절반 수준이라 기준에 해당한다. blend는 coverage가 base와 같은 수준으로 돌아온다.
- 한계: MAC 한 타깃, 3 seed, 300초다. "v1이 generic 다양성을 잃는다"는 MAC 담당의 해석이며 따로 검증하지 않았다. RLC에서는 같은 비교를 하지 않았다. blend의 exec/s는 base의 약 1/3 이하라서 "FA가 느리다"를 mutation 전략의 효과로 읽지 않는다(generic 호출 비용 포함). exec/s는 같은 실험 안 arm 간에만 비교한다.
- 라벨: "FA 비율 50(혼합)"으로 쓰고 "순수 field-aware"라고 쓰지 않는다. FA 비율 100은 필드 경로 선택 비율이며 실제 필드 적용률 100%가 아니다.
- #51 구현은 blend의 generic 호출도 `count_mutation(fallback=true)`로 센다. 그래서 M4 배치의 `fallback_ratio`는 해석하지 않는다. D33으로 `fallback_ratio`는 FA 적용 실패율만, blend의 설계상 기본 변형 선택은 `fa_pick_ratio`로 분리하기로 확정됐고, 이관(MAC MAC·RLC RLC) 후 배치부터 적용된다.
- M6에서 MAC에 v1(`=100`) arm을 추가할지는 재현축 파일럿과 M4 결과를 보고 회의에서 정한다.

### passthrough 대조 (소수 타깃)
mutator를 링크만 해도 결과가 달라질 수 있다(인프라 #39 관측, 표본 작음: passthrough FA ≠ baseline). 전략 효과와 mutator 경로 효과를 분리하기 위해, M4에서 소수 타깃(`mac_ul_sch`, `rlc_am_data_sn18`) 1회로 크기를 먼저 봤다.
- passthrough는 별도 바이너리가 아니라 **FA 바이너리를 `OCUDU_MUTATE_FA_RATIO=0`으로 실행**한 것이다(#51: 0 = 순수 generic, RLC 어댑터도 0을 지원). 다른 조건(`len_control` 등)은 FA arm과 같다.
- M4에서 두 타깃 모두 실행했다. 같은 실험 안에 baseline arm이 없어 이 결과만으로 링크 효과를 분리했다고 보지 않는다.
- **M6 포함 여부(P12, 평가 결정안, decision-log 기록 전)**: 바로 M6에 넣지 않고, 재현축 MAC 파일럿에 passthrough arm을 baseline·FA와 같은 실험 안에 넣어 본다. 재현축은 도달 시간과 exec 수를 함께 보고하므로 속도 효과는 exec 수로 분리된다. 남는 의문은 mutator 연결 자체가 mutation 흐름을 바꾸는지뿐이라 파일럿 한 번으로 크기를 본다. passthrough가 baseline과 갈리면 M6 재현축에 MAC만 추가하고, 갈리지 않으면 제외한다. 갈림의 크기 판단 기준은 파일럿 값을 보고 회의에서 정한다. 총괄 권고(제외, coverage 포화)는 coverage 기준으로는 맞다.

### 공정성 규칙 (두 arm 공통)
1. 동일 seed 목록, 동일 시간 예산, 동일 머신, 동일 병렬도. exec/s 오염은 병렬도 고정과 "같은 실험 안 비교"로 통제한다(순차 실행 가정은 폐기)
2. MAC의 known 크래시 skip 정책은 한 실험 안에서 모든 arm이 같다. 본 비교(axis1)는 ON(D18⑨), 재현축은 OFF. known 적중 횟수·첫 적중 시각은 arm별로 기록한다.
3. field-aware arm이 적용에 실패해 기본 바이트 변형(LLVMFuzzerMutate)으로 넘긴 비율 `fallback_ratio`와, blend가 설계상 기본 변형을 고른 비율 `fa_pick_ratio`(D33)를 따로 기록한다. 둘을 합산하지 않는다. 기록하지 않으면 두 arm 차이를 'mutation 전략'만의 효과라고 주장할 수 없다.
4. 난수는 libFuzzer가 넘기는 Seed로만 초기화한다(결정론, #7 질문 3).

### 통계 보고
- 5회 반복: exec/s·valid ratio·coverage는 평균 ± 표준편차 + 최솟값~최댓값을 함께 표기한다.
- 첫 crash 시각은 예외다. 미발견 run을 예산값으로 바꾸지 않고 `first_new_crash_s`로 "발견 k/n + 발견 run 중앙값"만 보고한다. #40 기준 시간 지표가 무효인 run은 "(시간 확인 m)"으로 표기한다. 정의는 `metrics-definitions.md`.
- 재현축 도달 시간·exec 수도 같은 규칙이다(도달 k/n + 중앙값 + 개별 값). 미도달 run이 생길 수 있어 검정 방식은 M6 전에 따로 정한다.
- M4 예비(1회)와 재현축 파일럿(1회)은 평균·분산·검정을 내지 않고 값만 제시한다.
- 5 vs 5이면 Mann-Whitney 정확검정의 최소 양측 p ≈ 0.008로 유의성 판단이 가능하다.
  (3 vs 3은 최소 p = 0.1이라 유의성을 주장할 수 없다.)

### 포화 타깃 처리 (D30)
M4 600초(공식 Docker 머신 공식과 로컬 WSL 재현)와 MAC 3600초 장시간 실행에서 7개 파서 모두 최종 coverage가 두 arm 같았고 신규 crash는 0건이었다. 이 파서들은 coverage·신규 crash·첫 신규 crash 시각으로 arm을 가를 수 없다. 추가 시간 투입은 중단됐고, arm 판정은 재현축 ③으로 한다. 신규 crash는 더 깊은 상태 경로에서만 기대한다(D31).

### M5 상태 하니스 평가 (D31, 설계 미정)
새 버그 경로는 M5 상태 하니스(RLC 다중 PDU 재조립, MAC CE 연쇄)이며 11/09 직후 착수한다. 이 하니스의 평가 지표(arm 구성, crash 판정, triage 단계 기록)는 하니스 구조가 정해진 뒤 평가 담당이 작성한다.

### 축2(재현율)
M2 회의에서 시간 부족 시 축2부터 자르기로 한 원칙 유지. 자르면 이 절의 축2 관련 행을 삭제한다.
