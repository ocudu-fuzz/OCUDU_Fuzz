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
| 위험 | default(libFuzzer 기본 변형)가 우연히 먼저 터지는 case 존재 가능 → 반복 실행(N회) 후 평균·분산으로 판단, 1회 비교는 근거로 못 씀 |

## 축 2 — 우리 crash를 오픈소스가 잡아내나

| 항목 | 설정 |
|---|---|
| 절차 | 우리가 찾은 crash 입력을 (1) OCUDU 기존 유닛테스트로 재현 시도 (2) OSS-Fuzz 공개 corpus/integration 있으면 대조 |
| 측정 | 재현율(%) = 우리 crash 중 기존 인프라로 잡히는 비율 |
| 해석 | 재현율 낮음 → 우리 접근이 기존 테스트가 못 보는 영역을 본다는 증거. 높음 → 결과가 새롭지 않다는 뜻, 발표 프레이밍 주의 |
| 선행조건 | M6 이전엔 불가 — crash 자체가 M3~M4에서 나와야 함 |

## 측정 조건 고정
- 동일 머신, 동일 sanitizer 빌드. 같은 실험의 모든 arm·rep은 같은 머신(D22, 공식 머신 = R1 Docker)
- 동일 corpus로 시작해서 갈라지게
- M4 예비는 1회(경향 확인용, 비교 결론 없음), M6 본 실험은 5회 반복(분산 보고). 3회는 유의성을 주장할 수 없어 쓰지 않는다
- crash dedup: ASan stack hash 기준, **최소화 전 해시**로 집계(D18⑤). 최소화는 3/3 같은 해시일 때만 채택되므로 해시가 바뀌지 않고, 재현·보고용 산출물로만 쓴다
- "원인 불명 UE 종료"는 root cause 규명 전까지 unique crash로 집계 안 함

## 실행 파라미터 (R1 실측 반영 2026-10-14, D18·D24 반영 2026-10-28)

> 정본은 `docs/decision-log.md`의 D18(실험 설정)·D24(M4에 FA arm 포함)다. 이 절은 그 값을 평가 설계 관점에서 풀어 쓴다.

### 왜 케이스 수에서 시간으로 바꿨나
R1 실측(#15, #18): RLC 52K~429K exec/s, MAC 8,174 exec/s(known 크래시 skip 시 78,436).
이전 초안의 100,000 케이스는 RLC에서 0.4~0.7초라 실험이 성립하지 않는다. 예산 단위를 시간으로 한다.

### 실험 규모
| 항목 | M4 예비 | M6 본 실험 |
|---|---|---|
| 예산 | 타깃·arm당 600초 | 타깃·arm당 600초 |
| 반복 | 1회 | 5회 |
| 타깃 | MAC 1 + RLC 6 = 7개 | 동일 |
| arm | baseline 7개 + field-aware(D24: 원래 D18⑧의 "baseline만"을 변경. RLC FA 6개는 #45 → #55 머지 후, 총 7개(MAC 1 + RLC 6)) | baseline vs field-aware |
| 총 소요(병렬도 4) | 약 40분(두 arm 기준, R1 계산값) | 약 200분(R1 계산값) |
| 총 소요(순차, 참고) | 7×2×10분 = 140분 | 7×2×5×10분 = 700분 |

- 연장 규칙: 10분 시점에도 coverage가 계속 오르는 타깃만 연장하되, 두 arm에 동일하게 적용한다.
- 소요 시간은 R1이 순차 소요를 병렬도 4로 나눠 계산한 값이며 실측이 아니다. 첫 M4 배치의 실제 소요로 확인한다. FA 연결이 늦어지면 baseline부터 실행한다.
- 시드 목록·run.json의 `libfuzzer`·`parallel`·`budget` 기록은 R1 runner(#41)를 따른다.
- STATUS FA 2종은 #55(#45 위에 적층)로 구현됐다. #45 → #55 순서로 머지돼야 baseline 7 + FA 7이 충족된다. 머지 전에는 연결된 타깃만 실행한다.

### 고정 실행 조건 (D18, 두 arm 공통)
| 항목 | 값 | 이유·비고 |
|---|---|---|
| `-len_control` | 두 arm 모두 100 명시 | custom mutator를 링크한 바이너리는 미지정 시 기본값이 100→0으로 바뀌어 입력 길이 분포가 달라진다(R1 #41 관측: FA 미지정 시 lim 4096 고정, baseline은 점진 증가). 비교축 1은 mutation 전략만 달라야 한다 |
| `-max_len` / `-timeout` / `-rss_limit_mb` | 4096 / 5 / 2048 | 현재 기본값 그대로 두고 JSON `libfuzzer` 키에 명시해 기록 |
| 타깃 병렬도 | 4, 모든 arm·rep 동일 | run.json에 기록. exec/s는 **같은 실험 안에서 arm 간에만** 비교하고, 병렬도가 다른 실험과는 절대값을 비교하지 않는다 |
| ASLR | 강제하지 않고 상태만 run.json에 기록 | 시간 예산 실험은 어차피 비트 단위로 재현되지 않음. R1 관측(표본 작음: 시드 1개·1,000케이스)에서 ASLR이 같은 시드 결과 변동의 필요조건으로 보였음 |
| 시드 corpus | `corpus/<layer>/<기본 바이너리 이름>/`에 커밋(1MB 이하) | 저장소에서 바로 재현. `seed_corpus_sha256` 기록. MAC은 `corpus/mac/mac_ul_sch_pdu_fuzzer/`(#49 머지, known 입력 `edge_long_bsr_l0` 제외). RLC는 `corpus/rlc/<기본 바이너리 이름>/`(R3, #53, 64개) |
| skip-known | 두 arm 모두 ON, 목록 실험 전 동결 | 동결 목록 = `oracle/known_signatures.json`의 MAC-LBSR-A(ul_bsr.cpp:89)·MAC-LBSR-B(:112). 추가 시 실험 전 #27에 공지. 빌드는 두 arm 모두 `OCUDU_FUZZ_SKIP_KNOWN=1`(#51)로 하고 빌드 설정을 run.json에 기록한다. 미설정 시 OFF라 빠뜨리면 arm 간 조건이 달라진다 |
| FA 비율 | `OCUDU_MUTATE_FA_RATIO=50`, MAC·RLC 모든 FA run 동일 | R4 결정(아래 "FA 방식"). 환경변수 값을 run.json에 기록. 0은 passthrough, 100은 필드 경로 선택 100% |

### FA arm 확인 조건
- FA mutator는 스키마를 못 읽으면 시작 단계에서 오류로 종료한다(조용한 fallback 금지, #50). 성공 시 로그 1회 `[ocudu_mutate] MAC schema: <경로> sha256=<앞12>`가 남고, 러너는 스키마 경로·해시를 run.json에 기록한다.
- 위 기록이 없거나 `fallback_ratio`가 기록되지 않은 FA run은 비교에서 제외한다. 단 H11 카운터 이관 전에는 스키마 로그·run.json 기록만 확인하고, 이 배치의 FA run은 "fallback 미집계"로 표기한다. 세부 기준은 `metrics-definitions.md`의 "FA arm 유효성".
- FA가 시드에서 known MAC-LBSR-A에 도달한 것(R2 #50 보고)은 FA 동작 확인 근거일 뿐 성과나 신규 crash가 아니다. known 적중 횟수·첫 적중 시각으로만 arm별 기록한다.

### FA 방식 (P11 · M4 결정: 혼합 50%)
- **결정(R4, 10/28)**: 이번 M4의 FA arm은 libFuzzer 기본 변형을 섞는 blend, `OCUDU_MUTATE_FA_RATIO=50`으로 돌린다. MAC·RLC 모두 같은 값을 명시하고 run.json에 기록한다.
- 근거: R2 통제 실험(#51, MAC, 300초 × 3 seed, skip-known ON). 기준은 "v1(100%)이 default보다 명백히 나쁠 때만 blend"였다.

| arm | coverage(3회) | ft(3회) | exec/s |
|---|---|---|---|
| base | 241·241·241 | 1035·1047·1046 | 54k~80k |
| FA v1(100%) | 226·227·226 | 492·526·488 | 45k~49k |
| FA blend(50%) | 241·241·241 | 976·991·1007 | 13k~21k |

  v1은 3회 모두 coverage가 낮고 ft가 절반 수준이라 기준에 해당한다. blend는 coverage가 base와 같은 수준으로 돌아온다.
- 한계: MAC 한 타깃, 3 seed, 300초다. "v1이 generic 다양성을 잃는다"는 R2의 해석이며 따로 검증하지 않았다. RLC에서는 같은 비교를 하지 않았다. blend의 exec/s는 base의 약 1/3 이하라서 "FA가 느리다"를 mutation 전략의 효과로 읽지 않는다(generic 호출 비용 포함). exec/s는 같은 실험 안 arm 간에만 비교한다.
- 라벨: "FA 비율 50(혼합)"으로 쓰고 "순수 field-aware"라고 쓰지 않는다. FA 비율 100은 필드 경로 선택 비율이며 실제 필드 적용률 100%가 아니다.
- #51 구현은 blend의 generic 호출도 `count_mutation(fallback=true)`로 센다. 따라서 현재 `fallback_ratio`는 의도적 혼합과 진짜 fallback을 합친 값이다. 분리는 H11 이관 때 R2와 정한다.
- M6에서 MAC에 v1(`=100`) arm을 추가할지는 M4 결과를 보고 회의에서 정한다.

### passthrough 대조 (소수 타깃)
mutator를 링크만 해도 결과가 달라질 수 있다(R1 #39 관측, 표본 작음: passthrough FA ≠ baseline). 전략 효과와 mutator 경로 효과를 분리하기 위해, M4에서 소수 타깃(`mac_ul_sch`, `rlc_am_data_sn18`) 1회로 크기를 먼저 본다.
- passthrough는 별도 바이너리가 아니라 **FA 바이너리를 `OCUDU_MUTATE_FA_RATIO=0`으로 실행**한 것이다(#51: 0 = 순수 generic, RLC 어댑터도 0을 지원). 다른 조건(`len_control` 등)은 FA arm과 같다.
- 영향이 크면 M6에 passthrough arm을 해당 타깃에만 추가한다. 크기 판단 기준은 M4 결과를 보고 회의에서 정한다.
- RLC FA 연결이 늦으면 가능한 타깃(MAC)만 먼저 하고 나머지는 연결 후로 미룬다.

### 공정성 규칙 (두 arm 공통)
1. 동일 seed 목록, 동일 시간 예산, 동일 머신, 동일 병렬도. exec/s 오염은 병렬도 고정과 "같은 실험 안 비교"로 통제한다(순차 실행 가정은 폐기)
2. MAC의 known 크래시 skip 정책은 두 arm 모두 ON(D18⑨). known 적중 횟수·첫 적중 시각은 arm별로 기록한다.
3. field-aware arm이 기본 바이트 변형(LLVMFuzzerMutate)으로 되돌아가는 비율 p를 고정하고 기록한다.
   p 값은 R2의 mutator 구현 후 확정한다. 기록하지 않으면 두 arm 차이를 'mutation 전략'만의 효과라고 주장할 수 없다.
4. 난수는 libFuzzer가 넘기는 Seed로만 초기화한다(결정론, #7 질문 3).

### 통계 보고
- 5회 반복: exec/s·valid ratio·coverage는 평균 ± 표준편차 + 최솟값~최댓값을 함께 표기한다.
- 첫 crash 시각은 예외다. 미발견 run을 예산값으로 바꾸지 않고 `first_new_crash_s`로 "발견 k/n + 발견 run 중앙값"만 보고한다. #40 기준 시간 지표가 무효인 run은 "(시간 확인 m)"으로 표기한다. 정의는 `metrics-definitions.md`.
- M4 예비(1회)는 평균·분산·검정을 내지 않고 값만 제시한다.
- 5 vs 5이면 Mann-Whitney 정확검정의 최소 양측 p ≈ 0.008로 유의성 판단이 가능하다.
  (3 vs 3은 최소 p = 0.1이라 유의성을 주장할 수 없다.)

### 포화 타깃 처리
RLC UM/AM data는 시드만으로 coverage가 포화한다(#16). 이 타깃은 coverage 차이로 arm을 가릴 수 없으므로
첫 crash 시각·unique crash 수로 판정한다. 최종 판정 지표는 회의에서 확정한다.

### 축2(재현율)
M2 회의에서 시간 부족 시 축2부터 자르기로 한 원칙 유지. 자르면 이 절의 축2 관련 행을 삭제한다.
