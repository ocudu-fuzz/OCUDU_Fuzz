# 재현축 실험 설계 (평가, 초안)

> 상태: **설정 확정(D34, 2026-11-21)**, 파일럿(조건 A) 완료·분석 2026-11-23. 근거 결정: D28(재현축 체계), D31(FA 증명 = 재현축 우선), D34(20회×120초·passthrough 포함·조건 B 별도), P12(passthrough, D34로 해소).
> 주의: `eval/reproduction-rate-design.md`는 "우리 crash를 기존 테스트 인프라가 재현하는 비율"이라는 다른 개념이다. 이 문서의 재현축은 "알려진 crash에 arm별로 얼마나 빨리 닿는가"다.

## 1. 무엇을 재는가
같은 coverage-guided 엔진 위에서 baseline과 FA(blend 50%) 중 어느 쪽이 알려진 crash(MAC-LBSR-A, MAC-LBSR-B)에 먼저 닿는지.
- 최종 coverage는 7개 파서에서 포화해 두 방식을 가르지 못했다(D30). 그래서 결과가 "닿는가"가 아니라 "얼마나 빨리 닿는가"에 있다.
- 주장 범위: "이 타깃, 이 정답지, 이 조건에서의 비교"까지. FA가 일반적으로 낫다는 주장은 하지 않는다.

## 2. 고정 조건
| 항목 | 값 |
|---|---|
| 타깃 | `mac_ul_sch` 하나 (알려진 crash가 MAC뿐이라 RLC는 재현축이 성립하지 않는다) |
| 정답지 | MAC-LBSR-A(`ul_bsr.cpp:89`, 입력 `3E 00`), MAC-LBSR-B(`:112`, `3E 00 38`). 서명별로 따로 기록 |
| skip-known | **OFF**. 컴파일 타임 옵션이므로 `OCUDU_FUZZ_SKIP_KNOWN`을 정의하지 않고 빌드한다. M4 공식 빌드(`OCUDU_FUZZ_SKIP_KNOWN=1 REQUIRE_FIELD_AWARE=ON ./scripts/build.sh`)에서 **`OCUDU_FUZZ_SKIP_KNOWN=1`만 뺀** `REQUIRE_FIELD_AWARE=ON ./scripts/build.sh`. run.json `build_info.skip_known`이 `"OFF"`인지로 확인(인프라 표기) |
| 코드 기준 | main `f74d43b`(RLC #69 기준선과 동일)로 고정. #66(원본 패치)·#67(RLC FA 최적화, Draft)은 적용하지 않는다. 병합돼 FA 속도가 바뀌면 이 실험은 그 전 커밋으로 유지하고 보고서에 커밋을 적는다 |
| libFuzzer | timeout 5 · rss 2048 · max_len 4096 · len_control 100 (D18 ①, 두 arm 동일) |
| FA 비율 | 50 (D25), run.json 기록 |
| 머신 | 모든 arm·rep 동일 머신(공식 = 공식 Docker 머신, D28) |
| 병렬도 | 타깃이 1개라 실효 1. 모든 arm 동일 |

## 3. 지표
- **첫 적중 시각** (`first_crash_s`, 서명별)와 **첫 적중까지 누적 실행 수**. 둘 다 본다.
  - FA는 exec/s가 baseline의 약 8%(MAC)라 시간만 보면 FA가 불리하고, 실행 수만 보면 FA의 비용이 가려진다.
  - 실행 수 = 적중 이전 segment의 execs 합 + 적중 segment의 execs. 러너 `results.jsonl`의 segment별 `stats.execs`에서 계산한다(집계 스크립트는 아직 없음, 확인 필요).
- **발견률**: k/n.
- 미적중 run은 예산값으로 바꾸지 않고 "관측 중단(censored)"으로 처리한다(기존 `first_new_crash_s` 규칙과 같다).
- 통계: 발견률 + 발견 run 중앙값 + Mann-Whitney U(적중 실행 수 기준). 20 vs 20이면 유의성 판단이 가능하다. 미적중이 많으면 생존 곡선(Kaplan-Meier)과 log-rank로 보강한다.
- 시간이 무효인 run(`timing_valid=false`)은 시간 지표에서 제외하고 "(시간 확인 m)"으로 표기한다.

## 4. 시드 조건 (두 가지)
MAC 시드에 `long_bsr_lcid62_f0_l2.bin`(Long BSR, L=2)이 있다. crash 입력은 L=0이라 길이 필드를 2에서 0으로 바꾸면 닿는다. FA의 L 경계값 연산자가 정확히 노리는 값이고, baseline도 한 바이트 변형으로 닿을 수 있다. 그래서 기본 시드에서는 **두 방식 모두 매우 빨리 닿아 차이가 안 보일 위험**이 있다.

| 조건 | 시드 | 위치 |
|---|---|---|
| **A (주)** | 기본 `corpus/mac/mac_ul_sch_pdu_fuzzer/` (known 입력 `edge_long_bsr_l0`은 이미 제외) | 현실에 가까운 조건 |
| **B (ablation)** | A에서 Long BSR 시드 2개(`long_bsr_lcid62_f0_l2.bin`, `long_trunc_bsr_lcid60_f0_l1.bin`)를 뺀 것 | 인위적 조건이므로 보고서에 "의도적으로 제거한 ablation"이라고 명시 |

B 시드 디렉터리 만들기(저장소에 커밋하지 않는다):
```
mkdir -p /tmp/seeds_nolbsr && cp corpus/mac/mac_ul_sch_pdu_fuzzer/* /tmp/seeds_nolbsr/
rm /tmp/seeds_nolbsr/long_bsr_lcid62_f0_l2.bin /tmp/seeds_nolbsr/long_trunc_bsr_lcid60_f0_l1.bin
python3 runner/experiment.py runner/experiments/m6-repro-mac.json --seed-dir /tmp/seeds_nolbsr
```
A와 B 결과는 같은 표에 섞지 않고 따로 보고한다.

## 5. arm 구성
- 기본: baseline / FA(50%).
- **passthrough(FA 바이너리를 `OCUDU_MUTATE_FA_RATIO=0`) 포함**을 평가 결정으로 한다(P12). 이유: 재현축은 coverage가 아니라 적중 시각을 보므로, "FA 전략 효과"와 "mutator를 링크한 것 자체의 효과"를 분리하는 것이 결론의 해석에 직접 필요하다. D28·P12의 "같은 실험 안에서" 조건을 따른다.
- 러너: 인프라 #70(머지)이 최상위 `"arm_env"`와 run.json `runtime_env` 기록을 넣었다. `m6-repro-mac*.json`에 passthrough arm과 `arm_env`(FA `"50"`, passthrough `"0"`)가 들어 있어 같은 실험 안에서 3 arm을 돌린다. 한계: 비율 0이 mutator 동작에 반영되는지는 H11 카운터가 FA에 연결되지 않아 수치로 확인하지 못했다(인프라, #70).
- 11/16 파일럿의 passthrough는 #70 이전이라 별도 실험으로 돌렸다(같은 빌드·시드·seed, "같은 실험 안"은 아님). run-memo.md에 FA 비율이 적혀 있다.

## 6. 절차
1. **파일럿** `runner/experiments/m6-repro-mac-pilot.json`: 3회 × 60초, 조건 A, 2 arm. 확인할 것: (a) 적중 시각 해상도(`elapsed_s`가 1초 단위로 구분되는가), (b) 누적 실행 수를 계산할 수 있는가, (c) 두 arm이 모두 1초 안에 닿는가.
2. 파일럿 결과로 예산·반복을 확정. 모두 1초 안에 닿으면 실행 수 지표가 주 지표가 되고 조건 B의 비중이 커진다.
3. **본 실험** `runner/experiments/m6-repro-mac.json`: 20회 × 120초, 조건 A·B 각각. 2 arm 기준 조건당 약 1.3시간(2 × 20 × 120초 ÷ 3600), passthrough 포함 3 arm이면 2시간.
4. 분석·결론: 위 지표와 통계. 한계 문장은 §7.

## 6.1 기존 문서와의 관계
- 상위 설계는 `eval/baseline-design.md`의 "재현축 ③"(#64)이다. 이 문서는 그것을 실행 가능한 형태(설정 JSON, 분석 스크립트, 반복·시드 조건)로 구체화한 것이고, 값이 어긋나면 합의 전까지 baseline-design.md가 우선한다.
- baseline-design.md의 "실행 전 인프라 확인"(시그니처별 첫 적중 시각과 exec 수를 `results.jsonl`에서 뽑을 수 있는가)에 대해: known id(`known`), 시각(`elapsed_s`), 누적 실행 수(`cases_total`)가 record에 있어 `eval/repro_analysis.py`로 뽑을 수 있다. 시험은 가짜 결과로만 했고 실제 러너 출력으로는 파일럿에서 확인한다.
- baseline-design.md는 파일럿 1회, 본 실험 5회(D28)로 적혀 있다. 이 문서의 3회·20회는 변경 제안이며 MAC 동의 전에는 확정이 아니다.

## 7. 한계 (보고서에 쓸 문장)
- **순환 논증 위험**: 정답지인 MAC-LBSR-A/B는 스키마의 필드 정의와 FA 연산자(L 경계값 등)가 만들어진 뒤에 알려진 버그일 수 있다. 스키마 정의 시점과 LBSR 인지 시점(MAC W1~W2 기록)을 대조해 두지 않으면 "FA에 유리하게 정한 정답지"라는 반론에 답하기 어렵다. MAC 확인(#68, 2026-11-20): MAC-LBSR-A/B 최초 확인 2026-10-18(triage-decode_lbsr), MAC 스키마 L 필드 #33 머지 2026-10-26. L은 TS 38.321 표준 subheader 필드이고 length-boundary는 generic 연산자라 crash를 보고 맞춰 정의한 것이 아니라는 것이 MAC 담당의 근거다. 보고서에 이 두 날짜와 근거를 함께 적는다.
- 정답지가 MAC의 알려진 crash 2개뿐이고 입력이 2~3바이트라 매우 쉽다. 차이가 작거나 없을 수 있고, 그 경우 결론은 "이 정답지로는 구분 불가"다.
- 조건 B는 시드를 인위적으로 제거한 ablation이다.
- 적중 이후의 탐색(새 경로)은 이 실험이 보지 않는다.
- 반복 횟수(20)는 D18의 5회와 다르다. 이 실험은 run이 짧아서 늘렸고, 축1(포화 곡선)의 5회와 별개다. MAC 동의 필요.

## 8. 합의 결과 (D34, 2026-11-21)
| 항목 | 결과 |
|---|---|
| 20회 × 120초 (이 실험 한정, 축 1은 5회 유지) | MAC 동의, D34 |
| passthrough 3번째 arm 포함 | MAC 동의, D34 (P12는 재현축에 포함·축 1에 제외로 해소) |
| 조건 B(Long BSR 시드 2개 제외) 별도 보고 | MAC 동의, D34 |
| arm별 env | 인프라 #70 머지 |
| 스키마 정의·LBSR 인지 시점 | MAC 답변(§7) |
| `count_mutation` 이관 | D37: 이번 범위 제외. fallback 비율·연산자별 기여도는 후속 |
| 파일럿 결과 폴더 | 인프라 전달(draft release `data-r4-m4-pilot-20261117`), 수령·분석 완료(§9) |

남은 선행 조건: 조건 B 파일럿(§9), 실험 기준 커밋 결정, 인프라 담당의 본실험 실행.

## 9. 파일럿 결과 (조건 A, 2026-11-16 인프라 실행, 3회 × 60초 · 분석 2026-11-23)
공식 Docker 머신, `skip_known=OFF`(9 run 전부 run.json 확인), 커밋 `8446ce9`. passthrough는 별도 실험. 분석: `python3 eval/repro_analysis.py <baseline·FA 폴더> <passthrough 폴더> --budget-s 60`.

| 정답지 | arm | 발견 k/n | 첫 적중 시각 중앙값(s) | 첫 적중까지 누적 실행 수 중앙값 |
|---|---|---|---|---|
| MAC-LBSR-A | baseline | 3/3 | 0.12 | 6,498 |
| | field-aware | 3/3 | 0.12 | 1,809 |
| | passthrough | 3/3 | 0.35 | 5,039 |
| MAC-LBSR-B | baseline | 3/3 | 0.40 | 10,040 |
| | field-aware | 3/3 | 0.23 | 889 |
| | passthrough | 3/3 | 0.12 | 4,425 |

- **바닥효과**: 조건 A에서는 모든 arm이 0.5초 안에 닿아 시각으로 구분되지 않는다. 시각 해상도는 0.01초라 충분하다. 주 지표는 첫 적중까지 실행 수다.
- 방향은 FA가 더 적은 실행 수로 닿는 쪽이지만 **n=3이라 주장하지 않는다**(3 vs 3 최소 p=0.1, 로그랭크 p도 표본 3개에서는 신뢰하지 않는다). 본 실험의 20 vs 20에서 판단한다.
- 파일럿은 조건 A만 돌렸다. 조건 B는 데이터가 없어 본 실험 전에 파일럿(3회 × 60초)이 필요하다. B에서 120초 안에 못 닿는 run이 많으면 예산을 늘려야 한다.
- run은 적중 뒤에도 예산 끝까지 돌며 재시작한다(2 arm 6 run이 약 6분). 본 실험 시간은 20 × 120 × 3 arm = 조건당 2시간이다.
- EXP1은 빌드 직후(load 12)에 시작했다(run-memo.md). 적중이 0.1초대라 영향은 작다고 보지만 보고서에 적는다.
