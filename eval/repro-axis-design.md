# 재현축 실험 설계 (R4, 초안)

> 상태: 초안, 2026-11-12. 근거 결정: D28(재현축 체계), D31(FA 증명 = 재현축 우선), P12(passthrough).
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
| skip-known | **OFF**. 컴파일 타임 옵션이므로 `OCUDU_FUZZ_SKIP_KNOWN`을 정의하지 않고 빌드한다. M4 공식 빌드(`OCUDU_FUZZ_SKIP_KNOWN=1 REQUIRE_FIELD_AWARE=ON ./scripts/build.sh`)에서 **`OCUDU_FUZZ_SKIP_KNOWN=1`만 뺀** `REQUIRE_FIELD_AWARE=ON ./scripts/build.sh`. run.json `build_info.skip_known`이 `"OFF"`인지로 확인(R1 표기) |
| 코드 기준 | main `f74d43b`(R3 #69 기준선과 동일)로 고정. #66(원본 패치)·#67(RLC FA 최적화, Draft)은 적용하지 않는다. 병합돼 FA 속도가 바뀌면 이 실험은 그 전 커밋으로 유지하고 보고서에 커밋을 적는다 |
| libFuzzer | timeout 5 · rss 2048 · max_len 4096 · len_control 100 (D18 ①, 두 arm 동일) |
| FA 비율 | 50 (D25), run.json 기록 |
| 머신 | 모든 arm·rep 동일 머신(공식 = R1 Docker, D28) |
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
- **passthrough(FA 바이너리를 `OCUDU_MUTATE_FA_RATIO=0`) 포함**을 R4 결정으로 한다(P12). 이유: 재현축은 coverage가 아니라 적중 시각을 보므로, "FA 전략 효과"와 "mutator를 링크한 것 자체의 효과"를 분리하는 것이 결론의 해석에 직접 필요하다. D28·P12의 "같은 실험 안에서" 조건을 따른다.
- 선행 조건: 러너에 **arm별 환경변수**(`env`) 지원이 없다. R1이 최상위 `"arm_env": {"passthrough": {"OCUDU_MUTATE_FA_RATIO": "0"}}` 형식으로 추가하기로 했다(arm 값이 타깃→바이너리 맵이라 arm 안의 `env` 키는 타깃으로 읽히기 때문). 적용된 env는 run.json `runtime_env`에 남는다. R1 #70(arm_env·runtime_env)이 올라왔고, `m6-repro-mac*.json`에는 `arm_env`(FA "50", passthrough "0")와 passthrough arm을 이미 넣었다. #70의 `parse_arm_env`·`check_arm_env_semantics`로 두 설정이 통과함을 확인했다. **#70 머지 전 러너로는 이 설정을 돌릴 수 없다.** FA 비율은 runtime_env에 남으므로 run-memo.md 수기 기록은 필요 없다. 준비되기 전에는 2 arm으로 먼저 진행하고, passthrough는 준비 후 같은 시드·머신으로 추가한다(그 경우 "같은 실험 안" 조건이 약해지므로 보고서에 명시). 대안: R1이 M4 EXP2에서 한 것처럼 FA 바이너리를 `OCUDU_MUTATE_FA_RATIO=0` 환경변수로 따로 실행한 폴더를 `repro_analysis.py`에 두 번째 폴더 인자로 넘겨 합친다(arm 이름은 그 폴더 이름).
- FA 유효성: `runtime_env` 기록 전의 run은 R1이 `run-memo.md`에 FA 비율·skip-known을 손으로 적는 M4 방식을 따른다.

## 6. 절차
1. **파일럿** `runner/experiments/m6-repro-mac-pilot.json`: 3회 × 60초, 조건 A, 2 arm. 확인할 것: (a) 적중 시각 해상도(`elapsed_s`가 1초 단위로 구분되는가), (b) 누적 실행 수를 계산할 수 있는가, (c) 두 arm이 모두 1초 안에 닿는가.
2. 파일럿 결과로 예산·반복을 확정. 모두 1초 안에 닿으면 실행 수 지표가 주 지표가 되고 조건 B의 비중이 커진다.
3. **본 실험** `runner/experiments/m6-repro-mac.json`: 20회 × 120초, 조건 A·B 각각. 2 arm 기준 조건당 약 1.3시간(2 × 20 × 120초 ÷ 3600), passthrough 포함 3 arm이면 2시간.
4. 분석·결론: 위 지표와 통계. 한계 문장은 §7.

## 6.1 기존 문서와의 관계
- 상위 설계는 `eval/baseline-design.md`의 "재현축 ③"(#64)이다. 이 문서는 그것을 실행 가능한 형태(설정 JSON, 분석 스크립트, 반복·시드 조건)로 구체화한 것이고, 값이 어긋나면 합의 전까지 baseline-design.md가 우선한다.
- baseline-design.md의 "실행 전 R1 확인"(시그니처별 첫 적중 시각과 exec 수를 `results.jsonl`에서 뽑을 수 있는가)에 대해: known id(`known`), 시각(`elapsed_s`), 누적 실행 수(`cases_total`)가 record에 있어 `eval/repro_analysis.py`로 뽑을 수 있다. 시험은 가짜 결과로만 했고 실제 러너 출력으로는 파일럿에서 확인한다.
- baseline-design.md는 파일럿 1회, 본 실험 5회(D28)로 적혀 있다. 이 문서의 3회·20회는 변경 제안이며 R2 동의 전에는 확정이 아니다.

## 7. 한계 (보고서에 쓸 문장)
- **순환 논증 위험**: 정답지인 MAC-LBSR-A/B는 스키마의 필드 정의와 FA 연산자(L 경계값 등)가 만들어진 뒤에 알려진 버그일 수 있다. 스키마 정의 시점과 LBSR 인지 시점(R2 W1~W2 기록)을 대조해 두지 않으면 "FA에 유리하게 정한 정답지"라는 반론에 답하기 어렵다. 보고서에 두 시점을 함께 적는다(R2 확인 필요).
- 정답지가 MAC의 알려진 crash 2개뿐이고 입력이 2~3바이트라 매우 쉽다. 차이가 작거나 없을 수 있고, 그 경우 결론은 "이 정답지로는 구분 불가"다.
- 조건 B는 시드를 인위적으로 제거한 ablation이다.
- 적중 이후의 탐색(새 경로)은 이 실험이 보지 않는다.
- 반복 횟수(20)는 D18의 5회와 다르다. 이 실험은 run이 짧아서 늘렸고, 축1(포화 곡선)의 5회와 별개다. R2 동의 필요.

## 8. 합의 필요
| 항목 | 상대 |
|---|---|
| 반복 20회 · 예산 120초 (D18은 5회) | R2 |
| passthrough 포함 (P12 결론) | R2 |
| 러너 arm별 `env` 지원 | R1 |
| 조건 B ablation 허용 | R2 (MAC 담당) |
| R1 파일럿 폴더(11/16 완료: 9 run 정상, passthrough는 별도 폴더) 전달 — 아직 미수령 | R1 |
| 스키마 필드 정의 시점과 LBSR 인지 시점 (순환 논증 한계) | R2 |
| `count_mutation` 이관(D21·D33) 상태 — fallback_ratio·연산자별 기여도 가능 여부 | R2·R3 |
| skip-known OFF 빌드로 파일럿 실행, 결과 폴더 | R1 |
| 실제 run 폴더 1개(results.jsonl+로그) — 집계 스크립트 검증용 | R1 |
| run.json에 실행 env 기록 또는 run-memo.md 수기 기록 | R1 |
| 실험 기준 커밋 고정, #67 병합 시점 | R3 |
| #69 커버리지 기준선 CSV·측정 스크립트(축 1 전/후 기준값) | R3 |
