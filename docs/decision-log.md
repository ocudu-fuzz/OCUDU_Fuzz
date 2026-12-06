# Decision Log

> 표 안의 `R1`~`R4`는 진행 당시의 작업 분담 표기(R1 인프라·오라클, R2 MAC, R3 RLC, R4 상태·설정·평가)이며 이력이라 고치지 않는다.
> 결정은 여기 기록돼야 확정. 카톡·회의에서 정한 것도 총괄이 여기 옮긴다.
> 갱신: 2026-11-23 (W8) — 11-16~21 백로그 처리: 재현축 설정(D34)·TLV 입력형식(D35)·계약 국면2 v1.3(D36)·count_mutation 범위(D37), P12 해소. 11-23: 계약 v1.3 발효(D38, #74 머지). 최신화는 상황판 방 담당. 12-04: R1 단일PDU 엔티티 하니스 4종 공식화(D39, #72·#73·#76·#85). 12-06: 제출용 재구성(D40).

## 🔴 미결 (OPEN)

| ID | 무엇을 정하나 | 현재 제안 | 결정권자 | 열린 날 | 기한 |
|---|---|---|---|---|---|
| P3 | 제출 요건(무엇·포맷·기한) | GitHub 검사 12/14 필참 여부 포함 확인 | 총괄 | 09-27 | 다음 회의(11-02 주) |

## ✅ 확정

| ID | 날짜 | 결정 |
|---|---|---|
| D1 | 09-27 | GitHub/문서 운영은 상황판 방에서 통합 |
| D2 | 09-27 | 문서 원본 = GitHub `docs/`. Notion = 팀 읽기용 복사본, Obsidian = 개인 |
| D3 | 09-27 | repo = private / mono-repo |
| D4 | 09-27 | OCUDU 라이선스 BSD-3 → 전파 걱정 없음 |
| D5 | 09-28 | M1 게이트 통과: in-process libFuzzer 가능 |
| D6 | 10-05 | repo 기본 구조·작업 규칙(브랜치→PR, squash) 채택. 무료 조직이라 main 보호는 pre-push hook으로 대체 |
| D7 | 10-05 | R3 담당 배정 완료. repo엔 실명 없이 역할 + GitHub ID만 표기 |
| D8 | 10-05 | 팀 Notion = 팀 워크스페이스 유지. 주간 보고 DB(📌 마일스톤 행 + 주차별 보고), 회의록 DB 운영. 마일스톤 항목은 상황판이 정하고 체크는 팀원이 함 |
| D9 | 10-05 | M1 재평가: sanitizer·표준 정독 남음(W1). gNB+UE 구동은 MVP 불필요 → M5 여력 |
| D10 | 10-12 | P2 주인 일원화: MAC 스키마=R2, RLC entry=R3, config 완성=R4, 인프라·러너·sanitizer·fuzz 스캐폴딩=R1 |
| D11 | 10-12 | P4 하니스↔러너 계약 채택(R1 주도, MVP 입력=unpack 단독). 종료코드·run-record 포맷=계약 v1.1(PR #14 v1 + #17 v1.1), 머지로 발효 |
| D12 | 10-12 | P5 공통 mutation API: PR #7 머지(10-18 완료). 위치=docs/contracts/mutation-api.md 유지, mutation/엔 포인터 README. R4 요구사항→R2 v2 반영 → 확정은 D17 |
| D13 | 10-26 | **주입전략 B 확정**(A4): 설정별 바이너리 분리, 7 논리 타깃 × 기본/FA = 14 바이너리. 10-26 회의 R3 동의, #23 머지 |
| D14 | 10-12 | P7 하니스↔OCUDU 통합: OCUDU submodule 고정 + 하니스 트리 CMake hook, 경로 harness/mac·harness/rlc (회의 틀의 tests/fuzz 안은 폐기) |
| D15 | — | (미정) P3 제출요건 기한 — OPEN 유지 (P6는 D23으로 확정) |
| D16 | 10-12 | M2 재조정: 리뷰 분담 확정, M2 = 리뷰·머지(목표 10-14)로 마감, M3 즉시 착수. R3 #12 Ready 전환. (실제 M2 머지 완료 10-18 — R1 #13~#19, R4 #9~#11·#20·#21, R2 #7) |
| D17 | 10-26 | **P5 확정**: mutation API v2(#34) R4 승인·머지. FieldSpec 키 `name`, 비트 번호 MSB-first, priority·bit_width 정수, 적용 불가 시 fallback 정책 명시, MAC 연산자 6개 고정, 범용 enum kind = `enum_generic`, 공통 로더·연산자 + 계층별 resolve, 결정론 RNG(동일 input·schema·버전·Seed), custom mutator만(crossover는 libFuzzer 기본). RLC 확장은 v2.1(#38, R2·R4 승인)로 분리 |
| D18 | 10-26 | **실험 설정**(R4 결정 #27, R2 동의): ① `-len_control=100` 두 arm 명시(max_len 4096·timeout 5·rss 2048 명시 기록) ② passthrough 대조는 M4 소수 타깃 1회로 크기 확인 후 필요 시 M6에 추가 ③ 병렬도 4 고정, ASLR 상태만 기록 ④ 시드 = `corpus/<layer>/<기본 바이너리 이름>/` 커밋(1MB 이하) ⑤ unique crash = 최소화 전 stack_hash ⑥ 신규 = known 제외 + sanitizer·abort·deadly_signal(그 외는 '기타 finding' 열) ⑦ 첫 crash = "발견 k/n + 발견 run 중앙값" ⑧ M4 = baseline 7타깃 × 600초 × 1회(FA는 소수 타깃 확인만) ⑨ skip-known 두 arm ON, 목록(MAC-LBSR-A/B) 실험 전 동결. 예산 단위 = 시간(타깃·arm당 600초), M6 = 5회(#20) |
| D19 | 10-26 | **바이너리 이름 규칙**(P4 세부, 구 P8): 기본 `<stem>_fuzzer` / FA `<stem>_fa_fuzzer`, main 긴 이름 유지(MAC = `mac_ul_sch_pdu_fuzzer`/`mac_ul_sch_pdu_fa_fuzzer`), 단일 목록 `harness/common/targets.json`. 10-26 회의 R3 동의, #39 머지 |
| D20 | 10-26 | **하니스↔러너 계약 v1.2 §3.1**(구 P9): exit 124(및 -9/137)여도 로그 줄 맨 앞에 sanitizer/libFuzzer 리포트가 있으면 원래 class로 분류, 해당 run의 시간 지표는 무효(`timing_valid=false`). WSL2 종료 멈춤 대응. R2 WSL2 selftest 10/10, 10-26 회의 R3 동의, #40 머지. D11 개정 |
| D21 | 10-26 | **계약 v1.2 H11**(구 P10): `count_mutation(bool fallback)` 호출 위치 = 공통 `mutate()` 안 (R2 결정, 회의 합의). #42 머지로 발효 |
| D22 | 10-26 | **10-26 회의**: 열린 PR 일괄 머지(R2 담당, #45 Draft 제외) · 시드 커밋·RLC 퍼저 연결 10-28까지 · 퍼저 실행은 R2 + 퍼저 담당, 같은 실험의 모든 arm·rep은 동일 머신(공식 머신은 실행 전 R2·퍼저 담당 확정, 권장 R1 Docker / R2 WSL은 재현 확인) · 결과는 다음 회의 전 준비 · 크래시 triage 절차·발표 준비는 다음 회의 |
| D23 | 10-26 | **P6 팀 코드 라이선스 = BSD-3-Clause** (OCUDU와 동일 — OCUDU 유래 코드가 섞여도 저장소 단일 라이선스). 저작권자 표기 = "OCUDU_Fuzz contributors (ocudu-fuzz)" (D7: 실명 없음). 루트 `LICENSE` 추가, `third_party/ocudu`는 자체 라이선스 |
| D24 | 10-26 | **이번 퍼저 실행(M4)에 FA arm 포함** — baseline 7 + field-aware 7, RLC FA 연결(10-28) 후 실행. D18 ⑧(M4 = baseline만) 변경. FA 방식(v1/blend, P11)·passthrough 대조는 R4 결정 |
| D25 | 10-28 | **P11 확정**(R4, GitHub): field-aware mutator = **blend**, FA 비율 기본 50% (`OCUDU_MUTATE_FA_RATIO`, 0~100으로 덮어쓰기). MAC·RLC 코드 기본값 모두 50 (#50·#51·#45) |
| D26 | 10-29 | **10-29 일괄 머지**(#42·#52·#53·#54·#45+#55, 리뷰 없음 = 동의 간주): RLC FA 6종 연결로 **M4 퍼저 실행 FA arm = 7타깃 전부**(D24의 '준비 안 된 타깃 제외' 해당 없음). 이번 배치는 mutator가 공용 `count_mutation` 미호출이라 `fallback_ratio` = "fallback 미집계" 표기(eval/baseline-design.md), FA 비율 50은 실행 메모에 수동 기록. 실행 = R1 Docker, main `8fca3b4` 기준 |
| D27 | 11-01 | **M4 예비 배치 완료·결과 보존**: 공식 실행 R1 Docker(10-31, main `878f34d`) + 독립 재현 R2 WSL(`6b7b95f`) 결과 일치 — finding 0, coverage 두 arm 동일(포화). FA run은 "예비, 출처 run-memo.md"로 포함(R4). `metrics.csv`·`run-memo.md`는 `eval/results/m4-20261031/`에 커밋(R1 PR, 로그·corpus 제외). M6부터 run.json 기록 없는 FA run 제외(R4) |
| D28 | 11-01 | **M6·재현축 실행 체계**: 공식 머신 = **R1 Docker**(D22 '권장' → 확정), 설계(실험 JSON)=R2, 실행=R1. M6 axis1은 최종 coverage 대신 **execs/time-to-saturation 곡선** + 5회 반복. **재현축**(skip-known OFF, arm별 time/execs-to-known-crash)을 별도 실험으로 추가 — 중간발표 전 MAC 1회 파일럿(예비), 본 실험은 M6. R2 WSL 장시간 사냥(skip-known ON)은 비공식 버그 사냥, 신규 crash는 3/3 재현 + stack_hash '재현 사실'까지 |
| D29 | 11-01 | **fallback 카운터 분리**: `fallback_ratio` = FA를 시도했으나 적용 불가로 libFuzzer 기본 변형에 넘긴 비율(R4 'FA 실패율' 정의 유지). blend(D25)에서 설계상 기본 변형을 고른 비율은 별도 열 `fa_pick_ratio`로 집계(합산 금지 — blend면 ~0.5로 고정돼 지표 의미 상실). D21 `count_mutation` 이관(R2 MAC·R3 RLC)은 이 정의로 진행 |
| D30 | 11-02 | **7 파서 포화 확정·추가 시간 투입 중단**: 600초(R1 Docker 공식 + R2 WSL 재현) + 3600초(R2 WSL 장시간) 세 실행 모두 신규 crash 0, 최종 coverage 두 arm 동일. 작은 단일-PDU 파서는 포화라 신규 crash·최종 coverage로 arm 구분 불가. R2 장시간 사냥 종료. 신규 crash는 더 깊은(상태) 경로에서만 기대 |
| D31 | 11-02 | **전략 전환**(D28 보완): (a) 새 버그 경로 = **M5 상태 하니스**(RLC 다중 PDU 재조립·MAC CE 연쇄)를 중간발표(11-09) 직후 착수로 앞당김 — 단일 PDU unpack만으론 도달 못 하는 코드가 목표. (b) FA 증명 = **③ 재현축 실험**(skip-known OFF, 알려진 LBSR을 정답지로 arm별 execs/time-to-crash)을 중간발표 전 MAC 파일럿 + M6 본실험, M6 axis1(포화 곡선)보다 우선 |
| D32 | 11-02 | **크래시 triage 5단계 절차 채택**: ①발견(sanitizer) ②재현(3/3 + stack_hash) ③원인(코드 근거) ④도달성(악성 UE가 실제 UL로 그 입력 전송 가능한가 / 하니스가 production 필터 우회 아닌가) ⑤영향(DoS·R/W 범위). 모든 crash는 '몇 단계까지 확인'으로 기록, '취약점' 호칭은 ⑤에서만. decode_lbsr = 현재 ③까지, ④ 도달성 분석 R2 진행 중 |
| D33 | 11-02 | **fallback 카운터 분리 확정**(D29 확정, R2 총괄·R4 'FA 실패율' 정의 유지): `fallback_ratio` = FA가 적용 실패해 기본 변형에 넘긴 비율만, blend(D25)가 설계상 기본 변형을 고른 비율은 별도 열 `fa_pick_ratio`. 합산 금지(합치면 blend는 ~0.5 고정돼 지표 무의미). 이 정의로 D21 `count_mutation` 이관(R2 MAC·R3 RLC) 착수 |
| D34 | 11-21 | **재현축 실험 설정 확정**(D28·D31 후속, #68): 이 실험만 **20회 × 120초**(짧은 run이라 5회로 차이 못 가림, 축1 5회는 유지) · **passthrough(FA 바이너리 `OCUDU_MUTATE_FA_RATIO=0`) 3번째 arm 포함**(적중 시각 실험이라 'mutator 적용 자체 효과' 분리 — P12 해소: 재현축엔 포함, coverage 축1엔 제외) · **Long BSR 시드 2개 제외 ablation 별도 보고**. 지표 = 첫 적중 시각 + 첫 적중까지 누적 실행 수, 미적중은 예산값 대체 없이 관측 중단. 정답지 편향 반론: L은 TS 38.321 표준 subheader 필드, length-boundary도 generic 연산자(LBSR 10-18 인지 / MAC 스키마 #33 10-26) |
| D35 | 11-21 | **다중 PDU 시퀀스 하니스 입력 형식 = TLV 확정**(#71, F1 철회): libFuzzer 블롭 1개 = `[type][len][content]` 이벤트 목록, `type&1`로 PDU/TIME 분기, 깨짐 내성(모르는 type 접기·len clamp). `count_input`은 **PDU 이벤트마다** 호출(H10 PDU 단위 집계). 러너 케이스 수는 libFuzzer final stats로 집계(#75) |
| D36 | 11-21 | **하니스 계약 국면2 = v1.3 방향 확정**(#74 머지로 발효 → D38): **H2** 국면2 타깃 한정 예외 + 레코드(TLV) 형식 명시 · **H4** 시퀀스마다 전부 새로면 현 문구 유지, 공유객체 재사용(R-b)만 예외 + 누수검사(순서·반복 바꿔도 실행 횟수 동일) README 기재 · **H10** PDU 단위(러너 #75 반영) · **TICK** 전체 시간 상한은 계약, 값은 타깃 README · H6 `abort()` 오라클 예외(종료코드 86) |
| D37 | 11-21 | **`count_mutation` 이관(D33) 이번 범위 제외**: 백로그상 11-23 전 완료 불가 → `fallback_ratio`·연산자별 기여도는 이번 재현축/발표 범위에서 **제외**(R4 제안). 이관은 M6 이후 후속 |
| D38 | 11-23 | **계약 국면2 v1.3 발효**(D36 문구 확정, #74 머지): `docs/contracts/harness-runner.md` 끝 "국면 2 하니스" 절 정본화. **H2** 국면2 타깃 한정 + TLV 레코드 형식 · **H4** 공유객체 재사용(R-b)만 예외 + 누수검사 README · **H10** PDU 단위 · **TICK** 전체 시간 상한 계약 · **H6** `abort()` 오라클 예외(종료코드 86). 적용 대상 = README에 "국면 2" 명시한 하니스(um_rx_seq·am_rx_seq·am_tx_seq 등), 공식 7쌍(`targets.json`)·단일 PDU 하니스는 기존 규칙 유지 |
| D39 | 12-04 | **R1 단일 PDU 엔티티 하니스(going-deeper b) 4종 공식화**(R2): #72 AM RX(`harness/rlc/am_rx`)·#73 MAC UL RX(`harness/mac/ul_rx`)·#76 AM STATUS+TX(`harness/rlc/am_tx`) 머지, #65 UM RX는 기본 빌드 대신 **extra layer `harness/rlc/um_rx`로 옮겨** #85로 반영(#65 close, 11-02 base라 통째 머지 안 함). 4종 모두 `OCUDU_FUZZ_EXTRA_LAYERS`로만 빌드 — **기본 빌드·`targets.json`(공식 7쌍)·`r3_rlc_fuzzers` 불변**. '공식화' = main에 정식 보관·문서화한다는 뜻이며 공식 실험 타깃 편입은 아님. 빌드 확인은 R2 WSL 재현성 검증에서 |
| D40 | 12-06 | **제출용 저장소 재구성**(R2): ① `docs/roles/` 폐지 — 핵심 결과 5건은 `docs/reports/`, 작업 기록은 `docs/archive/`(이력 보존, 내용의 R 표기 유지), 분석 도구·결과(coverage-map·deep-coverage·OAI 비교)는 `eval/` 아래, 스키마 검사 스크립트는 `schemas/tools/` ② 라이브 문서의 역할 표기를 기능 이름(인프라·MAC·RLC·평가)으로 바꾸고 실명·개인 id 제거, `CODEOWNERS` 삭제, 리뷰 승인 규칙 폐지 ③ 코드 식별자의 접두어(`r1_`·`r3_`·`R3_`)는 빌드·러너 참조 때문에 유지하고 ARCHITECTURE에 설명 ④ decision-log 표의 R 표기는 이력이라 유지 ⑤ M6 결과는 draft 릴리스를 정식 공개하고 `eval/results/`에 요약 ⑥ decode_lbsr 재현 입력을 `findings/`에 커밋 ⑦ 머지 끝난 브랜치 삭제. 입구 문서 = `README.md` + `docs/ARCHITECTURE.md` |

> 정정 기록(10-26): D10~D16은 #30에서 "10-13 회의"로 기록됐으나 회의는 10-12에 열림. D16의 이전 문구(R1 몫 5개 W3 슬립·R1·R3 W2 보고 즉시 제출·MVP=MAC 단독 축소 조건)는 회의 전 초안 기준이었고, R1 산출물이 10-12에 PR로 제출되어 회의 결정과 달라 정정함.
