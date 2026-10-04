# Milestones

> 진행 상태의 원본. Notion "진행상황·마일스톤"은 이 파일의 복사본.
> 갱신: 2026-10-05 (상황판 검토본) · 체크는 각 담당이 Notion 📌 마일스톤 행에서 → 총괄이 주 1회 여기 반영.
> 주차: W1=10/05 · W2=10/12 · W3=10/19 · W4=10/26 · W5=11/02 · W6=11/09(중간) · W7=11/16 · W8=11/23 · W9=11/30 · W10=12/07(최종)

## 고정 일정

| 일정 | 날짜 |
|---|---|
| 🎤 중간 발표 | 2026-11-09 (M1~M4 시연 + 예비 지표) |
| 🏁 최종 발표 | 2026-12-07 (baseline 비교 평가 + 산출물) |
| 🔍 GitHub 검사 | 2026-12-14 |

## 마일스톤

| M | 목표일 | 완료 기준 | 진행 | 상태 |
|---|---|---|---|---|
| M1 환경·표준 확보 | ~09/28 | 빌드+sanitizer, TS 38.321/322 정독, state 초안, ★in-process 게이트 | 5/9 | 🟡 게이트 통과 · sanitizer·표준 정독 남음 (W1) |
| M2 설계·인터페이스 확정 | ~10/12 | 필드 스키마, 공통 mutation API, baseline 러너, 지표 수집기, coverage·노이즈 기준선, 하니스↔러너 계약 | 4/18 | 🟡 |
| M3 단일 계층 E2E | ~10/26 | MAC·RLC 하니스 각 E2E 1회, field-aware mutation v1, coverage 리포트, crash dedup | 0/6 | ⬜ |
| M4 통합 + 예비 지표 | ~11/02 | MAC+RLC 파이프라인 통합, 소규모 배치, 예비 수치(슬라이드 10) | 1/6 | ⬜ |
| M5 상태·설정 인식 | ~11/23 | state/config-aware 통합, (여력) coverage-guided·gNB+UE 구동·PDCP | 0/6 | ⬜ |
| M6 정량 평가·보고 | ~12/06 | random vs field-aware 3회 비교, 재현성 검증, 보고서 | 0/4 | ⬜ |

## 이번 주 목표 (W1 · 10/05~)

| 역할 | 목표 |
|---|---|
| R1 | ASan/UBSan 빌드 확립 · 노이즈 기준선 · tests/fuzz/mac·rlc 스캐폴딩 |
| R2 | TS 38.321 핵심 절 정독 · mutation API v1 초안 제안 |
| R3 | RLC 진입점 인수(R1 파악분) · TS 38.322 핵심 절 정독 |
| R4 | (W2 마감 준비) config_schema.json 완성 · mutation API 확정 · state/config 주입 계약 초안 |

## 🔗 누가 누구를 기다리나

> 선행조건이 풀려야 시작할 수 있는 일. 막힌 쪽이 아니라 **풀어줘야 하는 쪽**이 책임.

| 기다리는 쪽 | 할 일 | 풀어줘야 하는 것 | 풀 사람 | 시점 |
|---|---|---|---|---|
| R2 | MAC 하니스 (A-04) | P4 하니스↔러너 계약, P2 주인 확정 | R1·R2 / 총괄 | 지금 |
| R2·R3 | field-aware mutation | 공통 mutation API (P5): R2 초안 → R4 확정 → R3 적용 | R2·R4 | M2 (10/12) |
| R2·R3 | state-aware / config-aware | state/config 주입 계약 | R4 | W2 초안 |
| R4 | 실행 파라미터 재계산 (임의값 → 실측) | exec/s 실측치 | R1 | 하니스 직후 |
| R4 | 예비 수치 검증, 중간발표 슬라이드 10 | R2·R3 하니스 + R1 배치 실행 | R1·R2·R3 | M4 |
| R4 | 축1 (random vs field-aware) 결과·delta | mutation API 확정 + 실제 실행 완료 | 전원 | M6 |
| R4 | 축2 (재현율) 실행·해석 | crash가 먼저 나와야 함 | R1·R2·R3 | M4~M5 → M6 |
| R4 | 최종 보고서 5장 | 위 전부 | 전원 | M6 |

## 체크리스트

> 상황판 검토본(10/05). (W#) = 목표 주차, 끝 = 담당.

### M1 (~09/28) — 환경·표준
- [x] OCUDU 빌드 성공 (W0) — R1
- [x] in-process 퍼징 게이트 결정 (W0) — R1
- [ ] ASan/UBSan sanitizer 빌드 확립 (W1) — R1
- [x] unpack() 정밀 정적 분석 (W0) — R2
- [x] MAC seed corpus(mac_test 벡터) 확보 (W0) — R2
- [ ] TS 38.321 핵심 절 정독 (W1) — R2
- [ ] RLC 진입점 인수 (R1 파악분) (W1) — R3
- [ ] TS 38.322 핵심 절 정독 (W1) — R3
- [x] 5G NR state 모델 초안 S1~S4 (W0) — R4

### M2 (~10/12) — 설계·인터페이스 확정
- [ ] 노이즈 기준선 측정 (W1) — R1
- [ ] tests/fuzz/mac·rlc 스캐폴딩 + CMake 등록 (W1) — R1
- [ ] coverage 기준선(llvm-cov, MAC/RLC 한정) (W2) — R1
- [ ] 하니스↔러너 계약(로그포맷·종료코드) 확정 (W2) — R1
- [ ] baseline(random) 러너 구현 (W2) — R1
- [ ] 지표 수집기 구현 (W2) — R1
- [x] MAC UL-SCH 필드 스키마 초안 (W0) — R2
- [ ] mutation API v1 초안 제안 (W1) — R2
- [ ] unpack() libFuzzer 하니스 작성 (W2) — R2
- [ ] RLC 필드 스키마(config_schema.json RLC entry) (W2) — R3
- [ ] mutation API RLC 적용 검토 (W2) — R3
- [ ] RLC UM/AM 하니스 착수 (W2) — R3
- [x] config 축 정의 (W0) — R4
- [x] baseline 설계 문서 (W0) — R4
- [x] 지표 정의서 (W0) — R4
- [ ] config_schema.json 완성 (W2) — R4
- [ ] mutation API 확정·docs/contracts 반영 (W2) — R4
- [ ] state/config 주입 계약 초안 → R2·R3 (W2) — R4

### M3 (~10/26) — 단일 계층 E2E
- [ ] coverage 리포트 자동 생성 (W3) — R1
- [ ] 크래시 최소화 + stack-hash dedup (W4) — R1
- [ ] MAC 하니스 E2E 1회 성공 (W3) — R2
- [ ] field-aware mutation v1(MAC) (W4) — R2
- [ ] RLC 하니스 E2E 1회 성공 (W3) — R3
- [ ] field-aware mutation(RLC SN·segmentation) (W4) — R3

### M4 (~11/02) — 통합 + 예비 지표 / 중간발표(W6)
- [ ] MAC+RLC 파이프라인 통합 (W5) — R1
- [ ] 소규모 배치 실행 + 예비 수치 (W5) — R1
- [ ] MAC 파이프라인 러너 연결 (W5) — R2
- [ ] RLC 파이프라인 러너 연결 (W5) — R3
- [x] 중간발표 자료 뼈대(11장) (W0) — R4
- [ ] 예비 수치 채우기(슬라이드 10) (W5) — R4

### M5 (~11/23) — 상태·설정 인식 고도화
- [ ] (여력) coverage-guided 1차 (W7) — R1
- [ ] (여력) 무선 없이 gNB+UE 구동 — 재현 상태 필요 시에만 — R1
- [ ] state-aware MAC 반영 (W7) — R2
- [ ] config-aware fuzzing(RLC) (W7) — R3
- [ ] (여력) PDCP 위치 확인 (W8) — R3
- [ ] state/config-aware 통합 (W8) — R4

### M6 (~12/06) — 정량 평가·재현·보고 / 최종발표(W10)
- [ ] 대규모 비교 실험 실행(3회) (W9) — R1
- [ ] 발견 이슈 재현성 검증 (W9) — R1
- [ ] baseline 비교 실험 해석 (W9) — R4
- [ ] 최종 보고서·발표자료 (W10) — R4
