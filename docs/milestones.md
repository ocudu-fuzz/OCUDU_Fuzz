# Milestones

> 진행 상태의 원본. Notion "진행상황·마일스톤"은 이 파일의 복사본.
> 갱신: 2026-10-05 · 체크는 각 담당이 Notion 개인 체크리스트에 → 총괄이 주 1회 여기 반영.

## 고정 일정

| 일정 | 날짜 |
|---|---|
| 🎤 중간 발표 | 2026-11-09 (M1~M4 시연 + 예비 지표) |
| 🏁 최종 발표 | 2026-12-07 (baseline 비교 평가 + 산출물) |
| 🔍 GitHub 검사 | 2026-12-14 |

## 마일스톤

| M | 목표일 | 완료 기준 | 상태 |
|---|---|---|---|
| M1 환경·표준 확보 | ~09/28 | 빌드+sanitizer, 무선 없이 gNB+UE 구동, TS 38.321/322 정독, state 초안, ★in-process 게이트 | ✅ (표준 정독 일부 남음) |
| M2 설계·인터페이스 확정 | ~10/12 | 필드 스키마 추출, 공통 mutation 인터페이스, baseline 하니스, coverage·노이즈 기준선 | 🟡 |
| M3 단일 계층 E2E | ~10/26 | MAC·RLC 하니스 각 1회 성공(seed→mutation→실행→ASan), coverage 리포트 | ⬜ |
| M4 통합 + 예비 지표 | ~11/02 | MAC+RLC 파이프라인 통합, 소규모 배치, 도달률·exec/s 예비 수치 | ⬜ |
| M5 상태·설정 인식 | ~11/23 | state/config-aware 통합, coverage-guided 1차, (여력) PDCP | ⬜ |
| M6 정량 평가·보고 | ~12/06 | baseline 대비 비교(unique crash/coverage/valid ratio), 재현성 검증, 보고서 | ⬜ |

## 체크리스트

> 담당 표기는 역할 분담 기준 추정 — 회의에서 확인 후 수정.

### M1 (~09/28)
- [x] OCUDU 빌드 + ASan/UBSan 옵션 — R1
- [x] 무선 없이 gNB+UE 구동 재현 (ru_dummy/testmode/ZMQ) — R1
- [ ] TS 38.321(MAC)·38.322(RLC) 정독 — R2·R3 (state 근거는 R4)
- [x] 5G NR state 모델 초안 (S1~S4) — R4
- [x] ★ in-process 퍼징 가능 여부 결정 — R1 (D5)

### M2 (~10/12)
- [ ] 3GPP 필드 machine-readable 스키마 — R2(MAC 🟡) · R3(RLC) · R4(config 🟡)
- [ ] 공통 mutation 인터페이스 확정 — R2·R3·R4 (P5)
- [ ] baseline(랜덤) 하니스 — 설계 R4 ✅ / 구현 R1
- [ ] 지표 수집기 — 정의 R4 ✅ / 구현 R1
- [ ] coverage 계측 + sanitizer 노이즈 기준선 — R1

### M3 (~10/26)
- [ ] MAC 하니스 E2E 1회 성공 — R2
- [ ] RLC 하니스 E2E 1회 성공 — R3
- [ ] coverage 리포트 생성 — R1

### M4 (~11/02)
- [ ] MAC+RLC 동일 파이프라인 통합 — R1 (+R2·R3)
- [ ] 소규모 배치 + 예비 수치(도달률·exec/s) — R1·R4
- [ ] 중간발표 자료·데모 — R4 (+전원)

### M5 (~11/23)
- [ ] state-aware fuzzing 통합 — R4 (+R2·R3)
- [ ] config-aware fuzzing (RLC 모드·SN 길이) — R4·R3
- [ ] coverage-guided 1차 / (여력) PDCP — R1 / R3

### M6 (~12/06)
- [ ] baseline 대비 대규모 비교 실험 — R4·R1
- [ ] 재현성 검증 + 필요 시 공개 절차 — R1
- [ ] 최종 보고서·발표자료 — R4 (+전원)
