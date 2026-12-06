# Milestones

> 주차: W1=10/05 · W6=11/09(중간 발표) · W10=12/07(최종 발표) · GitHub 검사 12/14.
> 결정의 근거는 [decision-log.md](decision-log.md)의 D번호에 있다.

| M | 목표 | 결과 | 근거 |
|---|---|---|---|
| M1 환경·표준 (~09/28) | 빌드 + sanitizer, TS 38.321/322 독해, in-process 방식 확인 | ✅ OCUDU 고정 커밋 `ef6f83ce` 위 libFuzzer + ASan/UBSan 빌드 | `scripts/build.sh`, [reports/rlc-ts38322-notes.md](reports/rlc-ts38322-notes.md) |
| M2 설계·인터페이스 (~10/12) | 필드 스키마, mutation API, 러너, 지표, 하니스↔러너 계약 | ✅ 계약 v1.1 → v1.2 → v1.3 | [contracts/](contracts/), D10~D21 |
| M3 단일 계층 E2E (~10/26) | MAC·RLC 하니스, field-aware 변형, coverage, crash dedup | ✅ 공식 파서 하니스 7쌍(baseline + FA), stack_hash 분류 | `harness/`, `mutation/`, `oracle/` |
| M4 통합 + 예비 지표 (~11/02) | MAC+RLC 통합 배치, 예비 수치 | ✅ 공식 실행 + 독립 재현 일치, finding 0, 두 arm coverage 동일(포화) | D27·D30, `eval/results/m4-20261031/` |
| M5 상태 하니스 (~11/23) | 단일 PDU로 못 가는 상태 경로 | ✅ 시퀀스 하니스 3개(국면2, TLV) + 엔티티 하니스 4개 | D35·D36·D38·D39, `harness/rlc/*_seq`, `harness/*/` 하위 폴더 |
| M6 정량 평가·재현 (~12/06) | baseline vs FA 비교(축1), 재현축, 재현성 검증 | ✅ 축1·재현축 실행(11-23), 결과 요약 `eval/results/` | D28·D31·D34, [eval/repro-axis-design.md](../eval/repro-axis-design.md) |
| 제출 정리 (~12/13) | 저장소 구조 정리, clean clone 재현성 검증 | 🟡 진행 중 | [ARCHITECTURE.md](ARCHITECTURE.md), D40 |

## 크래시 triage 현황

①발견 ②재현(3/3 + stack_hash) ③원인 ④도달성 ⑤영향. "취약점"은 ⑤ 뒤에만 쓴다 (D32).

| 대상 | 단계 | 근거 |
|---|---|---|
| decode_lbsr (MAC-LBSR-A/B) | ④ 도달성 | [reports/mac-decode-lbsr-reachability.md](reports/mac-decode-lbsr-reachability.md) |
| O1 (RLC UM RX t-Reassembly 조건) | ③ 원인 | `harness/rlc/um_rx_seq`, `harness/rlc/um_rx_timer_fix` |
| O2 (RLC AM NACK 범위) | ② 재현 | `harness/rlc/am_rx_seq` |
