# Decision Log

> 결정은 여기 기록돼야 확정. 카톡·회의에서 정한 것도 총괄이 여기 옮긴다.
> 갱신: 2026-10-18 (W3) — 10-13 회의 결정 D10~D16 반영(총괄). 최신화는 상황판 방 담당.

## 🔴 미결 (OPEN)

| ID | 무엇을 정하나 | 현재 제안 | 결정권자 | 열린 날 | 기한 |
|---|---|---|---|---|---|
| P3 | 제출 요건(무엇·포맷·기한) | GitHub 검사 12/14 필참 여부 포함 확인 | 총괄 | 09-27 | 미정 |
| P6 | 팀 코드 라이선스 | — | 총괄 | 10-05 | 미정 |
| A4 | 주입전략 A/B (MAC/RLC config) | B(설정별 바이너리 분리) 채택 제안 | R2·R3 | 10-13 | R3 동의 대기 |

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
| D10 | 10-13 | P2 주인 일원화: MAC 스키마=R2, RLC entry=R3, config 완성=R4, 인프라·러너·sanitizer·fuzz 스캐폴딩=R1 |
| D11 | 10-13 | P4 하니스↔러너 계약 채택(R1 주도, MVP 입력=unpack 단독). 종료코드·run-record 포맷=계약 v1.1(PR #14 v1 + #17 v1.1), 머지로 발효 |
| D12 | 10-13 | P5 공통 mutation API: PR #7 머지(10-18 완료). 위치=docs/contracts/mutation-api.md 유지, mutation/엔 포인터 README. R4 요구사항→R2 v2 반영 |
| D13 | — | (보류) 주입전략 B — R3 동의 대기. OPEN 표 'A4' 참조 |
| D14 | 10-13 | P7 하니스↔OCUDU 통합: OCUDU submodule 고정 + 하니스 트리 CMake hook, 경로 harness/mac·harness/rlc (회의 틀의 tests/fuzz 안은 폐기) |
| D15 | — | (미정) P3 제출요건·P6 라이선스 기한 — OPEN 유지 |
| D16 | 10-13 | M2 재조정: R1 몫 5개(baseline 러너·오라클·coverage·노이즈 기준선·지표 수집기) W3(10-19)로 슬립. R1·R3 W2 보고 즉시 제출. R3 RLC 인수 불가 시 MVP=MAC 단독 축소(RLC는 확장). ※2026-10-18 현재 R3 RLC 착수(PR #12)로 축소 트리거 미발동 전망 |
