# docs — 문서 지도

저장소 전체 구조와 파이프라인은 [ARCHITECTURE.md](ARCHITECTURE.md)부터 읽는다.

| 경로 | 내용 |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | 폴더별 역할, 빌드·실행·판정·평가 파이프라인 |
| [contracts/](contracts/) | 구성 요소 사이 약속: 하니스↔러너([harness-runner.md](contracts/harness-runner.md)), mutation API, 상태·설정 주입 |
| [decision-log.md](decision-log.md) | 결정 기록 D1~ (확정된 결정의 정본) |
| [milestones.md](milestones.md) | 마일스톤과 결과 요약 |
| [reports/](reports/) | 핵심 결과 문서 (아래 표) |
| [archive/](archive/) | 진행 중에 쓴 작업 기록·보고·인계 문서 (이력 보존용) |

## reports/

| 문서 | 내용 |
|---|---|
| [mac-decode-lbsr-discovery.md](reports/mac-decode-lbsr-discovery.md) | MAC 파이프라인 첫 실증, decode_lbsr 크래시 A/B 발견·재현 |
| [mac-decode-lbsr-reachability.md](reports/mac-decode-lbsr-reachability.md) | decode_lbsr 크래시 ④ 도달성 판정 |
| [mac-deepening-campaign.md](reports/mac-deepening-campaign.md) | 심화 퍼징 캠페인 결과 |
| [rlc-entrypoints.md](reports/rlc-entrypoints.md) | RLC 진입점·호출자 확인 |
| [rlc-ts38322-notes.md](reports/rlc-ts38322-notes.md) | TS 38.322 표준 독해와 검증 기준 |
| [repro-check-2026-12-06.md](reports/repro-check-2026-12-06.md) | clean clone에서 README 빌드·실행·재현 절차를 따라 한 검증 기록 |

평가 설계·결과와 분석 도구는 [`eval/`](../eval/), 크래시 재현 케이스는 [`findings/`](../findings/)에 있다.
