# state-config-injection.md — R4 → R2·R3

상태: ⬜ 미합의 (초안 제출, 회의 결정 대기 → decision-log.md 기록 전까지 비공식)

## 국면 1: M1~M4 (파서 단독 하니스) — 지금 적용 대상

원칙: 파서는 무상태 — "state" 주입은 불필요, "config"만 주입하면 됨.

| 대상 | 주입해야 하는 config | 주입 방식 | 근거 |
|---|---|---|---|
| MAC `unpack()` | 없음 | — | self-describing (LCID로 CE 타입 결정) |
| RLC UM `rlc_um_read_data_pdu_header` | `sn_size` (6/12bit) | 함수 파라미터로 직접 전달 | PDU 안에 SN 폭 정보 없음 — 하니스가 명시해야 파싱 성립 |
| RLC AM 데이터 `rlc_am_read_data_pdu_header` | `sn_size` (12/18bit) | 함수 파라미터로 직접 전달 | 동일 |
| RLC AM STATUS `rlc_am_status_pdu` | `sn_size` (12/18bit) | 생성자 인자 | 동일 |

### 주입 전략 — 회의에서 확정 필요 (P5와 연동)
- (A) 퍼저 입력 첫 바이트를 config 선택용으로 소비
- (B) 설정별로 하니스 바이너리 분리 (UM6/UM12/AM12/AM18/STATUS12/STATUS18 — 6개 타깃)

**R4 권고: (B).** 기존 유닛테스트 hex 벡터를 시드로 그대로 재사용 가능하고, corpus가 실제 PDU 구조와 1:1 대응됨. (A)는 입력 첫 바이트가 PDU 구조와 무관한 의미를 가져 재사용성이 떨어짐.

## 국면 2: M5 (엔티티 레벨, state-aware) — 설계만, 적용은 M5

| 계약 항목 | 내용 |
|---|---|
| state 표현 | "PDU 하나"가 아니라 "PDU 여러 개 + 시간 진행 이벤트의 시퀀스"를 입력 단위로 받음 |
| state 전이 주입 | 하니스가 `tick()` 같은 수동 실행자로 타이머 진행 제어 — 퍼저가 이벤트 순서·개수를 변형 |
| 초기화 규칙 | 한 시퀀스 실행 후 엔티티·타이머·대기 작업·가짜 상대를 반드시 리셋 |
| 제한 | 이벤트 수·전체 바이트 수·시간 진행량 상한 설정 |

M5 전까지는 이 표 미적용.

## 열린 결정
1. 국면1 주입 전략 (A) vs (B) — R2·R3 동의 필요
2. 6개 타깃 바이너리 구성 — harness-runner.md(P4)와 겹침, R1·R2와 조율 필요

합의되면 총괄이 decision-log.md에 기록.
