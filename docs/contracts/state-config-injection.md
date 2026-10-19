# State/Config 주입 계약 (R4 → R2·R3)

> 상태: 🟡 국면 1 주입 전략 = **B안(설정별 바이너리 분리)** — R4 채택, decision-log A4에서 R3 동의 대기(D13 미확정) · 합의 후 결정일 기입
> mutation-api-review §2에서 B안을 채택 제안해 주신 걸 확인했습니다. #23에 정식 동의 한 줄 남겨 주시면, 결정일을 기입하고 decision-log A4 기록을 요청하겠습니다.
> 국면 2(M5)는 설계만 있고 미합의. 이 계약은 양측 합의 + `docs/decision-log.md` 기록 후에 확정으로 본다.

두 국면으로 나눠서 계약한다 — 둘의 요구사항이 다르기 때문.

## 국면 1: M1~M4 (파서 단독 하니스) — 지금 적용

**원칙**: 파서는 무상태(R1 my-rtle·R3 wjdalswl 확인) — "state" 주입은 필요 없고, "config"만 주입한다.

| 대상 | 주입해야 하는 config | 주입 방식 | 근거 |
|---|---|---|---|
| MAC `unpack()` | 없음 | — | 함수 자체가 self-describing (LCID로 CE 타입 결정) |
| RLC UM `rlc_um_read_data_pdu_header` | `sn_size` (6/12bit) | 함수 파라미터로 직접 전달 | PDU 안에 SN 폭 정보 없음(R3 wjdalswl 확인) |
| RLC AM 데이터 `rlc_am_read_data_pdu_header` | `sn_size` (12/18bit) | 함수 파라미터로 직접 전달 | 동일 |
| RLC AM STATUS `rlc_am_status_pdu` | `sn_size` (12/18bit) | 생성자 인자 | 동일 |

### R4 입장: (B) 설정별 하니스 바이너리 분리
- RLC 6개 타깃: UM6 / UM12 / AM12 / AM18 / STATUS12 / STATUS18. MAC은 설정이 없어 1개. 합쳐서 **7개 타깃**.
- 각 타깃의 config 값은 바이너리 안에 고정한다. 퍼저 입력 바이트는 순수한 PDU만 담는다.
- 이유:
  - 입력 첫 바이트를 config 선택에 쓰는 (A)안은 그 바이트가 PDU 구조와 무관한 의미를 가져 corpus 재사용성이 떨어지고, 기존 유닛테스트 벡터를 시드로 그대로 쓸 수 없다.
  - 설정별 검사를 분리해서 관리하자는 R3 노트 9절과 일치한다.
- field-aware 변형 하니스는 별도 바이너리 `<target>_fa_fuzzer`로 둔다(하니스↔러너 계약 v1.1). 따라서 타깃 7개 × (기본 / field-aware) = **14개 바이너리**.
- config 값의 출처: `schemas/config_schema.json` v0.2에서 `role: harness_config`인 항목(`mode`, `sn_length_um`, `sn_length_am`). 이 항목들은 `priority: null`이며 PDU 바이트 변형 대상이 아니다(mutation API #7의 연산자는 이 값을 건드리지 않는다).

### 바이너리 이름 규칙 (현재 R1 러너 기준)
- 기본 변형 바이너리는 `<논리 타깃>_fuzzer`이다. 논리 타깃은 R1 러너 설정(`runner/experiments/m4-prelim.json`)의 이름을 따른다: `mac_ul_sch`(바이너리 `mac_ul_sch_pdu_fuzzer`), `rlc_um_data_sn6`, `rlc_um_data_sn12`, `rlc_am_data_sn12`, `rlc_am_data_sn18`, `rlc_am_status_sn12`, `rlc_am_status_sn18`.
- field-aware 변형은 `<논리 타깃>_fa_fuzzer`이다(하니스↔러너 계약 v1.1). MAC의 field-aware 바이너리 이름은 R1·R2와 확정한다.
- 최종 이름은 P4(R1·R2·R3)에서 확정한다. 이전 제안(`rlc_um6_fuzzer` 등)은 폐기한다.

## 국면 2: M5 (엔티티 레벨, state-aware) — 지금은 설계만, 적용은 M5

**원칙**: A1 state 모델(S1~S4)이 여기서부터 쓰인다.

| 계약 항목 | 내용 |
|---|---|
| state 표현 | 엔티티 하니스는 "PDU 하나"가 아니라 "PDU 여러 개 + 시간 진행 이벤트의 시퀀스"를 입력 단위로 받음(R3 노트 12절) |
| state 전이 주입 | 하니스가 `tick()` 같은 수동 실행자로 타이머 진행을 제어 — 퍼저가 이벤트 순서·개수를 변형 |
| 초기화 규칙 | 한 시퀀스 실행 후 엔티티·타이머·대기 작업·가짜 상대를 반드시 리셋 (이전 입력 상태 누수 방지) |
| 제한 | 이벤트 수·전체 바이트 수·시간 진행량에 상한 설정 — "프로토콜 최대 길이"라고 표현하지 않음(R3 주의사항) |

**M5 전까지는 이 표를 건드릴 필요 없음** — 지금 확정하는 건 국면 1뿐.

## 남은 결정
1. 국면 1 주입 전략 (A) vs (B): R4는 (B) 채택. decision-log A4에서 R3 동의 대기(D13 미확정) — 동의 확인 후 결정일 기입
2. 14개 바이너리를 CMake에서 어떻게 관리할지(타깃 목록 변수, 공통 소스 재사용 방식) — P4(R1·R2)와 겹치는 영역, R1과 조율
3. 바이너리 이름 규칙 확정 (위 제안)
