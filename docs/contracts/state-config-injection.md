# State/Config 주입 계약 (평가 → MAC·RLC)

> 상태: 🟡 국면 1 주입 전략 = **B안(설정별 바이너리 분리)** — 평가 채택, decision-log A4에서 RLC 동의 대기(D13 미확정) · 합의 후 결정일 기입
> RLC 담당은 mutation-api-review §2(2026-10-10)에서 B안을 RLC 로컬 하니스 구성으로 채택 제안함. 공식 동의는 decision-log A4 기록 대기.
> 국면 2(M5)는 설계만 있고 미합의. 이 계약은 양측 합의 + `docs/decision-log.md` 기록 후에 확정으로 본다.

두 국면으로 나눠서 계약한다 — 둘의 요구사항이 다르기 때문.

## 국면 1: M1~M4 (파서 단독 하니스) — 지금 적용

**원칙**: 파서는 무상태(인프라 my-rtle·RLC wjdalswl 확인) — "state" 주입은 필요 없고, "config"만 주입한다.

| 대상 | 주입해야 하는 config | 주입 방식 | 근거 |
|---|---|---|---|
| MAC `unpack()` | 없음 | — | 함수 자체가 self-describing (LCID로 CE 타입 결정) |
| RLC UM `rlc_um_read_data_pdu_header` | `sn_size` (6/12bit) | 함수 파라미터로 직접 전달 | PDU 안에 SN 폭 정보 없음(RLC wjdalswl 확인) |
| RLC AM 데이터 `rlc_am_read_data_pdu_header` | `sn_size` (12/18bit) | 함수 파라미터로 직접 전달 | 동일 |
| RLC AM STATUS `rlc_am_status_pdu` | `sn_size` (12/18bit) | 생성자 인자 | 동일 |

### 평가 입장: (B) 설정별 하니스 바이너리 분리
(A)는 퍼저 입력 첫 바이트를 config 선택용으로 소비하는 안, (B)는 설정별로 하니스 바이너리를 분리하는 안이다.
- RLC 6개 타깃: UM6 / UM12 / AM12 / AM18 / STATUS12 / STATUS18. MAC은 설정이 없어 1개. 합쳐서 **7개 타깃**.
- 각 타깃의 config 값은 바이너리 안에 고정한다. 퍼저 입력 바이트는 순수한 PDU만 담는다.
- 이유:
  - 입력 첫 바이트를 config 선택에 쓰는 (A)안은 그 바이트가 PDU 구조와 무관한 의미를 가져 corpus 재사용성이 떨어지고, 기존 유닛테스트 벡터를 시드로 그대로 쓸 수 없다.
  - 설정별 검사를 분리해서 관리하자는 RLC 노트 9절과 일치한다.
- field-aware 변형 하니스는 별도 바이너리 `<stem>_fa_fuzzer`로 둔다(하니스↔러너 계약 v1.1). 따라서 타깃 7개 × (기본 / field-aware) = **14개 바이너리**.
- config 값의 출처: `schemas/config_schema.json` v0.2에서 `role: harness_config`인 항목(`mode`, `pdu_kind`, `sn_length_um`, `sn_length_am`). 이 항목들은 `priority: null`이며 PDU 바이트 변형 대상이 아니다(mutation API #7의 연산자는 이 값을 건드리지 않는다).

### 바이너리 이름 규칙 (P4)
- 기본 변형 바이너리는 `<stem>_fuzzer`, field-aware 변형은 `<stem>_fa_fuzzer`이다. stem은 기본 바이너리 이름에서 `_fuzzer`를 뺀 부분이며, main에 이미 등록·실행된 긴 이름을 그대로 쓴다.
- 논리 타깃 id(실험 JSON 키, metrics target)는 RLC에서는 stem과 같고, MAC만 `mac_ul_sch`(stem은 `mac_ul_sch_pdu`)로 다르다.

| 논리 타깃 id | 기본 | field-aware | config profile (config_schema valid_profiles) |
|---|---|---|---|
| `mac_ul_sch` | `mac_ul_sch_pdu_fuzzer` | `mac_ul_sch_pdu_fa_fuzzer` | — (MAC은 config 없음) |
| `rlc_um_data_sn6` | `rlc_um_data_sn6_fuzzer` | `rlc_um_data_sn6_fa_fuzzer` | `um6` |
| `rlc_um_data_sn12` | `rlc_um_data_sn12_fuzzer` | `rlc_um_data_sn12_fa_fuzzer` | `um12` |
| `rlc_am_data_sn12` | `rlc_am_data_sn12_fuzzer` | `rlc_am_data_sn12_fa_fuzzer` | `am_data12` |
| `rlc_am_data_sn18` | `rlc_am_data_sn18_fuzzer` | `rlc_am_data_sn18_fa_fuzzer` | `am_data18` |
| `rlc_am_status_sn12` | `rlc_am_status_sn12_fuzzer` | `rlc_am_status_sn12_fa_fuzzer` | `am_status12` |
| `rlc_am_status_sn18` | `rlc_am_status_sn18_fuzzer` | `rlc_am_status_sn18_fa_fuzzer` | `am_status18` |

- 상태: 인프라 제안, MAC 동의(#39). RLC 동의와 decision-log 기록 대기. 이전 제안(`rlc_um6_fuzzer` 등)은 폐기한다.

## 국면 2: M5 (엔티티 레벨, state-aware) — 설계만, 적용은 M5

**원칙**: A1 state 모델(S1~S4)이 여기서부터 쓰인다.

| 계약 항목 | 내용 |
|---|---|
| state 표현 | 엔티티 하니스는 "PDU 하나"가 아니라 "PDU 여러 개 + 시간 진행 이벤트의 시퀀스"를 입력 단위로 받음(RLC 노트 12절) |
| state 전이 주입 | 하니스가 `tick()` 같은 수동 실행자로 타이머 진행을 제어 — 퍼저가 이벤트 순서·개수를 변형 |
| 초기화 규칙 | 한 시퀀스 실행 후 엔티티·타이머·대기 작업·가짜 상대를 반드시 리셋 (이전 입력 상태 누수 방지) |
| 제한 | 이벤트 수·전체 바이트 수·시간 진행량에 상한 설정 — "프로토콜 최대 길이"라고 표현하지 않음(RLC 주의사항) |

**M5 전까지는 이 표를 건드릴 필요 없음** — 지금 확정하는 건 국면 1뿐.

## 남은 결정
1. 국면 1 주입 전략 (A) vs (B): 평가 담당은 (B) 채택. decision-log A4에서 RLC 동의 대기(D13 미확정) — 동의 확인 후 결정일 기입
2. 14개 바이너리의 CMake 관리: 인프라 담당이 #39에서 `harness/common/targets.json` 단일 목록 + 기본/FA 쌍 등록 헬퍼를 제안(머지 대기)
3. 바이너리 이름 규칙: MAC 동의(#39). RLC 동의와 decision-log 기록 대기

합의되면 총괄이 `decision-log.md`에 기록.
