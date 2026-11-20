# OWNERS — 누가 무엇의 주인인가

> 갱신: 2026-10-05 · 새 산출물을 만들기 전에 B표에 있는지 먼저 확인.

## A. 영역별 주인

| 역할 | GitHub | 영역 | 폴더 |
|---|---|---|---|
| R1 인프라·오라클 | @my-rtle | 빌드·sanitizer·러너·크래시 분류·fuzz 스캐폴딩 | `harness/common` `runner` `oracle` `scripts` `third_party` |
| R2 MAC (총괄) | @jaece9699 | MAC 하니스·MAC 스키마·MAC mutation | `harness/mac` `mutation/mac` |
| R3 RLC | @wjdalswl | RLC 하니스·RLC 스키마·RLC mutation | `harness/rlc` `mutation/rlc` |
| R4 State·Config + 평가 | @yjudy0531 | state 모델·config 축·지표·baseline·발표/보고서 뼈대 | `eval` `mutation/config` |

공용(주인 = 합의체, 기록 = 총괄): `mutation/common` · `docs/contracts`

## B. 산출물 목록

| ID | 산출물 | 주인 | 위치 | 상태 |
|---|---|---|---|
| A-01 | MAC UL-SCH 스키마 | R2 | `schemas/mac_ulsch_schema.json` | 🟡 초안(업로드 전) |
| A-02 | Config 스키마 | R4 | `schemas/config_schema.json` | 🟡 초안, RLC entry TBD |
| A-03 | RLC 스키마 | R3 | `schemas/rlc_*.json` | ⬜ |
| A-04 | MAC 하니스 | R2 | `harness/mac/` | ⬜ (P4 대기) |
| A-05 | RLC 하니스 | R3 | `harness/rlc/` | ⬜ |
| A-06 | fuzz 스캐폴딩·sanitizer 빌드 | R1 | `harness/common/` `oracle/` | ⬜ |
| A-07 | 러너 | R1 | `runner/` | ⬜ (P4 대기) |
| A-08 | 공통 mutation API | 공용 | `mutation/common/` + `docs/contracts/mutation-api.md` | ⬜ 미합의 |
| A-09 | 지표 정의서 | R4 | `docs/roles/R4-state-eval/` | 🟡 |
| A-10 | baseline 설계 | R4 | `docs/roles/R4-state-eval/` | 🟡 |
| A-11 | 중간발표 후 커버리지 벤치마크 및 OAI UM 부착 실험 | R3 (① 담당) | [11/16 기준선](roles/R3-rlc/coverage-map/README.md) · [11/23 전후 비교 및 OAI 실험](roles/R3-rlc/deep-coverage/README.md) | 11/16 기준선·미도달 목록에 이어 동일 환경 재측정 및 OAI 수신 결과 보고 |

⚠️ 스키마 주인 일원화(P2)는 9/28 기준 미결 — 확정되면 위 표 갱신.
