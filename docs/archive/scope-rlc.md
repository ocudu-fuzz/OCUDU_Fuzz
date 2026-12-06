# R3 RLC — W1·W2 작업

담당: R3 (@wjdalswl) · 작성 기준: 2026-10-10 · OCUDU: `dev@ef6f83ce1c`

W1(10/05)·W2(10/12) R3 범위에 해당하는 문서·필드 스키마·파서 하니스 초안을 준비했다. 2026-10-19 후속 작업으로 P4 v1.1·H10 연결과 Linux libFuzzer/ASan/UBSan 실행·coverage 검증을 완료했다. 상세 결과는 [리뷰 대응 검증 기록](rlc/review-validation-2026-10-19.md)에 기록했다. 공통 mutation 엔진·RLC resolver 및 FA 타깃 연결은 후속 작업이다.

| 주차 / 할 일 | 산출물 | 상태 |
|---|---|---|
| W1 진입점 인수(R1 후보의 코드 확인) | [entrypoints.md](../reports/rlc-entrypoints.md) | UM data / AM data / AM STATUS 확인 |
| W1 TS 38.322 핵심 절 정독 | [ts-38.322-notes.md](../reports/rlc-ts38322-notes.md) | 공식 ETSI V18.2.0 기준 절·비트 배치·경계 정리 |
| W2 RLC 필드 스키마(A-03) | [rlc_pdu_schema.json](../../schemas/rlc_pdu_schema.json), [인계안](rlc/config-entry-handoff.md) | 6 profile 작성·독립 벡터 검증; R4 config 반영 대기 |
| W2 mutation API RLC 적용 검토 | [mutation-api-review.md](rlc/mutation-api-review.md) | API 적용 검토 완료; P5 문서 병합, 공통 엔진·resolver 연결은 후속 |
| W2 UM/AM 하니스 착수(A-05) | [harness/rlc](../../harness/rlc/README.md) | 6 고정 SN target·공통 CMake/H10 연동; Linux 실행·coverage 검증 완료 |

## 먼저 읽을 자료

- **중간발표 이후 ① 담당(11/16·11/23):** [커버리지 맵·벤치마크](../../eval/coverage-map/README.md), [OAI 부착점 검토](../../eval/coverage-map/OAI-entrypoint-review.md). 기존 주간보고의 RLC 구현 역할과 구분한다.

1. [W1 보고](rlc/w1-report.md), [W2 보고](rlc/w2-report.md): 노션에 옮길 수 있는 R3 요약과 완료/대기 구분.
2. [진입점](../reports/rlc-entrypoints.md): 고정 소스의 정확한 함수 위치, 실제 호출자, 파서와 엔티티 상태의 차이.
3. [config 인계안](rlc/config-entry-handoff.md): R4에게 필요한 6 profile/entry 매핑. R4 파일은 직접 수정하지 않았다.
4. [하니스 안내](../../harness/rlc/README.md): 소스/seed 생성 및 R1 통합 조건.
5. [mutation API v2.1 RLC 확장 제안](rlc/mutation-api-v2.1-proposal.md): MAC 6개와 분리한 SN/SO·SI·STATUS NACK 연산, R3 resolve 담당, 단계별 수용 기준을 정리함. §6.1에 2026-10-28~11-02 STATUS 목표 일정과 data FA 4개·STATUS FA 2개의 실험 진입 조건을 기록함.

## 스키마 읽는 법과 재검증

A-03은 `r3-rlc-field-catalog` 형식의 **wire field catalog**이다. JSON Schema(문서 검증용 규격)나 공통 mutation API 구현체가 아니다. 2026-10-20에 정수형 priority와 name/id별 로더 입력 변환·검증을 완료했다. [로더 입력 인계 문서](rlc/loader-schema-handoff.md)에 형식과 실행 명령을 정리했다. v2.1 분리안은 2026-10-26 D17로 승인·병합됐으며 공통 runtime 로더·resolver·FA 연결과 실행 검증은 후속 작업이다.

- `bit_offset`은 MSB0, network byte order 기준이며 PDU 시작을 원점으로 한다.
- data profile은 SI별 `variants`에 완전한 헤더 필드를 열거한다. `select`는 variant 선택 조건이며 PDU wire 값이다.
- STATUS의 `nacks.variants`는 E2/E3별 NACK 항목 레이아웃이다. 이 항목 내부 offset은 **현재 NACK 시작**을 원점으로 한다. 고정 헤더 E1이 첫 항목을, 각 항목 E1이 다음 항목을 지시한다.
- `value`는 해당 profile/variant의 명목 wire 값, `transmit_value`는 reserved bit 송신값이다. 하니스의 사전 필터가 아니며 틀린 값도 원 파서에 보낸다.
- `minimum_payload_bytes=1`은 정상 seed의 정책이다. 원 파서의 accept/reject 규칙으로 사용하지 않는다.
- SN·SO의 표현 가능 범위와 표준 의미·파서 허용 여부는 별개다. `check_schema.py`도 표준 적합성 판정기가 아니다.

저장소 루트에서:

```sh
python3 schemas/tools/check_rlc_schema.py
```

이 검사는 6 profile의 비트 영역 누락/중복, SI별 SN/SO 존재와 헤더 길이, 고정 upstream header의 알려진 값, STATUS E2/E3 조합과 절단 경계를 확인한다. OCUDU 코드를 실행하거나 sanitizer 통과를 입증하지 않는다.

## 소유권과 변경 경계

기존 파일 변경은 R3의 이 README와 `harness/rlc/README.md`에 한정한다. 신규 파일도 `docs/archive/rlc/`, `harness/rlc/`, OWNERS의 A-03 경로인 `schemas/rlc_*.json`만 사용한다. 공용 mutation 엔진, R1 인프라, R2 MAC, R4 config/eval, 공식 `docs/milestones.md`·`docs/decision-log.md`는 수정하지 않는다. P4/P5 상태는 최신 main의 decision-log를 따른다.

## OAI RLC 후속 실험

[UM SN12에서 FA와 baseline 비교 및 두 UE 수신 격리 시험](../../eval/oai-evaluation/README.md)에서 질문별 결과와 재실행 방법을 확인할 수 있다.
