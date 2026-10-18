# mutation-api.md — 필드 변형 API v1 초안

> 사이: R2 · R3 · R4 · 기한: M2 (10/12) · 상태: 초안 (R2 작성, 2026-10-05) → R4 확정 대기
> P5 체인: R2 초안 → R4 확정(W2) → R3 적용. 변경은 양쪽 동의 + decision-log.

## 목적
계층(MAC/RLC)·config 축이 하나의 field-aware mutation 인터페이스를 공유한다. 중복 구현 금지.
coverage-guided 엔진(libFuzzer) 위에서 도는 mutation 전략 — R4 baseline 정의와 정합.

## 범위 / 전제
- 입력·출력 = raw byte buffer (PDU 바이트).
- 스키마 주도: MAC=mac_ulsch_schema.json(R2) / RLC=rlc_*_schema.json(R3,TBD) / config=config_schema.json(R4)
- C++17, libFuzzer custom mutator 바인딩.

## 핵심 타입 (v1)
enum class FieldKind { length, lcid_enum, reserved, flag, payload, count };
struct FieldSpec { string id; size_t bit_offset; size_t bit_width; FieldKind kind; string constraint; int priority; };
struct Schema { vector<FieldSpec> fields; function<vector<ResolvedField>(span<const uint8_t>)> resolve; };
size_t mutate(uint8_t* data, size_t size, size_t max_size, const Schema& schema, Rng& rng);
  // libFuzzer LLVMFuzzerCustomMutator 시그니처에 정렬

## field-aware 연산자 — v1 필수 셋 (우선순위=스키마 priority/hotspot)
1. length boundary (0, ±1, max)  ★MAC 1순위 (T2-1 5개 길이검사식)
2. length/actual mismatch
3. invalid enum (LCID 예약/미정의 예 37-42·47; 53-56은 정의된 CE이므로 제외 — config_schema v0.2/#22, decision-log A6)
4. reserved/flag flip (R/F 비트)
5. count flood (subPDU 한도 4096 부근)
6. truncation ("not enough bytes" 유도)

## 스키마 연결
JSON → Schema(FieldSpec[]+resolve) 로더. v1=MAC 레퍼런스 구현. RLC/config는 로더·연산자 재사용, 스키마만 교체.

## libFuzzer 통합
각 하니스가 LLVMFuzzerCustomMutator에서 mutate() 호출. coverage=엔진 / field 선택=이 API.

## R4 확정 때 열린 질문
1. 연산자 셋 v1 6개로 충분? config/state 전용 추가?
2. 스키마 JSON 포맷 통일(mac ↔ config)
3. RNG 결정론(동일 seed·3회 반복 재현성)
4. custom mutator만 vs crossover 분리
5. resolve 콜백 계층별 vs 공통 프레임워크
