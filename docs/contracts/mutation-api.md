# mutation-api.md — 필드 변형 API v2

> 사이: R2(작성) · R3 · R4(확정권자) · R1(러너 연동) · 상태: **v2 — R4 확정 대기 (답변 기한 10/22 목)**
> P5 체인: R2 작성(this) → R1·R3·R4 리뷰 → R4 승인 = 확정 → decision-log. 변경은 관련자 동의 + decision-log.
> v1(#7, 2026-10-18 머지; #31 LCID 예시 정정)의 "열린 질문 5개"에 제안 답을 달고 아래 §결정/대기 표로 정리.

## 목적
계층(MAC/RLC)·config 축이 **하나의 field-aware mutation 인터페이스**를 공유한다. 중복 구현 금지.
coverage-guided 엔진(libFuzzer) **위에서** 도는 mutation 전략 — R4 baseline("엔진 위 전략 비교")과 정합.

## 범위 / 전제
- 입력·출력 = raw byte buffer (PDU 바이트). mutation은 바이트열을 받아 바이트열을 낸다.
- 스키마 주도: MAC=`schemas/mac_ulsch_schema.json`(R2, #33) / RLC=`schemas/rlc_*_schema.json`(R3) / config=`schemas/config_schema.json`(R4). **config_schema는 MAC/RLC 스키마를 참조만** 한다(중복 금지, D10).
- 연산자 **6개 고정**(추가 없음). config/state 전용 연산자는 M5로 미룸.
- C++17. libFuzzer custom mutator로 바인딩. `span`은 OCUDU span 사용(`std::span`은 C++20).

## 핵심 타입
```
enum class FieldKind { length, lcid_enum, reserved, flag, payload, count
                       /* +RLC: si, e, sn, so — R3 목록 확정 후 확장 */ };

struct FieldSpec {            // 스키마 1필드 = 1 FieldSpec
  std::string id;
  size_t      bit_offset;
  size_t      bit_width;
  FieldKind   kind;
  std::string constraint;     // 선택
  int         priority;       // mutation hotspot 우선순위
};

struct Schema {
  std::vector<FieldSpec> fields;
  std::function<std::vector<ResolvedField>(span<const uint8_t>)> resolve;  // 가변구조 해석
};

// libFuzzer LLVMFuzzerCustomMutator 시그니처에 정렬
size_t mutate(uint8_t* data, size_t size, size_t max_size, const Schema& schema, Rng& rng);
```

## 공통 로더 — 최소 필드 (스키마 통일 지점)
- 공통 로더가 요구하는 최소 FieldSpec = **`id` · `bit_offset` · `bit_width` · `kind` · `priority`**. 나머지(constraint 등)는 선택.
- 각 계층 스키마 JSON이 이 최소 필드를 제공 → 공통 로더·연산자가 소비. config_schema는 계층 스키마 참조(D10).
- ⚠️ **R2 후속(Q9):** 현재 `mac_ulsch_schema.json`(#33)은 정적 recon 포맷(`subheader.fields[*]`의 name/constraint/mutation_value + mutation_hotspots)이라 로더 최소 필드(id/kind/priority)와 1:1이 아님 → 로더용 필드 매핑/뷰를 추가하는 후속 PR 예정.

## 폴더 구조 / 담당
- `mutation/common` (R2): JSON 로더 + 연산자 6개 + seed 기반 결정론 RNG.
- `mutation/mac` (R2): MAC subPDU 순회 resolve.
- `mutation/rlc` (R3): RLC resolve(profile·조건부 필드).
- **로더·연산자 = 공통 / 필드 해석(resolve) = 계층별.**

## field-aware 연산자 — v1 필수 셋 6개 (고정, 우선순위=스키마 priority)
1. **length boundary** — 0, ±1, max. ★MAC 1순위 (길이검사식 5개 겨냥)
2. **length/actual mismatch** — 길이 필드 ↔ 실제 payload 불일치
3. **invalid enum** — LCID 예약/미정의 = **37~42·47**(#31). 53~56은 정의된 CE이므로 제외
4. **reserved/flag flip** — R/F 비트 토글(8/16bit 분기 교란)
5. **count flood** — subPDU 개수 한도(MAC 4096) 부근
6. **truncation** — 끝 절단 → "not enough bytes" 분기 유도

## RNG 결정론
동일 (raw input, schema, API 버전, libFuzzer seed) → 동일 변형 보장. R4 #20 공정성("동일 seed·반복 재현")과 일치. `LLVMFuzzerCustomMutator(Data,Size,MaxSize,Seed)`의 Seed를 공통 Rng에 연결.

## crossover
custom **mutator만** 우리 구현. custom crossover는 두지 않음(libFuzzer 기본 유지). → 두 arm 차이 = mutation 전략만, crossover는 통제변인.

## 러너 연동 (계약 v1.1, `docs/contracts/harness-runner.md`)
- field-aware 바이너리 이름 = **`<target>_fa_fuzzer`** (예: `mac_ul_sch_pdu_fa_fuzzer`).
- 파서 판정 직후 `count_input()` 1회 (H10, valid ratio).
- 기본 빌드에 known-crash skip 없음 — opt-in `OCUDU_FUZZ_SKIP_KNOWN` (H7).
- field-aware가 적용 못 한 입력은 fallback(libFuzzer 기본 변형) — **fallback 비율 p 기록**(R4 #20 공정성 지표).

## 결정 / 대기 (v1 "열린 질문" 해소안)
| # | 항목 | 제안 답 | 상태 |
|---|---|---|---|
| Q1 | 연산자 셋 충분? | 6개 고정. config/state 전용은 M5 | 제안 → R4 |
| Q2 | 스키마 JSON 통일 | 공통 로더 최소 필드(id·bit_offset·bit_width·kind·priority)만 통일, config는 참조(D10) | 제안 → R4 |
| Q3 | RNG 결정론 | 필요. seed→동일 변형, R4 #20과 일치 | 제안 → R4 |
| Q4 | mutator vs crossover | custom mutator만, crossover=libFuzzer 기본 | 제안 → R4 |
| Q5 | resolve 위치 | 계층별(mac/rlc), 로더·연산자 공통 | 제안 → R4 |
| Q6 | RLC용 kind (SI·E·SN·SO) | R3 목록 받아 FieldKind 확장 | 대기 → R3 |
| Q7 | 러너 연동(이름·count_input·p) | 위 §러너 연동 | 대기 → R1 |
| Q8 | mutation/common 구현 담당 | R2 | 확정(R2) |
| Q9 | MAC 스키마 로더 포맷 전환 | #33 recon → 로더 필드 매핑 후속 PR | 대기(R2) |

## 참고
- 크래시가 나와도 **재현 사실**까지만 기록. 취약점 단정 금지.
