# mutation-api.md — 필드 변형 API v2

> 사이: MAC(작성) · RLC · 평가(확정권자) · 인프라(러너 연동) · 상태: **v2 — 평가 승인 대기 (평가 10-19·인프라 10-23 요청 반영 완료, 2026-10-25)**
> P5 체인: MAC 작성 → 인프라·RLC·평가 리뷰 → 평가 승인 = 확정 → decision-log. 변경은 관련자 동의 + decision-log.
> v1(#7, 2026-10-18 머지; #31 LCID 예시 정정)의 "열린 질문 5개" 해소 + 평가·인프라 리뷰 반영.

## 목적
계층(MAC/RLC)·config 축이 **하나의 field-aware mutation 인터페이스**를 공유한다. 중복 구현 금지.
coverage-guided 엔진(libFuzzer) **위에서** 도는 mutation 전략 — 평가 baseline("엔진 위 전략 비교")과 정합.

## 범위 / 전제
- 입력·출력 = raw byte buffer (PDU 바이트). mutation은 바이트열을 받아 바이트열을 낸다.
- 스키마 주도: MAC=`schemas/mac_ulsch_schema.json`(MAC, #33) / RLC=`schemas/rlc_*_schema.json`(RLC, #36·#37) / config=`schemas/config_schema.json`(평가, #22). **config_schema는 계층 스키마를 참조만** 한다(중복 금지, D10).
- **비트 번호 = MSB-first**: 각 필드 `bit_offset`은 PDU/subheader 시작의 **옥텟1 MSB = offset 0** 기준, octet-major 누적. MAC·RLC 스키마 공통 규약.
- 공통 연산자 **6개 고정**. RLC 전용 연산자는 v2.1(#38)로 분리, config/state 전용은 M5로 미룸.
- C++17. libFuzzer custom mutator로 바인딩. `span`은 OCUDU span 사용(`std::span`은 C++20).

## 핵심 타입
```
enum class FieldKind {
  length, lcid_enum, reserved, flag, payload, count,   // v2 공통 6종
  uint, enum_generic, chain                            // RLC 요청 추가(Q6, 평가 동의): 범용 정수경계/열거/반복(STATUS NACK 등)
};

struct FieldSpec {            // 스키마 1필드 = 1 FieldSpec
  std::string name;           // 스키마 필드 키 (MAC·RLC 공통; v1의 id → name)
  size_t      bit_offset;     // MSB-first, 옥텟1 MSB = 0
  size_t      bit_width;      // 정수
  FieldKind   kind;
  std::string constraint;     // 선택
  int         priority;       // 정수(3=최상 … 1), mutation hotspot 우선순위
};

struct Schema {
  std::vector<FieldSpec> fields;
  std::function<std::vector<ResolvedField>(span<const uint8_t>)> resolve;  // 가변구조 해석
};

// libFuzzer LLVMFuzzerCustomMutator 시그니처에 정렬
size_t mutate(uint8_t* data, size_t size, size_t max_size, const Schema& schema, Rng& rng);
```

## 공통 로더 — 최소 필드 (스키마 통일 지점)
- 공통 로더가 요구하는 최소 FieldSpec = **`name` · `bit_offset` · `bit_width` · `kind` · `priority`**. bit_offset·bit_width·priority는 **정수값**. 나머지(constraint 등)는 선택.
- 각 계층 스키마 JSON이 이 최소 필드를 제공 → 공통 로더·연산자가 소비. config_schema는 계층 스키마 참조(D10).
- MAC 스키마(#33)는 로더 포맷 반영 완료(subheader.fields에 name·kind·priority, 정수 bit_width).

## no-op / fallback 정책
- `mutate()`가 현재 입력에서 **적용 가능한 필드를 못 찾으면**(resolve 결과 공집합 등) field-aware 변형을 포기하고 **`LLVMFuzzerMutate`(libFuzzer 기본 변형)로 fallback**하며, 그 호출을 **fallback으로 카운트**한다. (no-op/크래시로 캠페인을 멈추지 않음.)

## 폴더 구조 / 담당 / 빌드
- `mutation/common` (MAC): JSON 로더 + 연산자 6개 + seed 기반 결정론 RNG + `count_mutation()`. **CMake library target.**
- `mutation/mac` (MAC): MAC subPDU 순회 resolve. (library target)
- `mutation/rlc` (RLC): RLC resolve — **v2.1(#38)로 분리.**
- FA 하니스는 이 라이브러리를 **`MUTATOR_LIBS`로 연결**(#39 `ocudu_fuzz_add_harness_pair`). **로더·연산자 = 공통 / resolve = 계층별.**

## field-aware 연산자 — 공통 6개 (고정, 우선순위=스키마 priority 정수)
1. **length boundary** — 0, ±1, max. ★MAC 1순위 (길이검사식 5개 겨냥)
2. **length/actual mismatch** — 길이 필드 ↔ 실제 payload 불일치
3. **invalid enum** — LCID 예약/미정의 = **37~42·47**(#31). 53~56은 정의된 CE이므로 제외
4. **reserved/flag flip** — R/F 비트 토글(8/16bit 분기 교란)
5. **count flood** — subPDU 개수 한도(MAC 4096) 부근
6. **truncation** — 끝 절단 → "not enough bytes" 분기 유도

> **RLC 전용 연산자**(SN/SO 정수경계, SI·E 변경 후 필드 위치 재계산, STATUS NACK 체인)는 **v2.1(#38, RLC)로 분리** — 본 v2(MAC) 승인 조건 아님.

## RNG 결정론
동일 (raw input, schema, API 버전, libFuzzer seed) → 동일 변형 보장. 평가 #20 공정성("동일 seed·반복 재현")과 일치. `LLVMFuzzerCustomMutator(Data,Size,MaxSize,Seed)`의 Seed를 공통 Rng에 연결.

## crossover
custom **mutator만** 우리 구현. custom crossover는 두지 않음(libFuzzer 기본 유지). → 두 arm 차이 = mutation 전략만, crossover는 통제변인.

## 러너 연동 (계약 v1.1 → v1.2)
- FA 바이너리 이름 = **긴 이름 `<stem>_fa_fuzzer`** (main 관례 유지). 기본 = `<stem>_fuzzer`. MAC = `mac_ul_sch_pdu_fuzzer` / `mac_ul_sch_pdu_fa_fuzzer`.
- 파서 판정 직후 `count_input()` 1회 (H10, valid ratio).
- **`count_mutation(bool fallback)` 호출 위치 = 공통 `mutate()` 안** (MAC·RLC 동일 방식 = 공정성). 계약 **v1.2 H11**로 인프라 반영 요청(#42).
- **fallback 비율 p = (fallback한 `mutate()` 호출 수) / (전체 `mutate()` 호출 수)** (평가 정의, #20 공정성 지표).
- 기본 빌드에 known-crash skip 없음 — opt-in `OCUDU_FUZZ_SKIP_KNOWN`(H7). **skip 정책은 평가·MAC 결정; 결정 시 두 arm 동일 빌드.**

## field-aware 비율 — blend (v2.x, P11)
FA 뮤테이터는 호출마다 **field-aware 구조 변형** 과 **generic(libFuzzer 기본) 변형** 중 하나를 결정론적으로 고른다. 비율은 env **`OCUDU_MUTATE_FA_RATIO`** (0~100, 기본 **50**). `100`=순수 field-aware(v1), `0`=순수 generic, `50`=blend(기본).

- **결정 근거 (통제 실험, 10-28):** D18 플래그(`-len_control=100 -max_len=4096 -timeout=5 -rss_limit_mb=2048`), skip-known ON, 300s×3seed.

  | arm | cov (3회) | ft (3회) | exec/s |
  |---|---|---|---|
  | base | 241·241·241 | 1035·1047·1046 | 54k~80k |
  | FA v1 (100%) | 226·227·226 | 492·526·488 | 45k~49k |
  | FA blend (50%) | 241·241·241 | 976·991·1007 | 13k~21k |

  순수 v1은 libFuzzer 기본 변형 다양성을 잃어 cov·ft가 **재현성 있게** 좁다(3회 범위가 base·blend와 **비겹침**). blend는 generic 50%를 섞어 cov를 base 수준(241)으로 복구. → **P11 = blend(기본 50%)로 결정**(MAC, 10-28). base 대비 FA 우열 판정은 본 노브와 무관한 본 실험(M4/M6)의 질문.
- **공정성:** blend는 **FA arm 내부**의 전략일 뿐 — base 바이너리는 커스텀 뮤테이터가 없어 영향 없음. 두 arm의 유일한 차이는 여전히 mutation 전략뿐(crossover·seed·플래그 통제).
- **fallback p 의미(Q7 연동):** blend에서 **generic을 고른 호출은 `count_mutation(fallback=true)`로 집계**. 따라서 fallback 비율 p = (field-aware `mutate()` 내부 fallback + blend-generic 호출) / 전체 호출. p는 "비(非)구조 변형 비율"을 뜻하며 blend 기본 50%에선 하한 ≈0.5.
- **연산자 추가 아님:** 공통 6개 고정 유지(v2 범위). blend는 비율 노브이며 새 연산자가 아니다.

## 결정 / 대기 (v1 "열린 질문" + 평가·인프라 리뷰 반영)
| # | 항목 | 결론 | 상태 |
|---|---|---|---|
| Q1 | 연산자 셋 | 공통 6개 고정 · RLC 전용=v2.1(#38) · config/state=M5 | 평가 승인 대기 |
| Q2 | 스키마 통일 | 최소 필드(name·bit_offset·bit_width·kind·priority), 정수, MSB-first | 평가 승인 대기 |
| Q3 | RNG 결정론 | 필요(seed→동일 변형), 평가 #20과 일치 | 평가 승인 대기 |
| Q4 | mutator vs crossover | custom mutator만, crossover=libFuzzer 기본 | 평가 승인 대기 |
| Q5 | resolve 위치 | 계층별(mac/rlc), 로더·연산자 공통 | 평가 승인 대기 |
| Q6 | RLC용 kind | uint·enum_generic·chain 추가 | 평가 동의 · RLC v2.1(#38) |
| Q7 | fallback p · count 위치 | p=fallback/전체, `count_mutation`=공통 `mutate()` 안 | 평가 정의 / 인프라 v1.2 H11(#42) |
| Q8 | name·MSB-first·정수 통일 | 반영 완료 | ✅ |
| Q9 | FA 비율(P11) | blend 기본 50%(§P11, 통제실험 10-28) | ✅ MAC 결정 · 이의 Wed런 전까지 |

## 참고
- 크래시가 나와도 **재현 사실**까지만 기록. 취약점 단정 금지.
