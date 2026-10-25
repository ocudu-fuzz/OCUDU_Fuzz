// Field-aware mutation — 공통 API (owner: R2). 계약: docs/contracts/mutation-api.md (v2).
// 순수 로직: raw 바이트 + 스키마만 다루며 OCUDU 파서에 의존하지 않는다(= mutator 측, harness 측과 분리).
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace ocudu_mutate {

// v2 공통 6종 + R3 요청 추가 3종(uint·enum_generic·chain, Q6). 미지정은 unknown.
enum class FieldKind { length, lcid_enum, reserved, flag, payload, count, uint, enum_generic, chain, unknown };

FieldKind kind_from_string(const std::string& s);
const char* kind_to_string(FieldKind k);

// 스키마 1필드(공통 로더 최소 필드). bit_offset = MSB-first, 옥텟1 MSB = 0.
struct FieldSpec {
  std::string name;
  uint32_t    bit_offset = 0;
  uint32_t    bit_width  = 0;
  FieldKind   kind       = FieldKind::unknown;
  int         priority   = 1;
};

// resolve가 현재 입력에서 실제로 위치를 확정한 필드(절대 bit offset). 반복/가변 구조는 resolve가 전개.
struct ResolvedField {
  std::string name;
  uint32_t    bit_offset = 0;
  uint32_t    bit_width  = 0;
  FieldKind   kind       = FieldKind::unknown;
  int         priority   = 1;
};

// v2 Schema: 정적 FieldSpec 목록 + 계층별 resolve 콜백(raw 바이트 → 실제 필드 위치).
struct Schema {
  std::vector<FieldSpec>                                               fields;
  std::function<std::vector<ResolvedField>(const uint8_t*, size_t)>    resolve;
};

// seed 기반 결정론 RNG (splitmix64). 동일 seed → 동일 수열 (v2 RNG 결정론, R4 #20).
struct Rng {
  uint64_t state;
  explicit Rng(uint64_t seed) : state(seed) {}
  uint64_t next()
  {
    uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z          = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z          = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
  }
  uint64_t below(uint64_t n) { return n ? next() % n : 0; }  // [0, n)
};

// MSB-first 비트 접근 (옥텟0 MSB = bit 0). width ≤ 64.
uint64_t get_bits(const uint8_t* buf, size_t size, uint32_t bit_off, uint32_t bit_w);
void     set_bits(std::vector<uint8_t>& buf, uint32_t bit_off, uint32_t bit_w, uint64_t val);

// 공통 로더: mac_ulsch_schema.json 류의 JSON 텍스트에서 subheader.fields[*]의
// {name,bit_offset,bit_width,kind,priority}를 읽어 Schema.fields 생성. (resolve는 호출측이 연결)
Schema load_schema_from_json(const std::string& json_text);

// field-aware 변형. 적용 가능한 필드가 없으면 LLVMFuzzerMutate 스탠드인으로 fallback하고 fallback 카운트.
// 반환 = 새 크기(≤ max_size). (libFuzzer LLVMFuzzerCustomMutator 자리)
size_t mutate(uint8_t* data, size_t size, size_t max_size, const Schema& schema, Rng& rng);

// count_mutation(bool fallback): v2 §러너연동 — 공통 mutate() 안에서 호출(공정성).
// ⚠️ 임시: 계약 v1.2 H11 확정 시 harness_common(R1)의 count_mutation으로 이관. 여기선 자체 카운터.
void     count_mutation(bool fallback);
uint64_t mutation_total();
uint64_t mutation_fallback();
void     mutation_reset();  // 테스트용

} // namespace ocudu_mutate
