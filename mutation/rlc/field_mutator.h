#pragma once

#include <cstddef>
#include <cstdint>

namespace ocudu_mutate { struct Rng; }

// RLC-only adapter for the current field catalog. This is not an implementation
// or finalization of the proposed shared mutation API.
namespace r3_rlc {

enum class profile : uint8_t { um6, um12, am_data12, am_data18 };
enum class operation : uint8_t { set_sn, set_so, transition_si, mismatch_si, truncate, byte_fallback };

struct field_view {
  size_t   bit_offset = 0;
  unsigned bit_width = 0;
  bool     present = false; // The complete field is available in this input.
  uint32_t value = 0;
};

struct resolved_pdu {
  field_view si;
  field_view sn;
  field_view so;
  size_t     header_bytes = 0;
  bool       header_complete = false;
};

struct mutation_result {
  size_t    size;
  bool      applied;
  bool      use_byte_fallback;
  operation selected;
};

// Resolves only complete fields. Does not require parser acceptance or repair
// malformed input. The selected header length can exceed size for truncation.
resolved_pdu resolve(const uint8_t* data, size_t size, profile selected);

// Explicit deterministic operators for tests and future shared-engine binding.
// argument is an actual SN/SO value, SI value (0..3), or requested truncated size.
// transition_si preserves all payload bytes and existing SN/SO/DC/P values;
// newly introduced SN=0 and SO=1. Bits reserved in both old/new layouts retain
// their values; newly reserved bits become 0 (old SN bits are not carried over).
// Reserved bits becoming SN bits use the new-SN policy, not their old value.
// Setting an existing value is a no-op. It is also a no-op for truncated
// headers or insufficient capacity. Empty input can bootstrap a header plus one
// zero payload byte if capacity permits. mismatch_si changes only SI bits.
// size is clamped to max_size before any access; max_size=0 permits data=nullptr.
mutation_result apply(uint8_t* data, size_t size, size_t max_size,
                      profile selected, operation op, uint32_t argument);

// Repeatable for identical bytes/size/max_size/profile/seed. No global RNG or
// libFuzzer symbols are used. The wrapper handles use_byte_fallback separately.
// The reference overload consumes the caller's common splitmix64 RNG directly.
mutation_result mutate(uint8_t* data, size_t size, size_t max_size,
                       profile selected, ocudu_mutate::Rng& rng);
mutation_result mutate(uint8_t* data, size_t size, size_t max_size,
                       profile selected, uint32_t seed);

} // namespace r3_rlc
