#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include <vector>

namespace ocudu_mutate { struct Rng; }

namespace r3_rlc::status {
enum class profile : uint8_t { sn12, sn18 };
enum class operation : uint8_t {
  set_ack_sn, set_nack_sn, set_so_start, set_so_end, set_range,
  transition_e1, transition_e2, transition_e3, insert_nack, shrink_nacks,
  mismatch_e1, mismatch_e2, mismatch_e3, truncate, bootstrap, byte_fallback
};
inline constexpr size_t header_index = std::numeric_limits<size_t>::max();

struct field_view {
  size_t bit_offset = 0;
  unsigned bit_width = 0;
  bool present = false;
  uint32_t value = 0;
};
struct nack_view {
  size_t byte_offset = 0, byte_length = 0;
  field_view sn, e1, e2, e3, reserved, so_start, so_end, range;
  bool complete = false;
};
struct resolved_pdu {
  field_view dc, cpt, ack_sn, e1, reserved;
  bool header_complete = false, chain_complete = false, trailing_data = false;
  size_t consumed = 0;
  // Includes an incomplete final NACK when E1 requests unavailable bytes.
  std::vector<nack_view> nacks;
};
struct mutation_result {
  size_t size;
  bool applied;
  bool use_byte_fallback;
  operation selected;
};

// Complete fields only; does not reject malformed DC/CPT/reserved values.
// chain_complete means every E1-requested item is present, independently of tail.
resolved_pdu resolve(const uint8_t* data, size_t size, profile selected);

// Scalars: argument is the exact new field value; index selects the NACK.
// E2/E3: argument 0/1 removes/adds SO pair or range, preserving other bytes.
// E1: index=header_index selects the fixed header; otherwise selects a NACK.
//   0 removes all following entries; 1 appends one default NACK iff E1 was 0.
// insert_nack: index is insertion position [0,nacks.size()], argument=NACK_SN.
// shrink_nacks: removes count entries beginning at index; count must be >0.
// mismatch_e*: set the selected flag only; argument must be 0/1.
// truncate: argument is requested byte length; bootstrap: empty -> ACK-only.
// Structural edits require a complete chain without trailing bytes. They retain
// existing DC/CPT/reserved bits, ACK and unchanged entries. New SO=0/FFFF,
// new range=1; inserted NACK has no extensions and reserved=0.
// No-op/capacity failure leaves input unchanged. size>max_size returns max_size
// without reads/writes. max_size=0 permits nullptr. No fallback is called here.
mutation_result apply(uint8_t* data, size_t size, size_t max_size, profile selected,
                      operation op, size_t index = 0, uint32_t argument = 0, size_t count = 1);
mutation_result mutate(uint8_t* data, size_t size, size_t max_size, profile selected,
                       ocudu_mutate::Rng& rng);
mutation_result mutate(uint8_t* data, size_t size, size_t max_size, profile selected, uint32_t seed);
} // namespace r3_rlc::status
