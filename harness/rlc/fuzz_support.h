#pragma once

#include "ocudu/adt/byte_buffer.h"
#include "ocudu/ocudulog/ocudulog.h"
#include <cstddef>
#include <cstdint>

// Each executable owns this initializer. No RLC protocol state survives an input.
extern "C" int LLVMFuzzerInitialize(int*, char***)
{
  ocudulog::fetch_basic_logger("RLC").set_level(ocudulog::basic_levels::none);
  return 0;
}

namespace r3_fuzz {

inline void observe(uint64_t value)
{
  // Keep decoded fields observable when the header parser is inlined. This is
  // iteration-local and deliberately imposes no new protocol validity rule.
  volatile uint64_t observation = value;
  (void)observation;
}

inline ocudu::expected<ocudu::byte_buffer> make_pdu(const uint8_t* data, size_t size)
{
  // Preserve every wire byte, including an empty/truncated/malformed PDU.
  // Use the fallback pool to avoid a fixed pool-capacity input ceiling. A real
  // allocation failure is handled by the caller before using expected::value().
  return ocudu::byte_buffer::create(ocudu::span<const uint8_t>(data, size),
                                   ocudu::get_default_fallback_byte_buffer_segment_pool());
}

} // namespace r3_fuzz
