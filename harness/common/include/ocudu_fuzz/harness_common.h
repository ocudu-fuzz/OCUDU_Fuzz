// Shared helpers for OCUDU_Fuzz libFuzzer harnesses (owner: R1).
// The harness-side rules these helpers implement are in docs/contracts/harness-runner.md.
#pragma once

#include "ocudu/adt/byte_buffer.h"
#include "ocudu/adt/span.h"
#include "ocudu/ocudulog/ocudulog.h"
#include <cstddef>
#include <cstdint>
#include <initializer_list>

namespace ocudu_fuzz {

/// Silences the given OCUDU loggers. Call once from LLVMFuzzerInitialize(); per-input logging slows
/// fuzzing down by orders of magnitude and pollutes the sanitizer report the runner parses.
inline void silence_loggers(std::initializer_list<const char*> names)
{
  for (const char* name : names) {
    ocudulog::fetch_basic_logger(name, false).set_level(ocudulog::basic_levels::none);
  }
}

/// Copies the raw fuzzer input into a fresh byte_buffer, keeping empty and truncated inputs intact.
/// The fallback pool avoids an artificial input-size ceiling from the default segment pool.
/// The caller must check the result before calling value(): allocation can fail.
inline ocudu::expected<ocudu::byte_buffer> make_byte_buffer(const uint8_t* data, size_t size)
{
  return ocudu::byte_buffer::create(ocudu::span<const uint8_t>(data, size),
                                   ocudu::get_default_fallback_byte_buffer_segment_pool());
}

/// Keeps a decoded value observable so the optimizer cannot drop the parsing code under test.
inline void observe(uint64_t value)
{
  volatile uint64_t sink = value;
  (void)sink;
}

/// Same as observe() for decoded structs: forces the object to be materialized in memory.
template <typename T>
inline void observe_object(const T& obj)
{
  asm volatile("" : : "r"(&obj) : "memory");
}

} // namespace ocudu_fuzz
