// Shared helpers for OCUDU_Fuzz libFuzzer harnesses (owner: R1).
// The harness-side rules these helpers implement are in docs/contracts/harness-runner.md.
#pragma once

#include "ocudu/adt/byte_buffer.h"
#include "ocudu/adt/span.h"
#include "ocudu/ocudulog/ocudulog.h"
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <fcntl.h>
#include <initializer_list>
#include <sys/mman.h>
#include <unistd.h>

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

namespace detail {

/// Two uint64 counters {inputs, accepted} in a MAP_SHARED file mapping. Updates are plain memory writes, and the
/// kernel keeps completed counter updates in the file even when the process dies on a crash.
/// An input that crashes before count_input() is called is not counted.
struct input_counter {
  uint64_t* slots = nullptr; // [0] = inputs, [1] = accepted
  uint64_t  local[2]{};
  bool      init = false;

  void open_from_env()
  {
    init             = true;
    const char* path = std::getenv("OCUDU_FUZZ_STATS_FILE");
    if (path == nullptr) {
      return;
    }
    int fd = ::open(path, O_RDWR | O_CREAT, 0644);
    if (fd < 0) {
      return;
    }
    if (::ftruncate(fd, sizeof(local)) == 0) {
      void* p = ::mmap(nullptr, sizeof(local), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
      if (p != MAP_FAILED) {
        slots = static_cast<uint64_t*>(p);
      }
    }
    ::close(fd);
  }
};

inline input_counter& counter()
{
  static input_counter c;
  return c;
}

} // namespace detail

/// Reports whether the parser returned success for this input (contract H10). Call exactly once per input, right
/// after the parse/unpack result is known. false = ordinary rejection (not a crash, not a protocol-validity verdict).
/// If the input cannot even be handed to the parser (make_byte_buffer failed), report false, as the R2/R3 harnesses do.
/// The runner turns the counts into R4's "valid ratio" (file named by OCUDU_FUZZ_STATS_FILE: two little-endian
/// uint64 {inputs, accepted}). Without that variable the counts stay in memory only.
inline void count_input(bool accepted)
{
  detail::input_counter& c = detail::counter();
  if (!c.init) {
    c.open_from_env();
  }
  uint64_t* slots = c.slots != nullptr ? c.slots : c.local;
  ++slots[0];
  slots[1] += accepted ? 1 : 0;
}

namespace detail {

/// Contract v1.2 H11 (D21; name and call site decided by R2): two uint64 counters
/// {mutate calls, fallbacks} in a MAP_SHARED file mapping, separate from the H10 file above (whose 16-byte layout and
/// env variable are unchanged). Same mechanism as input_counter, other environment variable.
struct mutation_counter {
  uint64_t* slots = nullptr; // [0] = mutate calls, [1] = calls that fell back to libFuzzer's default mutation
  uint64_t  local[2]{};
  bool      init = false;

  void open_from_env()
  {
    init             = true;
    const char* path = std::getenv("OCUDU_FUZZ_MUTATION_STATS_FILE");
    if (path == nullptr) {
      return;
    }
    int fd = ::open(path, O_RDWR | O_CREAT, 0644);
    if (fd < 0) {
      return;
    }
    if (::ftruncate(fd, sizeof(local)) == 0) {
      void* p = ::mmap(nullptr, sizeof(local), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
      if (p != MAP_FAILED) {
        slots = static_cast<uint64_t*>(p);
      }
    }
    ::close(fd);
  }
};

inline mutation_counter& mutations()
{
  static mutation_counter c;
  return c;
}

} // namespace detail

/// Contract v1.2 H11 (D21): the common mutate() is to report every call (decided call site: inside the common
/// mutate()); `fallback` = the call could not apply a field mutation and used libFuzzer's default mutation instead
/// (R4 "fallback ratio").
/// Not called yet: mutation/common still calls its own temporary counter (ocudu_mutate::count_mutation) and is to
/// migrate to this one. Does not touch count_input().
/// The runner turns the counts into metrics.csv `fallback_ratio` (file named by OCUDU_FUZZ_MUTATION_STATS_FILE:
/// two little-endian uint64 {calls, fallback}). Without that variable the counts stay in memory only.
inline void count_mutation(bool fallback)
{
  detail::mutation_counter& c = detail::mutations();
  if (!c.init) {
    c.open_from_env();
  }
  uint64_t* slots = c.slots != nullptr ? c.slots : c.local;
  ++slots[0];
  slots[1] += fallback ? 1 : 0;
}

} // namespace ocudu_fuzz
