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
/// Inputs that crash before the parser returns cannot report their acceptance through this counter.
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

/// Reports whether the parser successfully parsed the PDU/header (contract H10).
/// Pass the parser's actual success result, exactly once immediately after it returns.
/// False is an ordinary parse rejection, not a crash. This does not assert full protocol validity.
/// An allocation failure or a parser crash before returning is not a completed parse observation.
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

} // namespace ocudu_fuzz
