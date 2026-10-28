// R3 STATUS extension. H10 remains in the unchanged parser wrapper;
// the common D21/H11 accounting dependency is not replaced by a local counter.
#include "status_mutator.h"
#include "ocudu_mutate/mutate.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>

#ifndef R3_RLC_STATUS_PROFILE
#error "Select a fixed STATUS profile in the target registration"
#endif
static_assert(R3_RLC_STATUS_PROFILE >= 0 && R3_RLC_STATUS_PROFILE < 2,
              "Unsupported STATUS profile");

extern "C" size_t LLVMFuzzerMutate(uint8_t*, size_t, size_t);

namespace {
unsigned field_ratio()
{
  const char* value = std::getenv("OCUDU_MUTATE_FA_RATIO");
  if (!value) return 50;
  char* end = nullptr;
  errno = 0;
  const long ratio = std::strtol(value, &end, 10);
  if (errno || end == value || *end != '\0' || ratio < 0 || ratio > 100) {
    std::fputs("RLC: OCUDU_MUTATE_FA_RATIO must be an integer in [0,100]\n", stderr);
    std::abort();
  }
  return static_cast<unsigned>(ratio);
}
}

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* data, size_t size,
                                         size_t max_size, unsigned seed)
{
  if (size > max_size) return max_size;
  if (max_size == 0) return 0;
  static const unsigned ratio = field_ratio();
  ocudu_mutate::Rng rng(seed);
  if (rng.below(100) >= ratio) return LLVMFuzzerMutate(data, size, max_size);
  constexpr auto selected = static_cast<r3_rlc::status::profile>(R3_RLC_STATUS_PROFILE);
  const auto result = r3_rlc::status::mutate(data, size, max_size, selected, rng);
  return result.use_byte_fallback ? LLVMFuzzerMutate(data, result.size, max_size) : result.size;
}
