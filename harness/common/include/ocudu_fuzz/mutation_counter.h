// H11 mutation counter of OCUDU_Fuzz (owner: R1). Contract: docs/contracts/harness-runner.md, section H11.
//
// Self-contained on purpose: C++17 standard library + POSIX only, no OCUDU header. That makes it includable by
// mutation/common (OCUDU-free library) as well as by the harnesses; harness_common.h re-exports it, so
// ocudu_fuzz::count_mutation() is the same function whichever header is included. (D21: the call site is inside the
// common mutate(); the migration of the call sites from ocudu_mutate::count_mutation is done by R2/R3, not here.)
// All state is in inline functions / one function-local static, so every translation unit and static library of one
// binary shares a single counter instance.
#pragma once

#include <cstdint>
#include <cstdlib>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

namespace ocudu_fuzz {

namespace detail {

/// Contract v1.2 H11 (D21; name and call site decided by R2): two uint64 counters {mutate calls, fallbacks} in a
/// MAP_SHARED file mapping, separate from the H10 file of count_input() in harness_common.h (whose 16-byte layout and
/// env variable are unchanged). Same mechanism as its input_counter, other environment variable.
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
/// Not called yet: mutation/common (and the MAC FA mutator) still call their own temporary counter
/// (ocudu_mutate::count_mutation); R2/R3 migrate the call sites to this one. Does not touch count_input().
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
