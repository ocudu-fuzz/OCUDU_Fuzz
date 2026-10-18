// Contract probe (owner: R1). NOT a fuzz target: it is excluded from campaigns by its *_probe name.
//
// Triggers one well-known failure class per input so that the runner/oracle classification and the
// exit codes in docs/contracts/harness-runner.md can be verified on every build (runner/selftest.sh).
// Input format: the 4-byte magic "R1P:" followed by one mode byte. Any other input is a no-op.

#include "ocudu_fuzz/harness_common.h"
#include <climits>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace {

volatile int      sink_int  = 0;
volatile unsigned sink_uint = 0;
volatile int*     null_ptr  = nullptr;

[[gnu::noinline]] void heap_overflow()
{
  std::vector<uint8_t> v(8);
  sink_int = v.data()[8]; // heap-buffer-overflow read
}

[[gnu::noinline]] void use_after_free()
{
  auto* p = new int(1);
  delete p;
  sink_int = *p;
}

[[gnu::noinline]] void signed_overflow()
{
  volatile int x = INT_MAX;
  sink_int       = x + 1; // UBSan: signed-integer-overflow
}

[[gnu::noinline]] void null_deref()
{
  sink_int = *null_ptr; // SEGV
}

[[gnu::noinline]] void leak()
{
  auto* p = static_cast<int*>(std::malloc(64));
  p[0]    = 1;
  sink_int = p[0];
  p        = nullptr; // LeakSanitizer reports this at exit
}

[[gnu::noinline]] void hang()
{
  while (true) {
    sink_uint = sink_uint + 1U; // unsigned: wraps without UB
  }
}

[[gnu::noinline]] void huge_alloc()
{
  // Above the libFuzzer -malloc_limit_mb (defaults to -rss_limit_mb = 2048).
  auto* p = static_cast<uint8_t*>(std::malloc(size_t(4) << 30));
  if (p != nullptr) {
    std::memset(p, 1, 4096);
    sink_int = p[100];
  }
  std::free(p);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  if (size != 5 || std::memcmp(data, "R1P:", 4) != 0) {
    return 0;
  }
  switch (data[4]) {
    case 'A':
      heap_overflow();
      break;
    case 'F':
      use_after_free();
      break;
    case 'U':
      signed_overflow();
      break;
    case 'S':
      null_deref();
      break;
    case 'L':
      leak();
      break;
    case 'T':
      hang();
      break;
    case 'M':
      huge_alloc();
      break;
    case 'X':
      std::abort(); // same path as a failing ocudu_assert (print_and_abort -> std::abort)
    case 'E':
      std::exit(3); // a harness must never call exit(); the runner must flag it
    default:
      break;
  }
  return 0;
}
