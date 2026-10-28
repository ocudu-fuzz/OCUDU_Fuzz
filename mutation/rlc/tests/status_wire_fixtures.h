#pragma once

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include <vector>

namespace r3_status_test {
using bytes = std::vector<uint8_t>;

inline void check(bool condition, const char* expression, const char* file, int line)
{
  if (!condition) {
    std::fprintf(stderr, "%s:%d: check failed: %s\n", file, line, expression);
    std::abort();
  }
}
#define STATUS_CHECK(expr) ::r3_status_test::check(bool(expr), #expr, __FILE__, __LINE__)

// Hand-written wire bytes, independent of generated mutation layouts. The two
// NACK SNs are not adjacent, so the pinned parser will not coalesce this list.
struct fixture {
  unsigned sn_bits;
  uint32_t ack;
  uint32_t nack;
  bytes ack_only;
  bytes header;
  bytes nack00;
  bytes nack01;
  bytes nack10;
  bytes nack11;
  bytes second;
};

inline const fixture fixtures[] = {
  {12, 0xabc, 0x123,
   {0x0a, 0xbc, 0x00}, {0x0a, 0xbc, 0x80},
   {0x12, 0x30}, {0x12, 0x32, 0x03},
   {0x12, 0x34, 0x12, 0x34, 0xab, 0xcd},
   {0x12, 0x36, 0x12, 0x34, 0xab, 0xcd, 0x03},
   {0x23, 0x40}},
  {18, 0x2abcd, 0x12345,
   {0x0a, 0xaf, 0x34}, {0x0a, 0xaf, 0x36},
   {0x48, 0xd1, 0x40}, {0x48, 0xd1, 0x48, 0x03},
   {0x48, 0xd1, 0x50, 0x12, 0x34, 0xab, 0xcd},
   {0x48, 0xd1, 0x58, 0x12, 0x34, 0xab, 0xcd, 0x03},
   {0x8d, 0x15, 0x80}}
};

inline bytes variant(const fixture& f, unsigned extensions)
{
  switch (extensions) {
    case 0: return f.nack00;
    case 1: return f.nack01;
    case 2: return f.nack10;
    default: return f.nack11;
  }
}

inline bytes wire(const fixture& f, unsigned extensions)
{
  bytes result = f.header;
  const auto nack = variant(f, extensions);
  result.insert(result.end(), nack.begin(), nack.end());
  return result;
}

inline bytes chain(const fixture& f, std::initializer_list<bytes> nacks)
{
  if (nacks.size() == 0) return f.ack_only;
  bytes result = f.header;
  size_t index = 0;
  for (auto nack : nacks) {
    const size_t flag_byte = f.sn_bits == 12 ? 1 : 2;
    const uint8_t e1 = f.sn_bits == 12 ? 0x08 : 0x20;
    nack[flag_byte] = uint8_t((nack[flag_byte] & ~e1) | (++index < nacks.size() ? e1 : 0));
    result.insert(result.end(), nack.begin(), nack.end());
  }
  return result;
}

inline bytes plain_nack(const fixture& f, uint32_t sn)
{
  if (f.sn_bits == 12) return {uint8_t(sn >> 4), uint8_t((sn & 15U) << 4)};
  return {uint8_t(sn >> 10), uint8_t(sn >> 2), uint8_t((sn & 3U) << 6)};
}

inline void check_bytes(const bytes& actual, size_t size, const bytes& expected)
{
  STATUS_CHECK(size == expected.size());
  STATUS_CHECK(actual.size() >= size);
  STATUS_CHECK(std::equal(expected.begin(), expected.end(), actual.begin()));
}
} // namespace r3_status_test
