#pragma once

#include "../field_mutator.h"
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>

// Independent, literal wire examples. Do not derive expected bytes or offsets
// from generated schema tables or the mutator being tested.
// SI: 0 full, 1 first, 2 last, 3 middle. AM examples retain D/C=1 and P=1.
namespace r3_test {

using bytes = std::vector<uint8_t>;
using r3_rlc::operation;
using r3_rlc::profile;

inline void check(bool condition, const char* expression, const char* file, int line)
{
  if (!condition) {
    std::fprintf(stderr, "FAIL %s:%d: %s\n", file, line, expression);
    std::exit(1);
  }
}

#define R3_CHECK(condition) ::r3_test::check(bool(condition), #condition, __FILE__, __LINE__)

inline constexpr std::array<profile, 4> profiles = {
    profile::um6, profile::um12, profile::am_data12, profile::am_data18};
inline constexpr std::array<operation, 6> operations = {
    operation::set_sn, operation::set_so, operation::transition_si,
    operation::mismatch_si, operation::truncate, operation::byte_fallback};
inline const bytes payload = {0xde, 0xad, 0xbe, 0xef, 0x37};

struct fixture {
  profile  selected;
  unsigned si;
  bytes    header;
  unsigned sn_offset;
  unsigned sn_width;
  uint32_t sn;
  bool     has_sn;
  bool     has_so;
};

inline const std::array<fixture, 16> fixtures = {{
    {profile::um6,       0, {0x00},                         2,  6, 0x2a,    false, false},
    {profile::um6,       1, {0x6a},                         2,  6, 0x2a,    true,  false},
    {profile::um6,       2, {0xaa, 0x12, 0x34},             2,  6, 0x2a,    true,  true},
    {profile::um6,       3, {0xea, 0x12, 0x34},             2,  6, 0x2a,    true,  true},
    {profile::um12,      0, {0x00},                         4, 12, 0xa5b,   false, false},
    {profile::um12,      1, {0x4a, 0x5b},                   4, 12, 0xa5b,   true,  false},
    {profile::um12,      2, {0x8a, 0x5b, 0x12, 0x34},       4, 12, 0xa5b,   true,  true},
    {profile::um12,      3, {0xca, 0x5b, 0x12, 0x34},       4, 12, 0xa5b,   true,  true},
    {profile::am_data12, 0, {0xca, 0x5b},                   4, 12, 0xa5b,   true,  false},
    {profile::am_data12, 1, {0xda, 0x5b},                   4, 12, 0xa5b,   true,  false},
    {profile::am_data12, 2, {0xea, 0x5b, 0x12, 0x34},       4, 12, 0xa5b,   true,  true},
    {profile::am_data12, 3, {0xfa, 0x5b, 0x12, 0x34},       4, 12, 0xa5b,   true,  true},
    {profile::am_data18, 0, {0xc2, 0xa5, 0xb3},             6, 18, 0x2a5b3, true,  false},
    {profile::am_data18, 1, {0xd2, 0xa5, 0xb3},             6, 18, 0x2a5b3, true,  false},
    {profile::am_data18, 2, {0xe2, 0xa5, 0xb3, 0x12, 0x34}, 6, 18, 0x2a5b3, true,  true},
    {profile::am_data18, 3, {0xf2, 0xa5, 0xb3, 0x12, 0x34}, 6, 18, 0x2a5b3, true,  true},
}};

inline bool is_um(profile selected)
{
  return selected == profile::um6 || selected == profile::um12;
}

inline const fixture& find_fixture(profile selected, unsigned si)
{
  for (const auto& f : fixtures) {
    if (f.selected == selected && f.si == si) {
      return f;
    }
  }
  R3_CHECK(false);
  return fixtures.front();
}

inline bytes wire(const fixture& f)
{
  bytes result = f.header;
  result.insert(result.end(), payload.begin(), payload.end());
  return result;
}

inline std::array<uint32_t, 4> sn_boundaries(const fixture& f)
{
  const uint32_t maximum = f.sn_width == 6 ? 63 : f.sn_width == 12 ? 4095 : 262143;
  return {0, 1, maximum - 1, maximum};
}

inline constexpr std::array<uint32_t, 6> so_boundaries = {0, 1, 255, 256, 65534, 65535};

// Direct encodings are intentionally separate from field_view / resolve.
inline bytes expected_sn_edit(bytes result, profile selected, uint32_t value)
{
  switch (selected) {
    case profile::um6:
      result[0] = uint8_t((result[0] & 0xc0U) | value);
      break;
    case profile::um12:
    case profile::am_data12:
      result[0] = uint8_t((result[0] & 0xf0U) | (value >> 8U));
      result[1] = uint8_t(value);
      break;
    case profile::am_data18:
      result[0] = uint8_t((result[0] & 0xfcU) | (value >> 16U));
      result[1] = uint8_t(value >> 8U);
      result[2] = uint8_t(value);
      break;
  }
  return result;
}

inline bytes expected_transition(const fixture& from, unsigned to_si)
{
  const fixture& to = find_fixture(from.selected, to_si);
  bytes result = to.header;
  if (to.has_sn && !from.has_sn) {
    result = expected_sn_edit(result, from.selected, 0);
  }
  if (to.has_so && !from.has_so) {
    result[result.size() - 2] = 0;
    result[result.size() - 1] = 1;
  }
  result.insert(result.end(), payload.begin(), payload.end());
  return result;
}

inline bytes expected_bootstrap(profile selected, unsigned si)
{
  static const std::array<std::array<bytes, 4>, 4> headers = {{
      {{{0x00}, {0x40}, {0x80, 0x00, 0x01}, {0xc0, 0x00, 0x01}}},
      {{{0x00}, {0x40, 0x00}, {0x80, 0x00, 0x00, 0x01}, {0xc0, 0x00, 0x00, 0x01}}},
      {{{0x80, 0x00}, {0x90, 0x00}, {0xa0, 0x00, 0x00, 0x01}, {0xb0, 0x00, 0x00, 0x01}}},
      {{{0x80, 0x00, 0x00}, {0x90, 0x00, 0x00}, {0xa0, 0x00, 0x00, 0x00, 0x01},
        {0xb0, 0x00, 0x00, 0x00, 0x01}}},
  }};
  bytes result = headers[static_cast<size_t>(selected)][si];
  result.push_back(0);
  return result;
}

} // namespace r3_test
