#include "wire_fixtures.h"
#include "ocudu_mutate/mutate.h"
#include <algorithm>
#include <cstring>
#include <memory>

using namespace r3_test;

namespace {

void check_bytes(const bytes& storage, size_t length, const bytes& expected)
{
  R3_CHECK(length == expected.size());
  R3_CHECK(std::equal(expected.begin(), expected.end(), storage.begin()));
}

void check_field(const r3_rlc::field_view& field, bool present,
                 size_t offset, unsigned width, uint32_t value)
{
  R3_CHECK(field.present == present);
  if (present) {
    R3_CHECK(field.bit_offset == offset);
    R3_CHECK(field.bit_width == width);
    R3_CHECK(field.value == value);
  }
}

void test_resolve_literal_vectors_and_truncated_fields()
{
  for (const auto& f : fixtures) {
    const bytes input = wire(f);
    const auto resolved = r3_rlc::resolve(input.data(), input.size(), f.selected);
    R3_CHECK(resolved.header_complete);
    R3_CHECK(resolved.header_bytes == f.header.size());
    check_field(resolved.si, true, is_um(f.selected) ? 0 : 2, 2, f.si);
    check_field(resolved.sn, f.has_sn, f.sn_offset, f.sn_width, f.sn);
    check_field(resolved.so, f.has_so, (f.header.size() - 2) * 8, 16, 0x1234);

    // Allocate exactly each prefix length. ASan can catch a resolver reading a
    // not-yet-present SN/SO byte, rather than hiding it inside spare capacity.
    for (size_t length = 0; length <= f.header.size(); ++length) {
      std::unique_ptr<uint8_t[]> prefix(length == 0 ? nullptr : new uint8_t[length]);
      if (length != 0) {
        std::copy_n(input.begin(), length, prefix.get());
      }
      const auto partial = r3_rlc::resolve(prefix.get(), length, f.selected);
      R3_CHECK(partial.header_complete == (length == f.header.size()));
      if (length != 0) {
        R3_CHECK(partial.header_bytes == f.header.size());
      }
      check_field(partial.si, length != 0, is_um(f.selected) ? 0 : 2, 2, f.si);
      check_field(partial.sn, f.has_sn && length * 8 >= f.sn_offset + f.sn_width,
                  f.sn_offset, f.sn_width, f.sn);
      check_field(partial.so, f.has_so && length >= f.header.size(),
                  (f.header.size() - 2) * 8, 16, 0x1234);
    }
  }
}

void test_sn_so_boundaries_preserve_all_other_bytes()
{
  for (const auto& f : fixtures) {
    const bytes original = wire(f);
    for (uint32_t sn : sn_boundaries(f)) {
      bytes data = original;
      const auto result = r3_rlc::apply(data.data(), data.size(), data.size(),
                                       f.selected, operation::set_sn, sn);
      check_bytes(data, result.size, f.has_sn ? expected_sn_edit(original, f.selected, sn) : original);
      R3_CHECK(!result.use_byte_fallback);
      R3_CHECK(result.applied == (f.has_sn && sn != f.sn));
    }
    for (uint32_t so : so_boundaries) {
      bytes expected = original;
      if (f.has_so) {
        expected[f.header.size() - 2] = uint8_t(so >> 8U);
        expected[f.header.size() - 1] = uint8_t(so);
      }
      bytes data = original;
      const auto result = r3_rlc::apply(data.data(), data.size(), data.size(),
                                       f.selected, operation::set_so, so);
      check_bytes(data, result.size, expected);
      R3_CHECK(!result.use_byte_fallback);
      R3_CHECK(result.applied == (f.has_so && so != 0x1234));
    }
    // Out-of-range integers must not silently wrap into another encoded value.
    for (const auto invalid : {std::pair<operation, uint32_t>{operation::set_sn, 1U << f.sn_width},
                               {operation::set_so, 65536U}, {operation::transition_si, 4U},
                               {operation::mismatch_si, 4U}}) {
      bytes data = original;
      const auto result = r3_rlc::apply(data.data(), data.size(), data.size(),
                                       f.selected, invalid.first, invalid.second);
      check_bytes(data, result.size, original);
      R3_CHECK(!result.applied);
    }
  }

  // An SN edit must preserve adjacent bits even in an otherwise malformed PDU:
  // UM12 reserved bits and AM18 reserved bits are not part of the SN.
  for (profile selected : {profile::um12, profile::am_data18}) {
    bytes original = wire(find_fixture(selected, 3));
    original[0] |= selected == profile::um12 ? 0x30U : 0x0cU;
    bytes data = original;
    const auto result = r3_rlc::apply(data.data(), data.size(), data.size(),
                                     selected, operation::set_sn, 0);
    check_bytes(data, result.size, expected_sn_edit(original, selected, 0));
  }
}

void test_all_si_transitions_and_capacity_boundaries()
{
  unsigned transitions = 0;
  for (const auto& from : fixtures) {
    const bytes original = wire(from);
    for (unsigned to_si = 0; to_si < 4; ++to_si) {
      const bytes expected = expected_transition(from, to_si);
      const size_t capacity = std::max(original.size(), expected.size());
      bytes data(capacity + 8, 0xa5);
      std::copy(original.begin(), original.end(), data.begin());
      const auto result = r3_rlc::apply(data.data(), original.size(), capacity,
                                       from.selected, operation::transition_si, to_si);
      check_bytes(data, result.size, expected);
      R3_CHECK(result.applied == (from.si != to_si));
      R3_CHECK(!result.use_byte_fallback);
      R3_CHECK(std::all_of(data.begin() + capacity, data.end(), [](uint8_t b) { return b == 0xa5; }));
      ++transitions;

      // Growing a header cannot drop even one payload byte to satisfy a cap.
      if (expected.size() > original.size()) {
        const size_t insufficient = expected.size() - 1;
        bytes limited(insufficient + 8, 0xa5);
        std::copy(original.begin(), original.end(), limited.begin());
        const auto failed = r3_rlc::apply(limited.data(), original.size(), insufficient,
                                         from.selected, operation::transition_si, to_si);
        R3_CHECK(!failed.applied);
        check_bytes(limited, failed.size, original);
        R3_CHECK(std::all_of(limited.begin() + insufficient, limited.end(),
                             [](uint8_t b) { return b == 0xa5; }));
      }
    }
  }
  R3_CHECK(transitions == 64);

  for (profile selected : profiles) {
    for (unsigned si = 0; si < 4; ++si) {
      const bytes expected = expected_bootstrap(selected, si);
      bytes data(expected.size(), 0xa5);
      const auto result = r3_rlc::apply(data.data(), 0, data.size(),
                                       selected, operation::transition_si, si);
      check_bytes(data, result.size, expected);
      R3_CHECK(result.applied);
      const size_t capacity = expected.size() - 1;
      bytes limited(capacity + 8, 0xa5);
      const auto failed = r3_rlc::apply(limited.data(), 0, capacity,
                                       selected, operation::transition_si, si);
      R3_CHECK(failed.size == 0);
      R3_CHECK(!failed.applied);
      R3_CHECK(std::all_of(limited.begin(), limited.end(), [](uint8_t b) { return b == 0xa5; }));
    }
  }
}

void test_incomplete_inputs_and_deliberate_mismatch()
{
  for (const auto& f : fixtures) {
    const bytes original = wire(f);
    for (size_t length = 1; length < f.header.size(); ++length) {
      bytes data = original;
      const auto result = r3_rlc::apply(data.data(), length, data.size(),
                                       f.selected, operation::transition_si, (f.si + 1) % 4);
      R3_CHECK(!result.applied);
      R3_CHECK(result.size == length);
      R3_CHECK(data == original);
    }
    for (unsigned si = 0; si < 4; ++si) {
      bytes expected = original;
      expected[0] = is_um(f.selected) ? uint8_t((expected[0] & 0x3fU) | (si << 6U))
                                     : uint8_t((expected[0] & 0xcfU) | (si << 4U));
      bytes data = original;
      const auto result = r3_rlc::apply(data.data(), data.size(), data.size(),
                                       f.selected, operation::mismatch_si, si);
      check_bytes(data, result.size, expected);
      R3_CHECK(result.applied == (si != f.si));
    }
    for (size_t length = 0; length <= original.size() + 1; ++length) {
      bytes data = original;
      const auto result = r3_rlc::apply(data.data(), data.size(), data.size(),
                                       f.selected, operation::truncate, uint32_t(length));
      R3_CHECK(result.size == std::min(length, original.size()));
      R3_CHECK(std::equal(data.begin(), data.begin() + result.size, original.begin()));
    }
  }
}

void test_same_value_is_a_true_no_op()
{
  for (const auto& f : fixtures) {
    bytes original = wire(f);
    // A no-op must also leave malformed reserved bits untouched.
    if (is_um(f.selected) && f.si == 0) {
      original[0] |= 0x3fU;
    } else if (f.selected == profile::um12) {
      original[0] |= 0x30U;
    } else if (f.selected == profile::am_data18) {
      original[0] |= 0x0cU;
    }
    for (const auto same : {std::pair<operation, uint32_t>{operation::set_sn, f.sn},
                            {operation::set_so, 0x1234}, {operation::transition_si, f.si},
                            {operation::mismatch_si, f.si},
                            {operation::truncate, uint32_t(original.size())}}) {
      bytes data = original;
      const auto result = r3_rlc::apply(data.data(), data.size(), data.size(), f.selected,
                                       same.first, same.second);
      R3_CHECK(!result.applied && !result.use_byte_fallback);
      R3_CHECK(result.size == original.size() && data == original);
    }
  }

  // The selection layer must offer byte fallback when a chosen field operation
  // has no effect, including same-value operators (not only absent fields).
  const auto& f = find_fixture(profile::um6, 1);
  bytes original = expected_sn_edit(wire(f), f.selected, 0);
  bool saw_same_sn = false, saw_same_si = false;
  for (uint32_t seed = 0; seed < 512; ++seed) {
    bytes data = original;
    const auto result = r3_rlc::mutate(data.data(), data.size(), data.size(), f.selected, seed);
    if (data == original && result.size == original.size()) {
      R3_CHECK(!result.applied && result.use_byte_fallback);
      saw_same_sn |= result.selected == operation::set_sn;
      saw_same_si |= result.selected == operation::transition_si || result.selected == operation::mismatch_si;
    }
  }
  R3_CHECK(saw_same_sn && saw_same_si);
}

void test_all_dc_poll_combinations_are_preserved()
{
  for (const auto& f : fixtures) {
    if (is_um(f.selected)) {
      continue;
    }
    for (uint8_t control : {0x00, 0x40, 0x80, 0xc0}) {
      bytes original = wire(f);
      original[0] = uint8_t((original[0] & 0x3fU) | control);
      for (operation op : {operation::set_sn, operation::set_so,
                           operation::transition_si, operation::mismatch_si}) {
        const unsigned to_si = (f.si + 1) % 4;
        const uint32_t argument = op == operation::set_sn ? 0 : op == operation::set_so ? 256 : to_si;
        bytes expected = original;
        if (op == operation::set_sn) {
          expected = expected_sn_edit(expected, f.selected, argument);
        } else if (op == operation::set_so && f.has_so) {
          expected[f.header.size() - 2] = 0x01;
          expected[f.header.size() - 1] = 0x00;
        } else if (op == operation::transition_si) {
          expected = expected_transition(f, to_si);
          expected[0] = uint8_t((expected[0] & 0x3fU) | control);
        } else if (op == operation::mismatch_si) {
          expected[0] = uint8_t((original[0] & 0xcfU) | (to_si << 4U));
        }
        bytes data(std::max(original.size(), expected.size()), 0xa5);
        std::copy(original.begin(), original.end(), data.begin());
        const auto result = r3_rlc::apply(data.data(), original.size(), data.size(), f.selected, op, argument);
        check_bytes(data, result.size, expected);
        R3_CHECK((data[0] & 0xc0U) == control);
      }
    }
  }
}

void test_reserved_bits_across_si_layout_changes()
{
  // Literal transitions independently specify reserved->SN and SN->reserved
  // policy. Values no longer reserved must not become an unintended SN.
  struct example { profile selected; bytes before; unsigned si; bytes after; };
  const example examples[] = {
      {profile::um6, {0x3f}, 1, {0x40}},
      {profile::um6, {0x3f}, 2, {0x80, 0x00, 0x01}},
      {profile::um6, {0x7f}, 0, {0x00}},
      {profile::um6, {0xff, 0x12, 0x34}, 0, {0x00}},
      {profile::um12, {0x3f}, 1, {0x70, 0x00}},
      {profile::um12, {0x1f}, 1, {0x50, 0x00}},
      {profile::um12, {0x2f}, 1, {0x60, 0x00}},
      {profile::um12, {0x3f}, 3, {0xf0, 0x00, 0x00, 0x01}},
      {profile::um12, {0x7f, 0xff}, 0, {0x30}},
      {profile::um12, {0x5f, 0xff}, 0, {0x10}},
      {profile::um12, {0x6f, 0xff}, 0, {0x20}},
      {profile::um12, {0xff, 0xff, 0x12, 0x34}, 0, {0x30}},
      {profile::um12, {0x7a, 0x5b}, 3, {0xfa, 0x5b, 0x00, 0x01}},
      {profile::um12, {0xfa, 0x5b, 0x12, 0x34}, 1, {0x7a, 0x5b}},
  };
  for (const auto& example : examples) {
    bytes original = example.before;
    original.insert(original.end(), payload.begin(), payload.end());
    bytes expected = example.after;
    expected.insert(expected.end(), payload.begin(), payload.end());
    bytes data(std::max(original.size(), expected.size()), 0xa5);
    std::copy(original.begin(), original.end(), data.begin());
    const auto result = r3_rlc::apply(data.data(), original.size(), data.size(), example.selected,
                                     operation::transition_si, example.si);
    check_bytes(data, result.size, expected);
    R3_CHECK(result.applied);
  }

  // AM18's two reserved bits keep the same role for all 16 SI transitions.
  for (unsigned from_si = 0; from_si < 4; ++from_si) {
    const auto& from = find_fixture(profile::am_data18, from_si);
    for (unsigned to_si = 0; to_si < 4; ++to_si) {
      for (uint8_t reserved : {0x00, 0x04, 0x08, 0x0c}) {
        bytes original = wire(from);
        original[0] |= reserved;
        bytes expected = expected_transition(from, to_si);
        expected[0] |= reserved;
        bytes data(std::max(original.size(), expected.size()), 0xa5);
        std::copy(original.begin(), original.end(), data.begin());
        const auto result = r3_rlc::apply(data.data(), original.size(), data.size(), from.selected,
                                         operation::transition_si, to_si);
        check_bytes(data, result.size, expected);
        R3_CHECK(result.applied == (from_si != to_si));
      }
    }
  }
}

void test_shared_rng_overload_and_state_progression()
{
  const auto& f = find_fixture(profile::am_data18, 3);
  const bytes original = wire(f);
  for (uint32_t seed = 0; seed < 64; ++seed) {
    bytes first = original, second = original;
    ocudu_mutate::Rng rng(seed);
    const auto a = r3_rlc::mutate(first.data(), first.size(), first.size(), f.selected, seed);
    const auto b = r3_rlc::mutate(second.data(), second.size(), second.size(), f.selected, rng);
    R3_CHECK(a.size == b.size && a.applied == b.applied && a.use_byte_fallback == b.use_byte_fallback &&
             a.selected == b.selected && first == second);
    // The caller can compose operations using one advancing common RNG stream.
    R3_CHECK(rng.state != seed);
    ocudu_mutate::Rng expected = rng;
    first = second = original;
    const auto c = r3_rlc::mutate(first.data(), first.size(), first.size(), f.selected, expected);
    const auto d = r3_rlc::mutate(second.data(), second.size(), second.size(), f.selected, rng);
    R3_CHECK(c.size == d.size && c.applied == d.applied && c.use_byte_fallback == d.use_byte_fallback &&
             c.selected == d.selected && first == second && rng.state == expected.state);
  }
}

void test_seed_determinism_and_unused_capacity_independence()
{
  size_t field_operations = 0;
  for (const auto& f : fixtures) {
    const bytes original = wire(f);
    for (size_t capacity : {original.size(), original.size() + 8}) {
      for (uint32_t seed = 0; seed < 256; ++seed) {
        bytes first(capacity + 16, 0xa5);
        bytes second(capacity + 16, 0x5a);
        std::copy(original.begin(), original.end(), first.begin());
        std::copy(original.begin(), original.end(), second.begin());
        const auto a = r3_rlc::mutate(first.data(), original.size(), capacity, f.selected, seed);
        const auto b = r3_rlc::mutate(second.data(), original.size(), capacity, f.selected, seed);
        R3_CHECK(a.size <= capacity);
        R3_CHECK(a.size == b.size && a.applied == b.applied &&
                  a.use_byte_fallback == b.use_byte_fallback && a.selected == b.selected);
        R3_CHECK(std::equal(first.begin(), first.begin() + a.size, second.begin()));
        R3_CHECK(std::all_of(first.begin() + capacity, first.end(), [](uint8_t v) { return v == 0xa5; }));
        R3_CHECK(std::all_of(second.begin() + capacity, second.end(), [](uint8_t v) { return v == 0x5a; }));
        field_operations += a.applied && !a.use_byte_fallback;
      }
    }
  }
  R3_CHECK(field_operations != 0);
}

void test_exact_allocations_zero_capacity_and_size_clamping()
{
  for (profile selected : profiles) {
    for (operation op : operations) {
      const auto zero = r3_rlc::apply(nullptr, 0, 0, selected, op, 0);
      R3_CHECK(zero.size == 0);
      const auto clamped = r3_rlc::apply(nullptr, 100, 0, selected, op, 0);
      R3_CHECK(clamped.size == 0);
    }
    R3_CHECK(r3_rlc::mutate(nullptr, 0, 0, selected, 0).size == 0);
    R3_CHECK(r3_rlc::mutate(nullptr, 100, 0, selected, 7).size == 0);

    for (size_t capacity = 1; capacity <= 16; ++capacity) {
      for (size_t size : {size_t(0), capacity / 2, capacity, capacity + 3}) {
        for (operation op : operations) {
          for (uint32_t argument : {0U, 1U, 3U, 65535U}) {
            // Exactly max_size writable bytes; sanitizers catch writes before
            // the allocation or after its end, including memmove growth bugs.
            std::unique_ptr<uint8_t[]> data(new uint8_t[capacity]);
            std::fill_n(data.get(), capacity, uint8_t(0));
            data[0] = is_um(selected) ? 0 : 0x80;
            const auto result = r3_rlc::apply(data.get(), size, capacity, selected, op, argument);
            R3_CHECK(result.size <= capacity);
          }
        }
        for (uint32_t seed = 0; seed < 32; ++seed) {
          std::unique_ptr<uint8_t[]> data(new uint8_t[capacity]);
          std::fill_n(data.get(), capacity, uint8_t(0xff));
          const auto result = r3_rlc::mutate(data.get(), size, capacity, selected, seed);
          R3_CHECK(result.size <= capacity);
        }
      }
    }
  }
}

} // namespace

int main()
{
  test_resolve_literal_vectors_and_truncated_fields();
  test_sn_so_boundaries_preserve_all_other_bytes();
  test_all_si_transitions_and_capacity_boundaries();
  test_incomplete_inputs_and_deliberate_mismatch();
  test_same_value_is_a_true_no_op();
  test_all_dc_poll_combinations_are_preserved();
  test_reserved_bits_across_si_layout_changes();
  test_shared_rng_overload_and_state_progression();
  test_seed_determinism_and_unused_capacity_independence();
  test_exact_allocations_zero_capacity_and_size_clamping();
  std::puts("PASS: 10 RLC mutator test groups; 16 fixed layouts, 64 SI transitions, no-ops, reserved/DC/P, common RNG, boundaries and bounded memory.");
  return 0;
}
