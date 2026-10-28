#include "status_wire_fixtures.h"
#include "status_mutator.h"
#include "ocudu_mutate/mutate.h"

#include <array>
#include <cstring>
#include <limits>
#include <memory>

using namespace r3_status_test;
namespace status = r3_rlc::status;
using op = status::operation;

namespace {
status::profile profile(const fixture& f)
{
  return f.sn_bits == 12 ? status::profile::sn12 : status::profile::sn18;
}

bytes edit(const fixture& f, const bytes& input, op operation, size_t index = 0,
           uint32_t argument = 0, size_t count = 1, bool applied = true)
{
  bytes data(4096, 0xa5);
  std::copy(input.begin(), input.end(), data.begin());
  const auto result = status::apply(data.data(), input.size(), data.size(), profile(f),
                                    operation, index, argument, count);
  STATUS_CHECK(result.applied == applied);
  STATUS_CHECK(!result.use_byte_fallback);
  STATUS_CHECK(result.size <= data.size());
  data.resize(result.size);
  return data;
}

void field_in_bounds(const status::field_view& field, size_t size)
{
  if (field.present) {
    STATUS_CHECK(field.bit_width != 0);
    STATUS_CHECK(field.bit_offset <= size * 8);
    STATUS_CHECK(field.bit_width <= size * 8 - field.bit_offset);
  }
}

void test_literal_layouts_and_every_prefix()
{
  for (const auto& f : fixtures) {
    const auto ack = status::resolve(f.ack_only.data(), 3, profile(f));
    STATUS_CHECK(ack.header_complete && ack.chain_complete && !ack.trailing_data);
    STATUS_CHECK(ack.nacks.empty() && ack.consumed == 3 && ack.ack_sn.value == f.ack);
    for (unsigned ext = 0; ext < 4; ++ext) {
      const bytes input = wire(f, ext);
      const auto full = status::resolve(input.data(), input.size(), profile(f));
      STATUS_CHECK(full.header_complete && full.chain_complete && !full.trailing_data);
      STATUS_CHECK(full.consumed == input.size() && full.nacks.size() == 1);
      STATUS_CHECK(full.ack_sn.value == f.ack && full.ack_sn.bit_offset == 4);
      STATUS_CHECK(full.ack_sn.bit_width == f.sn_bits);
      const auto& n = full.nacks[0];
      STATUS_CHECK(n.complete && n.byte_offset == 3 && n.byte_length == variant(f, ext).size());
      STATUS_CHECK(n.sn.present && n.sn.value == f.nack && n.sn.bit_offset == 24);
      STATUS_CHECK(n.e1.value == 0 && n.e2.value == (ext >> 1) && n.e3.value == (ext & 1));
      STATUS_CHECK(n.so_start.present == bool(ext & 2));
      STATUS_CHECK(n.so_end.present == bool(ext & 2));
      STATUS_CHECK(n.range.present == bool(ext & 1));
      if (n.so_start.present) STATUS_CHECK(n.so_start.value == 0x1234 && n.so_end.value == 0xabcd);
      if (n.range.present) STATUS_CHECK(n.range.value == 3);
      for (size_t len = 0; len <= input.size(); ++len) {
        std::unique_ptr<uint8_t[]> exact(len ? new uint8_t[len] : nullptr);
        if (len) std::copy_n(input.begin(), len, exact.get());
        const auto r = status::resolve(exact.get(), len, profile(f));
        STATUS_CHECK(r.header_complete == (len >= 3));
        STATUS_CHECK(r.chain_complete == (len == input.size()));
        STATUS_CHECK(r.consumed <= len);
        for (const auto& field : {r.dc, r.cpt, r.ack_sn, r.e1, r.reserved}) field_in_bounds(field, len);
        for (const auto& nack : r.nacks) {
          for (const auto& field : {nack.sn, nack.e1, nack.e2, nack.e3, nack.reserved,
                                    nack.so_start, nack.so_end, nack.range}) field_in_bounds(field, len);
        }
      }
    }
  }
}

void test_integer_boundaries_and_no_ops()
{
  for (const auto& f : fixtures) {
    const bytes original = wire(f, 3);
    const uint32_t max_sn = (1U << f.sn_bits) - 1;
    for (uint32_t sn : {0U, 1U, max_sn - 1, max_sn}) {
      bytes expected = original;
      if (f.sn_bits == 12) {
        expected[0] = uint8_t((expected[0] & 0xf0) | (sn >> 8));
        expected[1] = uint8_t(sn);
      } else {
        expected[0] = uint8_t((expected[0] & 0xf0) | (sn >> 14));
        expected[1] = uint8_t(sn >> 6);
        expected[2] = uint8_t((expected[2] & 3) | ((sn & 63) << 2));
      }
      STATUS_CHECK(edit(f, original, op::set_ack_sn, 0, sn) == expected);
      expected = original;
      const auto encoded = plain_nack(f, sn);
      std::copy(encoded.begin(), encoded.end() - 1, expected.begin() + 3);
      const size_t last = 3 + encoded.size() - 1;
      const uint8_t mask = f.sn_bits == 12 ? 0x0f : 0x3f;
      expected[last] = uint8_t(encoded.back() | (expected[last] & mask));
      STATUS_CHECK(edit(f, original, op::set_nack_sn, 0, sn) == expected);
    }
    const size_t so_offset = 3 + f.nack00.size();
    for (uint32_t value : {0U, 1U, 255U, 256U, 65534U, 65535U}) {
      for (const auto item : {std::pair<op, size_t>{op::set_so_start, so_offset},
                              {op::set_so_end, so_offset + 2}}) {
        bytes expected = original;
        expected[item.second] = uint8_t(value >> 8);
        expected[item.second + 1] = uint8_t(value);
        STATUS_CHECK(edit(f, original, item.first, 0, value) == expected);
      }
    }
    for (uint32_t value : {0U, 1U, 2U, 254U, 255U}) {
      bytes expected = original;
      expected.back() = uint8_t(value);
      STATUS_CHECK(edit(f, original, op::set_range, 0, value) == expected);
    }
    for (const auto item : {std::pair<op, uint32_t>{op::set_ack_sn, f.ack},
                            {op::set_nack_sn, f.nack}, {op::set_so_start, 0x1234},
                            {op::set_so_end, 0xabcd}, {op::set_range, 3},
                            {op::set_ack_sn, max_sn + 1}, {op::set_nack_sn, max_sn + 1},
                            {op::set_so_start, 65536}, {op::set_so_end, 65536}, {op::set_range, 256}}) {
      STATUS_CHECK(edit(f, original, item.first, 0, item.second, 1, false) == original);
    }
  }
}

bytes expected_extensions(const fixture& f, unsigned from, unsigned to)
{
  bytes n = f.nack00;
  n.back() |= f.sn_bits == 12 ? uint8_t(((to >> 1) << 2) | ((to & 1) << 1))
                             : uint8_t(((to >> 1) << 4) | ((to & 1) << 3));
  if (to & 2) {
    const bytes so = from & 2 ? bytes{0x12, 0x34, 0xab, 0xcd} : bytes{0, 0, 0xff, 0xff};
    n.insert(n.end(), so.begin(), so.end());
  }
  if (to & 1) n.push_back(from & 1 ? 3 : 1);
  return n;
}

void test_extensions_all_variants_and_capacity()
{
  for (const auto& f : fixtures) {
    for (unsigned from = 0; from < 4; ++from) {
      for (unsigned to = 0; to < 4; ++to) {
        const bytes original = chain(f, {variant(f, from), f.second});
        bytes changed = edit(f, original, op::transition_e2, 0, to >> 1, 1, (from >> 1) != (to >> 1));
        changed = edit(f, changed, op::transition_e3, 0, to & 1, 1, (from & 1) != (to & 1));
        const bytes expected = chain(f, {expected_extensions(f, from, to), f.second});
        STATUS_CHECK(changed == expected);
        const auto r = status::resolve(changed.data(), changed.size(), profile(f));
        STATUS_CHECK(r.chain_complete && !r.trailing_data && r.nacks.size() == 2);
        STATUS_CHECK(r.nacks[1].byte_offset == 3 + expected_extensions(f, from, to).size());
        STATUS_CHECK(r.ack_sn.value == f.ack);
      }
      for (const auto operation : {op::transition_e2, op::transition_e3}) {
        const unsigned bit = operation == op::transition_e2 ? 2 : 1;
        const unsigned to = from ^ bit;
        const bytes original = chain(f, {variant(f, from), f.second});
        const bytes expected = chain(f, {expected_extensions(f, from, to), f.second});
        const size_t required = std::max(original.size(), expected.size());
        for (size_t capacity : {required, required + 1}) {
          std::unique_ptr<uint8_t[]> exact(new uint8_t[capacity]);
          std::fill_n(exact.get(), capacity, 0xa5);
          std::copy(original.begin(), original.end(), exact.get());
          const auto r = status::apply(exact.get(), original.size(), capacity, profile(f), operation,
                                       0, bool(to & bit));
          STATUS_CHECK(r.applied && r.size == expected.size());
          STATUS_CHECK(std::equal(expected.begin(), expected.end(), exact.get()));
        }
        if (expected.size() > original.size()) {
          bytes limited(expected.size() - 1, 0xa5);
          std::copy(original.begin(), original.end(), limited.begin());
          const auto snapshot = limited;
          const auto r = status::apply(limited.data(), original.size(), limited.size(), profile(f),
                                       operation, 0, bool(to & bit));
          STATUS_CHECK(!r.applied && r.size == original.size() && limited == snapshot);
        }
      }
    }
  }
}

void test_chain_insert_shrink_and_e1()
{
  for (const auto& f : fixtures) {
    const auto third = plain_nack(f, f.sn_bits == 12 ? 0x345 : 0x34567);
    const auto inserted = plain_nack(f, 0);
    const bytes original = chain(f, {f.nack11, f.second});
    const bytes e0 = chain(f, {inserted, f.nack11, f.second});
    const bytes e1 = chain(f, {f.nack11, inserted, f.second});
    const bytes e2 = chain(f, {f.nack11, f.second, inserted});
    const std::array<bytes, 3> expected{{e0, e1, e2}};
    for (size_t position = 0; position <= 2; ++position) {
      STATUS_CHECK(edit(f, original, op::insert_nack, position, 0) == expected[position]);
      STATUS_CHECK(edit(f, expected[position], op::shrink_nacks, position) == original);
      bytes limited(expected[position].size() - 1, 0xa5);
      std::copy(original.begin(), original.end(), limited.begin());
      const auto snapshot = limited;
      const auto failed = status::apply(limited.data(), original.size(), limited.size(), profile(f),
                                        op::insert_nack, position, 0);
      STATUS_CHECK(!failed.applied && failed.size == original.size() && limited == snapshot);
    }
    STATUS_CHECK(edit(f, f.ack_only, op::insert_nack, 0, 0) == chain(f, {inserted}));
    const bytes three = chain(f, {f.nack11, f.second, third});
    STATUS_CHECK(edit(f, three, op::shrink_nacks, 0, 0, 2) == chain(f, {third}));
    STATUS_CHECK(edit(f, three, op::shrink_nacks, 1, 0, 2) == chain(f, {f.nack11}));
    STATUS_CHECK(edit(f, three, op::shrink_nacks, 0, 0, 3) == f.ack_only);
    STATUS_CHECK(edit(f, three, op::transition_e1, status::header_index, 0) == f.ack_only);
    STATUS_CHECK(edit(f, three, op::transition_e1, 0, 0) == chain(f, {f.nack11}));
    STATUS_CHECK(edit(f, three, op::transition_e1, 1, 0) == chain(f, {f.nack11, f.second}));
    STATUS_CHECK(edit(f, f.ack_only, op::transition_e1, status::header_index, 1) == chain(f, {inserted}));
    STATUS_CHECK(edit(f, original, op::transition_e1, 1, 1) == e2);
    STATUS_CHECK(edit(f, original, op::transition_e1, 0, 1, 1, false) == original);
    for (size_t index : {size_t(3), std::numeric_limits<size_t>::max()}) {
      STATUS_CHECK(edit(f, original, op::insert_nack, index, 0, 1, false) == original);
      STATUS_CHECK(edit(f, original, op::shrink_nacks, index, 0, 1, false) == original);
    }
    STATUS_CHECK(edit(f, original, op::shrink_nacks, 0, 0, 0, false) == original);
    STATUS_CHECK(edit(f, original, op::shrink_nacks, 1, 0, std::numeric_limits<size_t>::max(), false) == original);
  }
}

void test_malformed_preservation_and_mismatch()
{
  for (const auto& f : fixtures) {
    bytes malformed = wire(f, 0);
    malformed[0] |= 0xf0; // D/C=1, unsupported CPT=7.
    malformed[2] |= f.sn_bits == 12 ? 0x7f : 0x01;
    malformed.back() |= f.sn_bits == 12 ? 0x01 : 0x07;
    const auto r = status::resolve(malformed.data(), malformed.size(), profile(f));
    STATUS_CHECK(r.header_complete && r.chain_complete && r.dc.value == 1 && r.cpt.value == 7);
    const auto changed = edit(f, malformed, op::transition_e2, 0, 1);
    STATUS_CHECK(std::equal(malformed.begin(), malformed.begin() + 3, changed.begin()));
    STATUS_CHECK((changed[3 + f.nack00.size() - 1] & (f.sn_bits == 12 ? 1 : 7)) == (f.sn_bits == 12 ? 1 : 7));
    STATUS_CHECK(changed.size() == malformed.size() + 4);
    const bytes canonical = wire(f, 3);
    bytes tail = canonical;
    tail.push_back(0xa5);
    const auto trailing = status::resolve(tail.data(), tail.size(), profile(f));
    STATUS_CHECK(trailing.chain_complete && trailing.trailing_data && trailing.consumed == canonical.size());
    for (const auto operation : {op::transition_e1, op::transition_e2, op::transition_e3,
                                 op::insert_nack, op::shrink_nacks}) {
      STATUS_CHECK(edit(f, tail, operation, 0, 0, 1, false) == tail);
      for (size_t len = 0; len < canonical.size(); ++len) {
        const bytes prefix(canonical.begin(), canonical.begin() + len);
        STATUS_CHECK(edit(f, prefix, operation, 0, 0, 1, false) == prefix);
      }
    }
    for (const auto operation : {op::mismatch_e1, op::mismatch_e2, op::mismatch_e3}) {
      bytes expected = canonical;
      const uint8_t mask = f.sn_bits == 12 ? (operation == op::mismatch_e1 ? 8 : operation == op::mismatch_e2 ? 4 : 2)
                                          : (operation == op::mismatch_e1 ? 32 : operation == op::mismatch_e2 ? 16 : 8);
      const bool value = operation == op::mismatch_e1;
      expected[3 + f.nack00.size() - 1] ^= mask;
      STATUS_CHECK(edit(f, canonical, operation, 0, value) == expected);
      STATUS_CHECK(edit(f, canonical, operation, 0, 2, 1, false) == canonical);
    }
  }
}

void test_capacity_guards_bootstrap_and_large_chain()
{
  for (const auto& f : fixtures) {
    const auto p = profile(f);
    const auto zero = status::apply(nullptr, 0, 0, p, op::bootstrap);
    STATUS_CHECK(zero.size == 0 && !zero.applied && !zero.use_byte_fallback);
    bytes data(3, 0xa5);
    auto result = status::apply(data.data(), 0, 2, p, op::bootstrap);
    STATUS_CHECK(!result.applied && result.size == 0 && data == bytes(3, 0xa5));
    result = status::apply(data.data(), 0, 3, p, op::bootstrap);
    STATUS_CHECK(result.applied && result.size == 3 && data == bytes(3, 0));
    const auto before = data;
    result = status::apply(data.data(), 3, 2, p, op::set_ack_sn, 0, 1);
    STATUS_CHECK(result.size == 2 && !result.applied && data == before);
    const auto excessive = status::mutate(data.data(), 3, 2, p, 1U);
    STATUS_CHECK(excessive.size == 2 && !excessive.applied && !excessive.use_byte_fallback && data == before);
    const auto invalid_profile = static_cast<status::profile>(255);
    const auto invalid = status::resolve(data.data(), data.size(), invalid_profile);
    STATUS_CHECK(!invalid.header_complete && !invalid.chain_complete && invalid.nacks.empty());
    result = status::apply(data.data(), data.size(), data.size(), invalid_profile, op::set_ack_sn, 0, 1);
    STATUS_CHECK(!result.applied && data == before);
    bytes large = f.header;
    for (size_t i = 0; i < 600; ++i) {
      auto nack = f.nack00;
      if (i != 599) nack.back() |= f.sn_bits == 12 ? 8 : 32;
      large.insert(large.end(), nack.begin(), nack.end());
    }
    const auto r = status::resolve(large.data(), large.size(), p);
    STATUS_CHECK(r.chain_complete && !r.trailing_data && r.nacks.size() == 600);
    const auto smaller = edit(f, large, op::shrink_nacks, 100, 0, 400);
    const auto sr = status::resolve(smaller.data(), smaller.size(), p);
    STATUS_CHECK(sr.chain_complete && sr.nacks.size() == 200 && sr.ack_sn.value == f.ack);
    STATUS_CHECK(smaller.size() == 3 + 200 * f.nack00.size());
  }
}

void test_mutate_determinism_exact_allocations_and_fallback()
{
  for (const auto& f : fixtures) {
    for (unsigned extensions = 0; extensions < 4; ++extensions) {
      const auto original = wire(f, extensions);
      for (size_t len = 0; len <= original.size(); ++len) {
        for (size_t capacity : {len, len + 1, size_t(64)}) {
          for (unsigned seed = 0; seed < 64; ++seed) {
            std::unique_ptr<uint8_t[]> a(capacity ? new uint8_t[capacity] : nullptr);
            std::unique_ptr<uint8_t[]> b(capacity ? new uint8_t[capacity] : nullptr);
            if (capacity) {
              std::fill_n(a.get(), capacity, 0xa5);
              std::fill_n(b.get(), capacity, 0x5a);
              std::copy_n(original.begin(), len, a.get());
              std::copy_n(original.begin(), len, b.get());
            }
            ocudu_mutate::Rng rng(seed);
            const auto ar = status::mutate(a.get(), len, capacity, profile(f), rng);
            const auto br = status::mutate(b.get(), len, capacity, profile(f), seed);
            STATUS_CHECK(ar.size <= capacity && ar.size == br.size);
            STATUS_CHECK(ar.applied == br.applied && ar.use_byte_fallback == br.use_byte_fallback);
            STATUS_CHECK(ar.selected == br.selected);
            if (ar.size) STATUS_CHECK(std::equal(a.get(), a.get() + ar.size, b.get()));
            if (capacity) {
              std::fill_n(b.get(), capacity, 0x17);
              std::copy_n(original.begin(), len, b.get());
            }
            const auto third = status::mutate(b.get(), len, capacity, profile(f), seed);
            STATUS_CHECK(third.size == ar.size && third.applied == ar.applied);
            STATUS_CHECK(third.use_byte_fallback == ar.use_byte_fallback && third.selected == ar.selected);
            if (ar.size) STATUS_CHECK(std::equal(a.get(), a.get() + ar.size, b.get()));
            if (ar.use_byte_fallback) {
              STATUS_CHECK(!ar.applied && ar.size == len);
              if (len) STATUS_CHECK(std::equal(original.begin(), original.begin() + len, a.get()));
            }
          }
        }
      }
    }
  }
}
} // namespace

int main()
{
  test_literal_layouts_and_every_prefix();
  test_integer_boundaries_and_no_ops();
  test_extensions_all_variants_and_capacity();
  test_chain_insert_shrink_and_e1();
  test_malformed_preservation_and_mismatch();
  test_capacity_guards_bootstrap_and_large_chain();
  test_mutate_determinism_exact_allocations_and_fallback();
  std::puts("PASS: 7 STATUS test groups; 2 SN widths, 8 literal layouts, all extension transitions, chain edits, >512 NACKs and bounded memory.");
}
