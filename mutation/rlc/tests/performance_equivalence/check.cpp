// SPDX-License-Identifier: BSD-3-Clause
// Differential check against the committed pre-optimization implementation.
#include "field_mutator.h"
#include "status_mutator.h"
#define r3_rlc r3_rlc_reference
#include "reference/field_mutator.h"
#include "reference/status_mutator.h"
#undef r3_rlc
#include "ocudu_mutate/mutate.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <string>
#include <vector>

namespace ref = r3_rlc_reference;
namespace fs = std::filesystem;
using bytes = std::vector<uint8_t>;
static uint64_t checks = 0;
static uint64_t mutations = 0;
static uint64_t applications = 0;
static uint64_t resolutions = 0;
static uint64_t forced_selection_mutations = 0;
static uint64_t forced_selection_cases = 0;
static std::string context;

void require(bool value, const char* what)
{
  ++checks;
  if (!value) {
    std::cerr << "Mismatch: " << context << " : " << what << '\n';
    std::exit(1);
  }
}

template <class A, class B> void field_equal(const A& a, const B& b)
{
  require(a.bit_offset == b.bit_offset && a.bit_width == b.bit_width &&
          a.present == b.present && a.value == b.value, "field metadata/value");
}

void resolve_equal(const bytes& input, unsigned profile, bool status, bool null_pointer = false)
{
  const uint8_t* data = null_pointer ? nullptr : input.data();
  ++resolutions;
  if (!status) {
    auto a = r3_rlc::resolve(data, input.size(), static_cast<r3_rlc::profile>(profile));
    auto b = ref::resolve(data, input.size(), static_cast<ref::profile>(profile));
    field_equal(a.si, b.si); field_equal(a.sn, b.sn); field_equal(a.so, b.so);
    require(a.header_bytes == b.header_bytes && a.header_complete == b.header_complete, "data layout");
  } else {
    auto a = r3_rlc::status::resolve(data, input.size(), static_cast<r3_rlc::status::profile>(profile));
    auto b = ref::status::resolve(data, input.size(), static_cast<ref::status::profile>(profile));
    field_equal(a.dc, b.dc); field_equal(a.cpt, b.cpt); field_equal(a.ack_sn, b.ack_sn);
    field_equal(a.e1, b.e1); field_equal(a.reserved, b.reserved);
    require(a.header_complete == b.header_complete && a.chain_complete == b.chain_complete &&
            a.trailing_data == b.trailing_data && a.consumed == b.consumed && a.nacks.size() == b.nacks.size(),
            "status layout");
    for (size_t i = 0; i < a.nacks.size(); ++i) {
      const auto& x = a.nacks[i]; const auto& y = b.nacks[i];
      require(x.byte_offset == y.byte_offset && x.byte_length == y.byte_length && x.complete == y.complete,
              "NACK layout");
      field_equal(x.sn, y.sn); field_equal(x.e1, y.e1); field_equal(x.e2, y.e2);
      field_equal(x.e3, y.e3); field_equal(x.reserved, y.reserved);
      field_equal(x.so_start, y.so_start); field_equal(x.so_end, y.so_end); field_equal(x.range, y.range);
    }
  }
}

template <class A, class B> void result_equal(const A& a, const B& b, const bytes& x, const bytes& y)
{
  require(a.size == b.size && a.applied == b.applied && a.use_byte_fallback == b.use_byte_fallback &&
          static_cast<unsigned>(a.selected) == static_cast<unsigned>(b.selected), "mutation result");
  require(x == y, "full allocation bytes, including untouched tail");
}

bytes buffer(const bytes& input, size_t capacity)
{
  bytes result(std::max(input.size(), capacity) + 16);
  for (size_t i = 0; i < result.size(); ++i) result[i] = uint8_t(i * 37 + 0xa5);
  std::copy(input.begin(), input.end(), result.begin());
  return result;
}

void mutate_equal(const bytes& input, unsigned profile, bool status, size_t capacity, uint64_t seed,
                  bool null_pointer = false)
{
  bytes a = buffer(input, capacity), b = a;
  uint8_t* x = null_pointer ? nullptr : a.data();
  uint8_t* y = null_pointer ? nullptr : b.data();
  ocudu_mutate::Rng ra(seed), rb(seed);
  ++mutations;
  if (!status) {
    auto ar = r3_rlc::mutate(x, input.size(), capacity, static_cast<r3_rlc::profile>(profile), ra);
    auto br = ref::mutate(y, input.size(), capacity, static_cast<ref::profile>(profile), rb);
    result_equal(ar, br, a, b);
  } else {
    auto ar = r3_rlc::status::mutate(x, input.size(), capacity, static_cast<r3_rlc::status::profile>(profile), ra);
    auto br = ref::status::mutate(y, input.size(), capacity, static_cast<ref::status::profile>(profile), rb);
    result_equal(ar, br, a, b);
  }
  require(ra.state == rb.state, "RNG consumption");
}

void apply_equal(const bytes& input, unsigned profile, bool status, size_t capacity, unsigned op,
                 size_t index, uint32_t argument, size_t count, bool null_pointer = false)
{
  bytes a = buffer(input, capacity), b = a;
  uint8_t* x = null_pointer ? nullptr : a.data();
  uint8_t* y = null_pointer ? nullptr : b.data();
  ++applications;
  if (!status) {
    auto ar = r3_rlc::apply(x, input.size(), capacity, static_cast<r3_rlc::profile>(profile),
                          static_cast<r3_rlc::operation>(op), argument);
    auto br = ref::apply(y, input.size(), capacity, static_cast<ref::profile>(profile),
                        static_cast<ref::operation>(op), argument);
    result_equal(ar, br, a, b);
  } else {
    auto ar = r3_rlc::status::apply(x, input.size(), capacity, static_cast<r3_rlc::status::profile>(profile),
                                  static_cast<r3_rlc::status::operation>(op), index, argument, count);
    auto br = ref::status::apply(y, input.size(), capacity, static_cast<ref::status::profile>(profile),
                                static_cast<ref::status::operation>(op), index, argument, count);
    result_equal(ar, br, a, b);
  }
}

void exercise(const bytes& input, unsigned profile, bool status, uint64_t salt, unsigned repeats = 8)
{
  context = std::string(status ? "status" : "data") + " profile=" + std::to_string(profile) +
            " bytes=" + std::to_string(input.size()) + " salt=" + std::to_string(salt);
  resolve_equal(input, profile, status);
  const uint32_t arguments[] = {0, 1, 2, 3, 255, 256, 4095, 65535, 262143, UINT32_MAX};
  const size_t caps[] = {0, input.empty() ? 0 : input.size() - 1, input.size(), input.size() + 1, input.size() + 8};
  for (size_t cap : caps) {
    for (unsigned i = 0; i < repeats; ++i) mutate_equal(input, profile, status, cap, salt * 131 + i);
    for (unsigned op = 0; op <= (status ? 15U : 5U); ++op) {
      const size_t indices[] = {0, 1, std::numeric_limits<size_t>::max()};
      apply_equal(input, profile, status, cap, op, indices[(salt + op) % 3],
                  arguments[(salt + op) % 10], (salt + op) % 4);
    }
    apply_equal(input, profile, status, cap, 255, std::numeric_limits<size_t>::max(), UINT32_MAX,
                std::numeric_limits<size_t>::max());
  }
}

void set_bits(bytes& input, size_t bit, unsigned width, uint32_t value)
{
  for (unsigned i = 0; i < width; ++i) {
    const uint8_t mask = uint8_t(1U << (7U - (bit + i) % 8));
    auto& byte = input[(bit + i) / 8];
    byte = uint8_t((byte & ~mask) | (((value >> (width - 1 - i)) & 1) ? mask : 0));
  }
}

bytes status_chain(unsigned bits, size_t nacks, unsigned extensions)
{
  const size_t base = bits == 12 ? 2 : 3;
  const unsigned e2 = extensions / 2, e3 = extensions % 2;
  const size_t stride = base + 4 * e2 + e3;
  bytes input(3 + nacks * stride, 0);
  set_bits(input, 4, bits, (1U << bits) - 1);
  set_bits(input, 4 + bits, 1, nacks != 0);
  for (size_t i = 0; i < nacks; ++i) {
    const size_t bit = (3 + i * stride) * 8;
    set_bits(input, bit, bits, uint32_t(i * 3 + 1) & ((1U << bits) - 1));
    set_bits(input, bit + bits, 1, i + 1 != nacks);
    set_bits(input, bit + bits + 1, 1, e2); set_bits(input, bit + bits + 2, 1, e3);
    if (e2) {
      set_bits(input, bit + base * 8, 16, 1);
      set_bits(input, bit + base * 8 + 16, 16, 65535);
    }
    if (e3) set_bits(input, bit + (base + 4 * e2) * 8, 8, 2);
  }
  return input;
}

// Invert splitmix64 so below(total) starts at each desired candidate ordinal.
// All arithmetic here is uint64_t modulo 2^64, including multiplication/subtraction.
constexpr uint64_t inverse_odd(uint64_t value)
{
  uint64_t inverse = 1;
  for (unsigned i = 0; i < 6; ++i) inverse *= 2 - value * inverse;
  return inverse;
}
static_assert(inverse_odd(0xBF58476D1CE4E5B9ULL) * 0xBF58476D1CE4E5B9ULL == 1);
static_assert(inverse_odd(0x94D049BB133111EBULL) * 0x94D049BB133111EBULL == 1);
uint64_t undo_xor_shift(uint64_t value, unsigned distance)
{
  uint64_t result = value;
  for (unsigned shift = distance; shift < 64; shift += distance) result ^= value >> shift;
  return result;
}
uint64_t seed_for_first_draw(uint64_t output)
{
  uint64_t state = undo_xor_shift(output, 31) * inverse_odd(0x94D049BB133111EBULL);
  state = undo_xor_shift(state, 27) * inverse_odd(0xBF58476D1CE4E5B9ULL);
  return undo_xor_shift(state, 30) - 0x9E3779B97F4A7C15ULL;
}

void force_selection_ordinals(const bytes& input, unsigned profile, size_t capacity)
{
  // Conservative bound independent of the optimized counting code:
  // one NACK contributes at most 4 SN + 6 SO-start + 6 SO-end + 5 range +
  // 3 mismatch flags + 5 structural choices = 29. Header/fallback/truncation/
  // bootstrap/header-transition/final-insertion contribute at most 11.
  // Thus k=0..bound-1 covers every k % total for every actual total <= bound.
  const auto parsed = ref::status::resolve(input.data(), input.size(),
                                          static_cast<ref::status::profile>(profile));
  const size_t bound = 11 + 29 * parsed.nacks.size();
  const auto prefix = context + " capacity=" + std::to_string(capacity);
  ++forced_selection_cases;
  resolve_equal(input, profile, true);
  for (size_t ordinal = 0; ordinal < bound; ++ordinal) {
    context = prefix + " first-draw=" + std::to_string(ordinal);
    const uint64_t seed = seed_for_first_draw(ordinal);
    ocudu_mutate::Rng probe(seed);
    require(probe.next() == ordinal, "splitmix inverse roundtrip");
    mutate_equal(input, profile, true, capacity, seed);
    ++forced_selection_mutations;
  }
  context = prefix;
}

void forced_selection_fixture(const bytes& input, unsigned profile, size_t last_stride, bool all_prefixes)
{
  const size_t base = profile == 0 ? 2 : 3;
  const auto fixture_context = context;
  std::vector<size_t> capacities = {input.size() - 1, input.size(), input.size() + 1,
                                   input.size() + base - 1, input.size() + base,
                                   input.size() + 3, input.size() + 4};
  std::sort(capacities.begin(), capacities.end());
  capacities.erase(std::unique(capacities.begin(), capacities.end()), capacities.end());
  for (size_t capacity : capacities) {
    context = fixture_context + " full";
    force_selection_ordinals(input, profile, capacity);
  }
  bytes trailing = input;
  trailing.push_back(0xa5);
  context = fixture_context + " trailing";
  force_selection_ordinals(trailing, profile, trailing.size() + 4);
  std::vector<size_t> lengths;
  if (all_prefixes) {
    for (size_t length = 0; length < input.size(); ++length) lengths.push_back(length);
  } else {
    lengths = {0, 1, 2, 3};
    for (size_t length = input.size() - last_stride; length < input.size(); ++length)
      lengths.push_back(length);
  }
  std::sort(lengths.begin(), lengths.end());
  lengths.erase(std::unique(lengths.begin(), lengths.end()), lengths.end());
  for (size_t length : lengths) {
    const bytes truncated(input.begin(), input.begin() + length);
    for (size_t capacity : {length, length + 4}) {
      context = fixture_context + " prefix=" + std::to_string(length);
      force_selection_ordinals(truncated, profile, capacity);
    }
  }
}

void force_all_small_status_choices()
{
  context = "splitmix inverse high-bit checks";
  for (unsigned bit = 0; bit < 64; ++bit) {
    for (uint64_t output : {uint64_t{1} << bit, ~(uint64_t{1} << bit)}) {
      ocudu_mutate::Rng rng(seed_for_first_draw(output));
      require(rng.next() == output, "splitmix high-bit inverse roundtrip");
    }
  }
  for (unsigned profile = 0; profile < 2; ++profile) {
    const unsigned bits = profile == 0 ? 12 : 18;
    const size_t base = profile == 0 ? 2 : 3;
    const uint32_t mx = (1U << bits) - 1;
    for (unsigned extensions = 0; extensions < 4; ++extensions) {
      const size_t stride = base + 4 * (extensions / 2) + extensions % 2;
      for (size_t count : {0U, 1U, 2U, 9U}) {
        bytes input = status_chain(bits, count, extensions);
        const uint32_t ack[] = {0, 1, mx - 1, mx};
        set_bits(input, 4, bits, ack[extensions]);
        context = "forced ordinal profile=" + std::to_string(profile) + " count=" + std::to_string(count) +
                  " ext=" + std::to_string(extensions);
        forced_selection_fixture(input, profile, stride, count <= 2);
      }
    }
    // Nonuniform extension/presence/boundary counts exercise skipping across
    // unlike blocks and the inline-to-overflow entry boundary (8 -> 9).
    for (unsigned phase : {0U, 3U}) {
      bytes input = status_chain(bits, 0, 0);
      set_bits(input, 4, bits, 17);
      set_bits(input, 4 + bits, 1, 1);
      size_t last_stride = 0;
      for (size_t index = 0; index < 9; ++index) {
        const unsigned ext = unsigned(index + phase) % 4;
        bytes entry = status_chain(bits, 1, ext);
        entry.erase(entry.begin(), entry.begin() + 3);
        const uint32_t sn_values[] = {0, 1, mx - 1, mx, 17};
        set_bits(entry, 0, bits, sn_values[index % 5]);
        set_bits(entry, bits, 1, index != 8);
        if (ext / 2) {
          const uint32_t so_values[] = {0, 1, 65534, 65535, 255, 256, 7};
          set_bits(entry, base * 8, 16, so_values[index % 7]);
          set_bits(entry, base * 8 + 16, 16, so_values[(index + 2) % 7]);
        }
        if (ext % 2) {
          const uint32_t range_values[] = {0, 1, 254, 255, 2, 7};
          set_bits(entry, (base + 4 * (ext / 2)) * 8, 8, range_values[index % 6]);
        }
        last_stride = entry.size();
        input.insert(input.end(), entry.begin(), entry.end());
      }
      context = "forced mixed ordinal profile=" + std::to_string(profile) + " phase=" + std::to_string(phase);
      forced_selection_fixture(input, profile, last_stride, false);
    }
  }
  require(forced_selection_mutations < 100000, "forced ordinal test stays within 100000 extra mutations");
}

void sequences(unsigned profile, bool status, uint64_t seed)
{
  bytes a(4096, 0xa5), b = a;
  size_t as = 0, bs = 0;
  ocudu_mutate::Rng ra(seed), rb(seed);
  context = std::string("sequence ") + (status ? "status " : "data ") + std::to_string(profile) +
            " seed=" + std::to_string(seed);
  for (unsigned step = 0; step < 1000; ++step) {
    ++mutations;
    if (status) {
      auto ar = r3_rlc::status::mutate(a.data(), as, a.size(), static_cast<r3_rlc::status::profile>(profile), ra);
      auto br = ref::status::mutate(b.data(), bs, b.size(), static_cast<ref::status::profile>(profile), rb);
      result_equal(ar, br, a, b); as = ar.size; bs = br.size;
    } else {
      auto ar = r3_rlc::mutate(a.data(), as, a.size(), static_cast<r3_rlc::profile>(profile), ra);
      auto br = ref::mutate(b.data(), bs, b.size(), static_cast<ref::profile>(profile), rb);
      result_equal(ar, br, a, b); as = ar.size; bs = br.size;
    }
    require(ra.state == rb.state, "sequence RNG");
    // Give fallback calls the same deterministic byte edit without linking a fuzzer runtime.
    if (step % 7 == 0) {
      if (as == 0) as = bs = 1;
      a[step % as] ^= uint8_t(step + 1); b[step % bs] ^= uint8_t(step + 1);
    }
  }
}

int main(int argc, char** argv)
{
  if (argc != 2) { std::cerr << "Usage: check <repository>\n"; return 2; }
  std::vector<fs::path> seed_paths;
  const fs::path corpus_root = fs::path(argv[1]) / "corpus/rlc";
  for (const auto& item : fs::recursive_directory_iterator(corpus_root)) {
    const auto relative = item.path().lexically_relative(corpus_root);
    const bool hidden = std::any_of(relative.begin(), relative.end(), [](const fs::path& part) {
      const auto name = part.string();
      return !name.empty() && name.front() == '.';
    });
    if (item.is_regular_file() && !hidden && item.path().extension() != ".md")
      seed_paths.push_back(item.path());
  }
  // Salt assignment must not depend on the filesystem's directory enumeration order.
  std::sort(seed_paths.begin(), seed_paths.end(), [](const fs::path& a, const fs::path& b) {
    return a.generic_string() < b.generic_string();
  });
  uint64_t salt = 0;
  for (bool status : {false, true}) {
    for (unsigned p = 0; p < (status ? 2U : 4U); ++p) {
      exercise({}, p, status, salt++);
      for (unsigned byte = 0; byte < 256; ++byte) exercise({uint8_t(byte)}, p, status, salt++);
      ocudu_mutate::Rng samples(0x239bce00 + p + 10 * status);
      for (unsigned sample = 0; sample < 1000; ++sample) {
        bytes input(samples.below(129));
        for (auto& byte : input) byte = uint8_t(samples.next());
        exercise(input, p, status, salt++);
      }
      for (uint64_t seed = 0; seed < 16; ++seed) sequences(p, status, seed);
      for (const auto& path : seed_paths) {
        std::ifstream stream(path, std::ios::binary);
        if (!stream) { std::cerr << "Cannot read seed: " << path << '\n'; return 2; }
        bytes input((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
        exercise(input, p, status, salt++);
      }
    }
  }
  for (unsigned p = 0; p < 2; ++p) {
    for (unsigned ext = 0; ext < 4; ++ext) {
      for (size_t count : {0U, 1U, 2U, 9U, 64U, 600U}) {
        auto input = status_chain(p == 0 ? 12 : 18, count, ext);
        exercise(input, p, true, salt++, count == 600 ? 32 : 128);
        // Every truncated prefix for small layouts, selected boundaries for long chains.
        for (size_t length = 0; length < std::min<size_t>(input.size(), 80); ++length)
          exercise(bytes(input.begin(), input.begin() + length), p, true, salt++, 4);
        input.push_back(0xa5); exercise(input, p, true, salt++, 32);
      }
    }
  }
  force_all_small_status_choices();
  for (bool status : {false, true}) {
    for (unsigned p : {0U, 1U, 3U, 4U, 255U}) {
      for (bytes input : {bytes{}, bytes{0xff}, bytes{0xff, 0x00, 0xff, 0x80}}) {
        exercise(input, p, status, salt++);
        resolve_equal(input, p, status, true);
        for (size_t cap : {0U, 1U, 8U}) {
          mutate_equal(input, p, status, cap, salt, true);
          apply_equal(input, p, status, cap, 0, 0, 1, 1, true);
        }
      }
    }
  }
  std::cout << "{\"assertions\":" << checks << ",\"mutations\":" << mutations
            << ",\"explicit_applications\":" << applications << ",\"resolutions\":" << resolutions
            << ",\"forced_selection_cases\":" << forced_selection_cases
            << ",\"forced_selection_mutations\":" << forced_selection_mutations
            << ",\"status\":\"equal\"}\n";
}
