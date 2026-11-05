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
            << ",\"status\":\"equal\"}\n";
}
