// SPDX-License-Identifier: BSD-3-Clause
// Fixed-input mutation-core benchmark. Input reset and returned-output hashing are outside timed batches.
#include "field_mutator.h"
#include "status_mutator.h"
#define r3_rlc r3_rlc_reference
#include "reference/field_mutator.h"
#include "reference/status_mutator.h"
#undef r3_rlc
#include "ocudu_mutate/mutate.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;
namespace ref = r3_rlc_reference;
using bytes = std::vector<uint8_t>;
using clock_type = std::chrono::steady_clock;
constexpr size_t capacity = 4096;
constexpr size_t batch_size = 128;

struct workload {
  std::string name;
  unsigned profile;
  bool status;
  std::vector<bytes> inputs;
};
struct outcome {
  size_t size;
  bool applied;
  bool fallback;
  unsigned operation;
  uint64_t rng_state;
};
struct measurement {
  size_t calls;
  uint64_t checksum;
  double elapsed_ns;
};

void set_bits(bytes& input, size_t bit, unsigned width, uint32_t value)
{
  for (unsigned i = 0; i < width; ++i) {
    const uint8_t mask = uint8_t(1U << (7U - (bit + i) % 8));
    auto& byte = input[(bit + i) / 8];
    byte = uint8_t((byte & ~mask) | (((value >> (width - 1 - i)) & 1U) ? mask : 0));
  }
}

bytes status_chain(unsigned bits, size_t count)
{
  const size_t basic = bits == 12 ? 2 : 3;
  bytes input(3, 0);
  set_bits(input, 4, bits, (1U << bits) - 1);
  set_bits(input, 4 + bits, 1, count != 0);
  for (size_t i = 0; i < count; ++i) {
    const unsigned e2 = (i % 4) / 2, e3 = i % 2;
    const size_t offset = input.size();
    input.resize(offset + basic + 4 * e2 + e3, 0);
    set_bits(input, offset * 8, bits, uint32_t(i * 3 + 1));
    set_bits(input, offset * 8 + bits, 1, i + 1 != count);
    set_bits(input, offset * 8 + bits + 1, 1, e2);
    set_bits(input, offset * 8 + bits + 2, 1, e3);
    if (e2) {
      set_bits(input, (offset + basic) * 8, 16, 1);
      set_bits(input, (offset + basic + 2) * 8, 16, 65535);
    }
    if (e3) set_bits(input, (offset + basic + 4 * e2) * 8, 8, 2);
  }
  if (input.size() > capacity) throw std::runtime_error("Generated chain exceeds buffer");
  const auto p = bits == 12 ? r3_rlc::status::profile::sn12 : r3_rlc::status::profile::sn18;
  const auto parsed = r3_rlc::status::resolve(input.data(), input.size(), p);
  if (!parsed.chain_complete || parsed.trailing_data || parsed.nacks.size() != count)
    throw std::runtime_error("Generated chain is not structurally complete");
  return input;
}

std::vector<bytes> read_seeds(const fs::path& directory)
{
  std::vector<fs::path> paths;
  for (const auto& entry : fs::directory_iterator(directory)) {
    if (entry.is_regular_file() && entry.path().filename().string().front() != '.') paths.push_back(entry.path());
  }
  std::sort(paths.begin(), paths.end());
  std::vector<bytes> result;
  for (const auto& path : paths) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("Cannot read seed " + path.string());
    result.emplace_back(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    if (result.back().size() > capacity) throw std::runtime_error("Seed exceeds buffer");
  }
  if (result.empty()) throw std::runtime_error("No seeds: " + directory.string());
  return result;
}

void hash_integer(uint64_t& hash, uint64_t value)
{
  for (unsigned i = 0; i < 8; ++i) {
    hash = (hash ^ uint8_t(value)) * UINT64_C(1099511628211);
    value >>= 8;
  }
}

template <typename Mutator>
measurement measure(const workload& work, size_t iterations, uint64_t seed_base, Mutator&& mutate)
{
  std::vector<std::array<uint8_t, capacity>> buffers(batch_size);
  std::array<outcome, batch_size> outputs{};
  std::array<size_t, batch_size> sizes{};
  uint64_t checksum = UINT64_C(14695981039346656037);
  std::chrono::nanoseconds elapsed{0};
  for (size_t done = 0; done < iterations;) {
    const size_t n = std::min(batch_size, iterations - done);
    for (size_t i = 0; i < n; ++i) {
      const auto& input = work.inputs[(done + i) % work.inputs.size()];
      buffers[i].fill(0xa5);
      if (!input.empty()) std::memcpy(buffers[i].data(), input.data(), input.size());
      sizes[i] = input.size();
    }
    const auto start = clock_type::now();
    for (size_t i = 0; i < n; ++i) {
      outputs[i] = mutate(buffers[i].data(), sizes[i], seed_base + done + i);
    }
    elapsed += clock_type::now() - start;
    for (size_t i = 0; i < n; ++i) {
      const auto& out = outputs[i];
      if (out.size > capacity) throw std::runtime_error("Mutator exceeds buffer");
      hash_integer(checksum, out.size);
      hash_integer(checksum, out.applied);
      hash_integer(checksum, out.fallback);
      hash_integer(checksum, out.operation);
      hash_integer(checksum, out.rng_state);
      for (size_t j = 0; j < out.size; ++j) checksum = (checksum ^ buffers[i][j]) * UINT64_C(1099511628211);
    }
    done += n;
  }
  return {iterations, checksum, double(elapsed.count())};
}

template <bool Reference>
measurement run(const workload& work, size_t iterations, uint64_t seed_base)
{
  return measure(work, iterations, seed_base, [&](uint8_t* data, size_t size, uint64_t seed) {
    ocudu_mutate::Rng rng(seed);
    if constexpr (Reference) {
      if (work.status) {
        const auto r = ref::status::mutate(data, size, capacity, static_cast<ref::status::profile>(work.profile), rng);
        return outcome{r.size, r.applied, r.use_byte_fallback, unsigned(r.selected), rng.state};
      }
      const auto r = ref::mutate(data, size, capacity, static_cast<ref::profile>(work.profile), rng);
      return outcome{r.size, r.applied, r.use_byte_fallback, unsigned(r.selected), rng.state};
    } else {
      if (work.status) {
        const auto r = r3_rlc::status::mutate(data, size, capacity,
                                            static_cast<r3_rlc::status::profile>(work.profile), rng);
        return outcome{r.size, r.applied, r.use_byte_fallback, unsigned(r.selected), rng.state};
      }
      const auto r = r3_rlc::mutate(data, size, capacity, static_cast<r3_rlc::profile>(work.profile), rng);
      return outcome{r.size, r.applied, r.use_byte_fallback, unsigned(r.selected), rng.state};
    }
  });
}

size_t calibrate(const workload& work)
{
  size_t iterations = 1024;
  for (unsigned step = 0; step < 4; ++step) {
    const auto sample = run<true>(work, iterations, 1000);
    if (sample.elapsed_ns >= 100000000 || iterations == 10000000) return iterations;
    const double scaled = double(iterations) * 200000000.0 / std::max(1.0, sample.elapsed_ns);
    iterations = std::min<size_t>(10000000, std::max(iterations + 1, size_t(scaled)));
  }
  return iterations;
}

int main(int argc, char** argv)
{
  try {
    if (argc < 2 || argc > 3) throw std::runtime_error("Usage: benchmark CORPUS_RLC_DIR [ITERATIONS; 0=calibrate]");
    fs::path root = argv[1];
    if (fs::is_directory(root / "corpus/rlc")) root /= "corpus/rlc";
    else if (fs::is_directory(root / "rlc")) root /= "rlc";
    size_t requested = 0;
    if (argc == 3) {
      size_t parsed = 0;
      const std::string arg = argv[2];
      if (arg.empty() || arg[0] == '-') throw std::runtime_error("Iterations must be nonnegative");
      requested = std::stoull(arg, &parsed);
      if (parsed != arg.size() || requested > 10000000) throw std::runtime_error("Iterations must be 0..10000000");
    }
    const char* names[] = {"rlc_um_data_sn6_fuzzer", "rlc_um_data_sn12_fuzzer", "rlc_am_data_sn12_fuzzer",
                           "rlc_am_data_sn18_fuzzer", "rlc_am_status_sn12_fuzzer", "rlc_am_status_sn18_fuzzer"};
    std::vector<workload> workloads;
    for (unsigned i = 0; i < 6; ++i) workloads.push_back({names[i], i < 4 ? i : i - 4, i >= 4, read_seeds(root / names[i])});
    for (unsigned p = 0; p < 2; ++p) {
      for (size_t count : {size_t{32}, size_t{600}}) {
        workloads.push_back({"status_sn" + std::to_string(p == 0 ? 12 : 18) + "_chain" + std::to_string(count),
                             p, true, {status_chain(p == 0 ? 12 : 18, count)}});
      }
    }
    std::cout << "workload,rep,first,iterations,reference_ns_per_call,current_ns_per_call,speedup,checksum\n";
    for (const auto& work : workloads) {
      const size_t iterations = requested ? requested : calibrate(work);
      // Warm both implementations before timed repetitions.
      run<true>(work, 1024, 1000);
      run<false>(work, 1024, 1000);
      for (unsigned rep = 0; rep < 5; ++rep) {
        const uint64_t seed = 1000 + UINT64_C(1000000) * rep;
        measurement reference{}, current{};
        if (rep % 2 == 0) {
          reference = run<true>(work, iterations, seed);
          current = run<false>(work, iterations, seed);
        } else {
          current = run<false>(work, iterations, seed);
          reference = run<true>(work, iterations, seed);
        }
        if (reference.checksum != current.checksum) throw std::runtime_error("Checksum mismatch: " + work.name);
        std::cout << work.name << ',' << rep << ',' << (rep % 2 ? "current" : "reference") << ',' << iterations << ','
                  << std::fixed << std::setprecision(3) << reference.elapsed_ns / iterations << ','
                  << current.elapsed_ns / iterations << ',' << reference.elapsed_ns / current.elapsed_ns << ','
                  << std::hex << reference.checksum << std::dec << '\n' << std::flush;
      }
    }
  } catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
  }
}
