// Real STATUS core plus a bounded generic callback spy. End-to-end checks use
// the actual libFuzzer implementation and the unchanged OCUDU parser wrapper.
#include <array>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t*, size_t, size_t, unsigned);
static unsigned generic_calls;
extern "C" size_t LLVMFuzzerMutate(uint8_t* data, size_t size, size_t max_size)
{
  ++generic_calls;
  assert(data && max_size && size <= max_size);
  data[0] ^= 0xa5;
  return size ? size : 1;
}

int main(int argc, char** argv)
{
  assert(argc == 2);
  const int ratio = std::atoi(argv[1]);
  std::array<uint8_t, 64> original{}; // ACK-only, ACK_SN=0.
  auto data = original;
  assert(LLVMFuzzerCustomMutator(nullptr, 0, 0, 1) == 0);
  assert(LLVMFuzzerCustomMutator(data.data(), 3, 2, 1) == 2);
  assert(data == original && generic_calls == 0);
  unsigned field_applied = 0, fallback = 0;
  for (unsigned seed = 0; seed < 512; ++seed) {
    data = original;
    generic_calls = 0;
    const size_t n = LLVMFuzzerCustomMutator(data.data(), 3, data.size(), seed);
    assert(n <= data.size() && generic_calls <= 1);
    if (generic_calls) {
      ++fallback;
      assert(n == 3 && data[0] == 0xa5);
      for (size_t i = 1; i < data.size(); ++i) assert(data[i] == 0);
    } else {
      ++field_applied;
      assert(n != 3 || data != original);
    }
  }
  assert(fallback > 0);
  if (ratio == 0) assert(field_applied == 0 && fallback == 512);
  else assert(field_applied > 0);
  std::printf("PASS STATUS profile=%d ratio=%d field=%u fallback=%u\n",
              R3_RLC_STATUS_PROFILE, ratio, field_applied, fallback);
}
