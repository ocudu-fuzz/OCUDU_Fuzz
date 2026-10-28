// Adapter regression: real R3 core, instrumented replacement for libFuzzer's
// generic callback. Real libFuzzer/OCUDU execution is checked separately.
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
  const unsigned sizes[] = {2, 3, 3, 4};
  std::array<uint8_t, 64> original{};
  original[0] = R3_RLC_PROFILE < 2 ? 0x40 : 0x90; // SI=first, SN=0.
  const size_t size = sizes[R3_RLC_PROFILE];
  original[size - 1] = 0xaa;
  auto data = original;
  assert(LLVMFuzzerCustomMutator(nullptr, 0, 0, 1) == 0);
  assert(LLVMFuzzerCustomMutator(data.data(), size, size - 1, 1) == size - 1);
  assert(data == original && generic_calls == 0);
  unsigned field_applied = 0, fallback = 0;
  for (unsigned seed = 0; seed < 512; ++seed) {
    data = original;
    generic_calls = 0;
    const size_t n = LLVMFuzzerCustomMutator(data.data(), size, data.size(), seed);
    assert(n <= data.size() && generic_calls <= 1);
    if (generic_calls) {
      ++fallback;
      assert(n == size && data[0] == uint8_t(original[0] ^ 0xa5));
      for (size_t i = 1; i < data.size(); ++i) assert(data[i] == original[i]);
    } else {
      ++field_applied;
      assert(n != size || data != original);
    }
  }
  assert(fallback > 0);
  if (ratio == 0) assert(field_applied == 0 && fallback == 512);
  else assert(field_applied > 0);
  std::printf("PASS profile=%d ratio=%d field=%u fallback=%u\n",
              R3_RLC_PROFILE, ratio, field_applied, fallback);
}
