#include "fuzz_support.h"
#include "lib/rlc/rlc_um_pdu.h"

#if R3_RLC_SN_BITS == 6
static constexpr auto sn_size = ocudu::rlc_um_sn_size::size6bits;
#elif R3_RLC_SN_BITS == 12
static constexpr auto sn_size = ocudu::rlc_um_sn_size::size12bits;
#else
#error "UM target requires R3_RLC_SN_BITS=6 or 12"
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  auto pdu = r3_fuzz::make_pdu(data, size);
  if (!pdu) {
    return 0;
  }
  ocudu::rlc_um_pdu_header header{};
  // false means an ordinary rejected input, never a fuzzer crash/oracle.
  if (ocudu::rlc_um_read_data_pdu_header(pdu.value(), sn_size, &header)) {
    r3_fuzz::observe((uint64_t(header.sn) << 16U) | header.so);
  }
  return 0;
}
