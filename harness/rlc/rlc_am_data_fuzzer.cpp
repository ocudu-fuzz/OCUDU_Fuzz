#include "fuzz_support.h"
#include "lib/rlc/rlc_am_pdu.h"

#if R3_RLC_SN_BITS == 12
static constexpr auto sn_size = ocudu::rlc_am_sn_size::size12bits;
#elif R3_RLC_SN_BITS == 18
static constexpr auto sn_size = ocudu::rlc_am_sn_size::size18bits;
#else
#error "AM target requires R3_RLC_SN_BITS=12 or 18"
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  auto pdu = ocudu_fuzz::make_byte_buffer(data, size);
  if (!pdu) {
    ocudu_fuzz::count_input(false);
    return 0;
  }
  ocudu::rlc_am_pdu_header header{};
  const bool accepted = ocudu::rlc_am_read_data_pdu_header(pdu.value(), sn_size, &header);
  ocudu_fuzz::count_input(accepted);
  if (accepted) {
    ocudu_fuzz::observe((uint64_t(header.sn) << 16U) | header.so);
  }
  return 0;
}
