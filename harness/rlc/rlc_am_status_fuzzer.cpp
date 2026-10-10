#include "fuzz_support.h"
#include "lib/rlc/rlc_am_pdu.h"

#if R3_RLC_SN_BITS == 12
static constexpr auto sn_size = ocudu::rlc_am_sn_size::size12bits;
#elif R3_RLC_SN_BITS == 18
static constexpr auto sn_size = ocudu::rlc_am_sn_size::size18bits;
#else
#error "AM STATUS target requires R3_RLC_SN_BITS=12 or 18"
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  auto pdu = r3_fuzz::make_pdu(data, size);
  if (!pdu) {
    return 0;
  }
  // A new container per input prevents ACK/NACK state leaking across runs.
  ocudu::rlc_am_status_pdu status(sn_size);
  if (status.unpack(pdu.value())) {
    r3_fuzz::observe((uint64_t(status.ack_sn) << 32U) | status.get_nacks().size());
  }
  return 0;
}
