# MAC UL-SCH PDU parser harness (owner: R2).
# Ported from the local recon spike to the shared scaffold (harness/common).
# Contract: docs/contracts/harness-runner.md (v1.1, H1-H10).
ocudu_fuzz_add_harness(mac_ul_sch_pdu_fuzzer SOURCES mac_ul_sch_pdu_fuzzer.cpp)

# TODO(build-verify, WSL): confirm the MAC library link target(s). Likely ocudu_mac; the recon spike
# pulled in mac_ul_sch_pdu + ul_bsr/ul_phr/ul_ta_report decoders. Adjust after ./scripts/build.sh.
target_link_libraries(mac_ul_sch_pdu_fuzzer PRIVATE ocudu_mac)
