# R1 going-deeper (b), track 2: single-PDU MAC UL receive harness (README.md).
# Built as a local layer via OCUDU_FUZZ_EXTRA_LAYERS, like harness/rlc/um_rx_timer_fix (#66):
#   OCUDU_FUZZ_EXTRA_LAYERS=$PWD/harness/mac/ul_rx ./scripts/build.sh
# Not in the default build and not in targets.json (official experiments).
#   mac_ul_rx_ue_fuzzer    MAC_UL_RX_MODE=0  PDU of the registered UE
#   mac_ul_rx_msg3_fuzzer  MAC_UL_RX_MODE=1  PDU with an unknown RNTI (4-step RACH Msg3)
#   mac_ul_rx_msga_fuzzer  MAC_UL_RX_MODE=2  RA-RNTI + preamble index (2-step RACH MsgA)
set(ul_rx_mode_ue 0)
set(ul_rx_mode_msg3 1)
set(ul_rx_mode_msga 2)
foreach(profile ue msg3 msga)
  set(ul_rx_target mac_ul_rx_${profile}_fuzzer)
  ocudu_fuzz_add_harness(${ul_rx_target}
    SOURCES mac_ul_rx_fuzzer.cpp
    LIBS ocudu_mac
    DEFINITIONS MAC_UL_RX_MODE=${ul_rx_mode_${profile}})
  # Known-crash skip (H7, D18): same rule as harness/mac/CMakeLists.txt, ON when the variable is defined.
  if(DEFINED ENV{OCUDU_FUZZ_SKIP_KNOWN})
    target_compile_definitions(${ul_rx_target} PRIVATE OCUDU_FUZZ_SKIP_KNOWN)
  endif()
endforeach()
