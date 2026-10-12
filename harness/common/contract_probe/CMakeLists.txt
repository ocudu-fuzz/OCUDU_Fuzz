ocudu_fuzz_add_harness(r1_contract_probe SOURCES contract_probe.cpp)
# Keep the deliberate bugs in place: no optimization of the trigger functions.
target_compile_options(r1_contract_probe PRIVATE -O0)
