#pragma once

#include "ocudu_fuzz/harness_common.h"

// Each executable owns this initializer. No RLC protocol state survives an input.
extern "C" int LLVMFuzzerInitialize(int*, char***)
{
  ocudu_fuzz::silence_loggers({"RLC"});
  return 0;
}
