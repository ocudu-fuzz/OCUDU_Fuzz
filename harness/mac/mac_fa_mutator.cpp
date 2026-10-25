// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
/// \file
/// Field-aware custom mutator for the MAC UL-SCH FA harness (owner: R2).
/// libFuzzer가 호출하는 LLVMFuzzerCustomMutator를 mutation/common의 mutate()에 연결한다.
/// 스키마 경로는 env OCUDU_MUTATE_MAC_SCHEMA (러너가 설정; 미설정 시 libFuzzer 기본 변형으로 fallback).
/// 이 파일은 FA 바이너리(mac_ul_sch_pdu_fa_fuzzer)에만 링크된다. 기본 바이너리는 커스텀 뮤테이터 없음.
#include "ocudu_mutate_mac/mac_resolve.h"
#include "ocudu_mutate/mutate.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>

// libFuzzer 내장: 기본 변형(fallback용). FA 바이너리는 -fsanitize=fuzzer로 링크되어 제공됨.
extern "C" size_t LLVMFuzzerMutate(uint8_t* data, size_t size, size_t max_size);

namespace {

// 스키마를 1회 로드(함수-로컬 static, C++11 스레드-안전). resolve가 바인딩되면 field-aware 활성.
const ocudu_mutate::Schema& mac_schema(bool& ok)
{
  static bool                 loaded = false;
  static ocudu_mutate::Schema sch = [] {
    ocudu_mutate::Schema s;
    const char*          path = std::getenv("OCUDU_MUTATE_MAC_SCHEMA");
    if (path == nullptr) {
      return s;  // 미설정 → resolve 없음 → fallback
    }
    std::ifstream f(path);
    if (!f) {
      return s;
    }
    std::stringstream ss;
    ss << f.rdbuf();
    return ocudu_mutate::make_mac_schema(ss.str());
  }();
  loaded = static_cast<bool>(sch.resolve);
  ok     = loaded;
  return sch;
}

} // namespace

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* data, size_t size, size_t max_size, unsigned int seed)
{
  bool                        ok  = false;
  const ocudu_mutate::Schema& sch = mac_schema(ok);
  if (!ok) {
    // 스키마 미제공 → 기본 libFuzzer 변형 (FA 바이너리도 항상 동작)
    return LLVMFuzzerMutate(data, size, max_size);
  }
  ocudu_mutate::Rng rng(static_cast<uint64_t>(seed) * 0x9E3779B97F4A7C15ULL + 1);
  return ocudu_mutate::mutate(data, size, max_size, sch, rng);
}
