// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
/// \file
/// Field-aware custom mutator for the MAC UL-SCH FA 바이너리 (owner: R2).
/// libFuzzer의 LLVMFuzzerCustomMutator를 mutation/common의 mutate()에 연결한다. FA 바이너리에만 링크.
/// 스키마 경로: env OCUDU_MUTATE_MAC_SCHEMA (러너가 설정; 미설정 시 libFuzzer 기본 변형으로 fallback).
///
/// 기본 동작 = v1(순수 field-aware). P11(blend) 승인 전까지 FA arm은 v1로 둔다(브리프/D21).
/// 실험용으로 env OCUDU_MUTATE_FA_RATIO(0~100, field-aware %)로 blend 비율 조정(기본 100 = v1).
///   예: OCUDU_MUTATE_FA_RATIO=50 → field-aware 50% + libFuzzer generic 50%.
/// NB: count_mutation은 현재 mutation/common 자체 카운터(ocudu_mutate). #42(harness_common) 머지 시 일원화 검토(D21).
#include "ocudu_mutate_mac/mac_resolve.h"
#include "ocudu_mutate/mutate.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>

// libFuzzer 내장: 기본 변형. FA 바이너리는 -fsanitize=fuzzer로 링크되어 제공됨.
extern "C" size_t LLVMFuzzerMutate(uint8_t* data, size_t size, size_t max_size);

namespace {

// 스키마 1회 로드(함수-로컬 static, C++11 스레드-안전). resolve가 바인딩되면 field-aware 활성.
const ocudu_mutate::Schema& mac_schema(bool& ok)
{
  static ocudu_mutate::Schema sch = [] {
    ocudu_mutate::Schema s;
    const char*          path = std::getenv("OCUDU_MUTATE_MAC_SCHEMA");
    if (path == nullptr) {
      return s;
    }
    std::ifstream f(path);
    if (!f) {
      return s;
    }
    std::stringstream ss;
    ss << f.rdbuf();
    return ocudu_mutate::make_mac_schema(ss.str());
  }();
  ok = static_cast<bool>(sch.resolve);
  return sch;
}

// field-aware 적용 비율(%). 기본 100 = v1. 나머지는 libFuzzer generic에 위임(blend, P11 제안).
int fa_ratio_pct()
{
  static int pct = [] {
    const char* e = std::getenv("OCUDU_MUTATE_FA_RATIO");
    if (e == nullptr) return 100;  // 기본 = v1 (순수 field-aware)
    int v = std::atoi(e);
    return v < 0 ? 0 : (v > 100 ? 100 : v);
  }();
  return pct;
}

} // namespace

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* data, size_t size, size_t max_size, unsigned int seed)
{
  bool                        ok  = false;
  const ocudu_mutate::Schema& sch = mac_schema(ok);
  if (!ok) {
    return LLVMFuzzerMutate(data, size, max_size);  // 스키마 미제공 → 기본 변형(FA 바이너리도 항상 동작)
  }
  ocudu_mutate::Rng rng(static_cast<uint64_t>(seed) * 0x9E3779B97F4A7C15ULL + 1);
  if (static_cast<int>(rng.next() % 100) < fa_ratio_pct()) {
    return ocudu_mutate::mutate(data, size, max_size, sch, rng);  // field-aware
  }
  return LLVMFuzzerMutate(data, size, max_size);                  // generic (blend 시에만 도달)
}
