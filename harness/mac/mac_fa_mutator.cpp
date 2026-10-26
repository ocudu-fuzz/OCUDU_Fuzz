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

// field-aware를 적용할 비율(%). 나머지는 libFuzzer 기본 변형(generic)에 위임 = "보강형".
// 100% 엔진이면 generic 변형 다양성을 잃어 커버리지가 좁아짐(간이실험 10-26 관측) → 기본 50%.
// env OCUDU_MUTATE_FA_RATIO (0~100)로 조정. 0=순수 generic, 100=순수 field-aware.
int fa_ratio_pct()
{
  static int pct = [] {
    const char* e = std::getenv("OCUDU_MUTATE_FA_RATIO");
    if (e == nullptr) return 50;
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
    // 스키마 미제공 → 기본 libFuzzer 변형 (FA 바이너리도 항상 동작)
    return LLVMFuzzerMutate(data, size, max_size);
  }
  // 보강형 블렌드: seed로 결정론적으로 field-aware vs generic 선택.
  ocudu_mutate::Rng rng(static_cast<uint64_t>(seed) * 0x9E3779B97F4A7C15ULL + 1);
  if (static_cast<int>(rng.next() % 100) < fa_ratio_pct()) {
    return ocudu_mutate::mutate(data, size, max_size, sch, rng);  // 구조적(field-aware)
  }
  return LLVMFuzzerMutate(data, size, max_size);                  // 무작위(다양성)
}
