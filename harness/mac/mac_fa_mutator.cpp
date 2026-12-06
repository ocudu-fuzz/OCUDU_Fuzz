// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
/// \file
/// Field-aware custom mutator for the MAC UL-SCH FA 바이너리 (owner: R2). FA 바이너리에만 링크.
/// libFuzzer의 LLVMFuzzerCustomMutator를 mutation/common의 mutate()에 연결한다.
///
/// 스키마 경로(#27 3번 (a)): env OCUDU_MUTATE_MAC_SCHEMA(덮어쓰기) → 없으면 빌드 고정 기본값
///   OCUDU_MUTATE_MAC_SCHEMA_DEFAULT(CMake가 repo 루트 기준 절대경로로 정의).
/// 로드 실패 시 **조용한 fallback 금지**: stderr 에러 출력 후 abort(). 성공 시 1회 경로+sha256(앞12) 출력.
///
/// FA 기본 동작 = blend 50%(D25, P11): 호출의 50%는 field-aware, 50%는 libFuzzer 기본 변형. env OCUDU_MUTATE_FA_RATIO(0~100)로 덮어쓰기 (0=passthrough, 100=순수 v1).
/// NB: count_mutation은 현재 mutation/common 자체 카운터. #42(harness_common) 머지 시 ocudu_fuzz::count_mutation으로 일원화(D21).
#include "ocudu_mutate_mac/mac_resolve.h"
#include "ocudu_mutate/mutate.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>

extern "C" size_t LLVMFuzzerMutate(uint8_t* data, size_t size, size_t max_size);

namespace {

// ---- compact SHA-256 (로그 식별용; 러너 로그에서 어느 스키마인지 확인) ----
struct Sha256 {
  uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  static uint32_t ror(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }
  void block(const uint8_t* p)
  {
    static const uint32_t k[64] = {
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    uint32_t w[64];
    for (int i = 0; i < 16; ++i)
      w[i] = (uint32_t(p[i*4])<<24)|(uint32_t(p[i*4+1])<<16)|(uint32_t(p[i*4+2])<<8)|uint32_t(p[i*4+3]);
    for (int i = 16; i < 64; ++i) {
      uint32_t s0 = ror(w[i-15],7)^ror(w[i-15],18)^(w[i-15]>>3);
      uint32_t s1 = ror(w[i-2],17)^ror(w[i-2],19)^(w[i-2]>>10);
      w[i] = w[i-16]+s0+w[i-7]+s1;
    }
    uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
    for (int i=0;i<64;++i){
      uint32_t S1=ror(e,6)^ror(e,11)^ror(e,25); uint32_t ch=(e&f)^(~e&g);
      uint32_t t1=hh+S1+ch+k[i]+w[i];
      uint32_t S0=ror(a,2)^ror(a,13)^ror(a,22); uint32_t mj=(a&b)^(a&c)^(b&c);
      uint32_t t2=S0+mj;
      hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
    }
    h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
  }
  std::string hex(const std::string& data)
  {
    uint64_t bits = (uint64_t)data.size()*8;
    std::string m = data;
    m += (char)0x80;
    while (m.size()%64 != 56) m += (char)0;
    for (int i=7;i>=0;--i) m += (char)((bits>>(i*8))&0xff);
    for (size_t i=0;i<m.size();i+=64) block((const uint8_t*)m.data()+i);
    static const char* hx="0123456789abcdef";
    std::string out;
    for (int i=0;i<8;++i) for (int j=3;j>=0;--j){ uint8_t by=(h[i]>>(j*8))&0xff; out+=hx[by>>4]; out+=hx[by&0xf]; }
    return out;
  }
};
std::string sha256_hex(const std::string& d) { return Sha256{}.hex(d); }

std::string schema_path()
{
  const char* e = std::getenv("OCUDU_MUTATE_MAC_SCHEMA");
  if (e != nullptr && *e != '\0') return e;
#ifdef OCUDU_MUTATE_MAC_SCHEMA_DEFAULT
  return OCUDU_MUTATE_MAC_SCHEMA_DEFAULT;
#else
  return "";
#endif
}

// 스키마 1회 로드. 실패 시 abort(조용한 fallback 금지). 성공 시 경로+sha256(앞12) 1회 출력.
const ocudu_mutate::Schema& mac_schema()
{
  static ocudu_mutate::Schema sch = [] {
    std::string   path = schema_path();
    std::ifstream f(path, std::ios::binary);
    if (path.empty() || !f) {
      std::fprintf(stderr, "[ocudu_mutate] MAC schema load failed: %s\n", path.c_str());
      std::abort();
    }
    std::stringstream ss; ss << f.rdbuf();
    std::string          content = ss.str();
    ocudu_mutate::Schema s       = ocudu_mutate::make_mac_schema(content);
    if (!s.resolve) {
      std::fprintf(stderr, "[ocudu_mutate] MAC schema load failed (parse): %s\n", path.c_str());
      std::abort();
    }
    std::fprintf(stderr, "[ocudu_mutate] MAC schema: %s sha256=%s\n", path.c_str(),
                 sha256_hex(content).substr(0, 12).c_str());
    return s;
  }();
  return sch;
}

// field-aware 적용 비율(%). 기본 50 = blend(P11 결정, 10-28 통제실험).
//   순수 v1(100%)은 libFuzzer 기본 변형 다양성을 잃어 cov가 좁아짐(D18 플래그 3회: cov 226 vs base 241,
//   ft ~500 vs ~1040, 범위 비겹침) → generic 50% 블렌드로 cov 241 복구(ft ~990). 근거: mutation-api.md §P11.
//   나머지 50%는 generic(LLVMFuzzerMutate) 위임. env OCUDU_MUTATE_FA_RATIO로 조정(0=순수 generic, 100=순수 v1).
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
  const ocudu_mutate::Schema& sch = mac_schema();  // 로드 실패면 여기서 abort. 도달 = 로드 성공.
  ocudu_mutate::Rng           rng(static_cast<uint64_t>(seed) * 0x9E3779B97F4A7C15ULL + 1);
  if (static_cast<int>(rng.next() % 100) < fa_ratio_pct()) {
    return ocudu_mutate::mutate(data, size, max_size, sch, rng);  // field-aware (내부에서 count_mutation 집계)
  }
  // blend에서 generic을 고른 호출은 fallback으로 집계(P11 p-의미: fallback_ratio = 비(非)구조 변형 비율).
  ocudu_mutate::count_mutation(true);
  return LLVMFuzzerMutate(data, size, max_size);                  // generic (blend 시에만)
}
