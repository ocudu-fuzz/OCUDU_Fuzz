// mutation/common + mutation/mac 단위 테스트 (owner: R2).
// 빌드: 표준 C++17, OCUDU/ libFuzzer 의존 없음. 사용법: ./test_mutate <schemas/mac_ulsch_schema.json>
#include "ocudu_mutate/mutate.h"
#include "ocudu_mutate_mac/mac_resolve.h"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

using namespace ocudu_mutate;

static int g_fail = 0;
#define CHECK(cond, msg)                                                                 \
  do {                                                                                   \
    if (!(cond)) { std::printf("  FAIL: %s\n", msg); ++g_fail; }                         \
    else { std::printf("  ok  : %s\n", msg); }                                           \
  } while (0)

static const FieldSpec* find(const Schema& s, const char* name)
{
  for (const auto& f : s.fields)
    if (f.name == name) return &f;
  return nullptr;
}

static std::vector<ResolvedField> rez(const Schema& s, std::vector<uint8_t> pdu)
{
  return s.resolve(pdu.data(), pdu.size());
}
static bool has_field(const std::vector<ResolvedField>& v, const char* name, uint32_t off, uint32_t w)
{
  for (const auto& r : v)
    if (r.name == name && r.bit_offset == off && r.bit_width == w) return true;
  return false;
}

int main(int argc, char** argv)
{
  std::string path = argc > 1 ? argv[1] : "schemas/mac_ulsch_schema.json";
  std::ifstream f(path);
  if (!f) { std::printf("schema 파일 못 읽음: %s\n", path.c_str()); return 2; }
  std::stringstream ss; ss << f.rdbuf();
  std::string json = ss.str();

  Schema mac = make_mac_schema(json);

  std::printf("[T1] 스키마 로드 (subheader.fields)\n");
  CHECK(mac.fields.size() >= 4, "필드 4개 이상");
  const FieldSpec* R = find(mac, "R"); const FieldSpec* F = find(mac, "F");
  const FieldSpec* L_ = find(mac, "LCID"); const FieldSpec* L = find(mac, "L");
  CHECK(R && R->bit_offset == 0 && R->bit_width == 1 && R->kind == FieldKind::reserved, "R @0 w1 reserved");
  CHECK(F && F->bit_offset == 1 && F->bit_width == 1 && F->kind == FieldKind::flag, "F @1 w1 flag");
  CHECK(L_ && L_->bit_offset == 2 && L_->bit_width == 6 && L_->kind == FieldKind::lcid_enum && L_->priority == 2,
        "LCID @2 w6 lcid_enum prio2");
  CHECK(L && L->bit_offset == 8 && L->bit_width == 8 && L->kind == FieldKind::length && L->priority == 3,
        "L @8 w8 length prio3 (정수화 확인)");

  std::printf("[T2] 비트 헬퍼 MSB-first\n");
  {
    std::vector<uint8_t> b;
    set_bits(b, 2, 6, 62);                     // LCID=62를 바이트0 하위6비트에
    CHECK(b.size() == 1 && (b[0] & 0x3F) == 62, "set LCID=62 → byte&0x3F==62");
    CHECK(get_bits(b.data(), b.size(), 2, 6) == 62, "get 되돌림 62");
    std::vector<uint8_t> c; set_bits(c, 1, 1, 1);  // F 비트
    CHECK(c[0] == 0x40, "F bit → 0x40");
  }

  std::printf("[T3] MAC resolve 구조\n");
  // LONG_BSR(LCID62,F=0) L=2 payload 2바이트: 3E 02 AA BB
  auto r1 = rez(mac, {0x3E, 0x02, 0xAA, 0xBB});
  CHECK(has_field(r1, "R", 0, 1) && has_field(r1, "F", 1, 1) && has_field(r1, "LCID", 2, 6),
        "subheader0 R/F/LCID 위치");
  CHECK(has_field(r1, "L", 8, 8), "LONG_BSR L @8 w8 (F=0→8bit)");
  // SDU LCID1 F=1 (L 16bit): 81 00 03 .. → R=1?,no: 0x81 = 1000 0001 → R=1,F=0,LCID=1? bit0=MSB.
  // F=1 쓰려면 bit1 set: 0x41|lcid. LCID1+F1 = 0x41 → 0100 0001: R=0,F=1,LCID=1. L=16bit.
  auto r2 = rez(mac, {0x41, 0x00, 0x03, 0,0,0});
  CHECK(has_field(r2, "L", 8, 16), "SDU F=1 → L @8 w16");
  // invalid LCID 33 (0x21): R/F/LCID만, L 없음
  auto r3 = rez(mac, {0x21, 0x00});
  CHECK(has_field(r3, "LCID", 2, 6) && !has_field(r3, "L", 8, 8), "invalid LCID33 → L 없음, 전개 중단");
  // CRNTI(58=0x3A) 고정 2바이트: 3A C0 DE, L 없음
  auto r4 = rez(mac, {0x3A, 0xC0, 0xDE});
  CHECK(has_field(r4, "LCID", 2, 6) && !has_field(r4, "L", 8, 8), "CRNTI 고정CE → L 없음");

  std::printf("[T4] mutate 결정론 (동일 seed → 동일 출력)\n");
  {
    auto run = [&](uint64_t seed) {
      std::vector<uint8_t> buf = {0x3E, 0x02, 0xAA, 0xBB};
      buf.resize(64);
      Rng rng(seed);
      size_t n = mutate(buf.data(), 4, 64, mac, rng);
      buf.resize(n);
      return buf;
    };
    CHECK(run(12345) == run(12345), "seed 12345 재현 동일");
    CHECK(run(777) == run(777), "seed 777 재현 동일");
  }

  std::printf("[T5] fallback (resolve 공집합 = 빈 입력)\n");
  {
    mutation_reset();
    std::vector<uint8_t> buf(16, 0);
    Rng rng(1);
    size_t n = mutate(buf.data(), 0, 16, mac, rng);  // size 0
    CHECK(mutation_total() == 1 && mutation_fallback() == 1, "빈 입력 → fallback 1회 카운트");
    CHECK(n >= 1, "fallback이 바이트 생성");
  }

  std::printf("[T6] 연산자 광범위 동작 (seed 0..299)\n");
  {
    mutation_reset();
    bool saw_reserved_lcid = false, saw_truncate = false, saw_grow = false;
    for (uint64_t s = 0; s < 300; ++s) {
      std::vector<uint8_t> buf = {0x3E, 0x02, 0xAA, 0xBB};
      buf.resize(512);
      Rng rng(s);
      size_t n = mutate(buf.data(), 4, 512, mac, rng);
      if (n < 4) saw_truncate = true;
      if (n > 4) saw_grow = true;
      if (n >= 1) {
        uint32_t lcid = (uint32_t)(buf[0] & 0x3F);
        if ((lcid >= 37 && lcid <= 42) || lcid == 47) saw_reserved_lcid = true;
      }
    }
    CHECK(mutation_total() == 300 && mutation_fallback() == 0, "300회 전부 field-aware(비-fallback)");
    CHECK(saw_reserved_lcid, "invalid-enum 발동(LCID 37-42·47 관측)");
    CHECK(saw_truncate, "truncation 발동(크기 감소 관측)");
    CHECK(saw_grow, "count_flood 발동(크기 증가 관측)");
  }

  std::printf(g_fail ? "\n== FAILED (%d) ==\n" : "\n== ALL PASS ==\n", g_fail);
  return g_fail ? 1 : 0;
}
