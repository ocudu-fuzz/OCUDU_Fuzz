// MAC UL-SCH field resolve 구현 (owner: R2).
// 체계는 schemas/mac_ulsch_schema.json의 lcid_table·subheader와 OCUDU lcid_ul_sch.h 동작을 반영.
#include "ocudu_mutate_mac/mac_resolve.h"

#include <map>

namespace ocudu_mutate {

namespace {

// has_length_field: 가변길이 — SDU(1..32), LONG_BSR(62), LONG_TRUNC_BSR(60).
bool has_length_field(uint32_t lcid)
{
  return (lcid >= 1 && lcid <= 32) || lcid == 60 || lcid == 62;
}
// 유효하지 않은 LCID(파서가 조기 거부): 33..43, 45..51.
bool invalid_lcid(uint32_t lcid)
{
  return (lcid >= 33 && lcid <= 43) || (lcid >= 45 && lcid <= 51);
}
// 고정길이 CE/CCCH payload 바이트 수(가변·padding 제외). default(미정의 53..56 등) = 0.
size_t fixed_ce_len(uint32_t lcid)
{
  switch (lcid) {
    case 0:  return 8;  // CCCH_SIZE_64
    case 52: return 6;  // CCCH_SIZE_48
    case 44: return 2;  // TIMING_ADVANCE_REPORT
    case 57: return 2;  // SE_PHR
    case 58: return 2;  // CRNTI
    case 59: return 1;  // SHORT_TRUNC_BSR
    case 61: return 1;  // SHORT_BSR
    default: return 0;  // 53..56 등 default case(0바이트)
  }
}

// static 스키마에서 이름으로 kind/priority 조회(없으면 기본값).
struct SpecLookup {
  std::map<std::string, const FieldSpec*> by_name;
  explicit SpecLookup(const Schema& s)
  {
    for (const FieldSpec& f : s.fields) by_name[f.name] = &f;
  }
  ResolvedField make(const std::string& name, uint32_t abs_off, uint32_t width, FieldKind dflt_kind,
                     int dflt_prio) const
  {
    ResolvedField r;
    r.name       = name;
    r.bit_offset = abs_off;
    r.bit_width  = width;
    auto it      = by_name.find(name);
    r.kind       = (it != by_name.end() && it->second->kind != FieldKind::unknown) ? it->second->kind : dflt_kind;
    r.priority   = (it != by_name.end()) ? it->second->priority : dflt_prio;
    return r;
  }
};

} // namespace

std::vector<ResolvedField> mac_resolve(const uint8_t* data, size_t size, const Schema& static_schema)
{
  std::vector<ResolvedField> out;
  SpecLookup                 spec(static_schema);

  size_t   off   = 0;
  unsigned guard = 0;
  while (off < size && guard++ < 4096) {
    uint32_t base = (uint32_t)(off * 8);
    uint8_t  b    = data[off];
    bool     fbit = (b & 0x40U) != 0;
    uint32_t lcid = b & 0x3FU;

    // subheader 비트 필드 위치 확정 (상대 offset 0/1/2 → 절대)
    out.push_back(spec.make("R", base + 0, 1, FieldKind::reserved, 1));
    out.push_back(spec.make("F", base + 1, 1, FieldKind::flag, 2));
    out.push_back(spec.make("LCID", base + 2, 6, FieldKind::lcid_enum, 2));

    if (invalid_lcid(lcid)) {
      break;  // 파서가 거부하는 지점 — 체인 전개 중단(R/F/LCID까지만 노출)
    }

    if (has_length_field(lcid)) {
      uint32_t lwidth = fbit ? 16 : 8;
      size_t   hdr    = 1 + (fbit ? 2 : 1);
      if (off + hdr > size) {
        // L 필드 전부를 담을 바이트가 없음 → L 위치만 표시하고 중단(truncation 후보 지점)
        out.push_back(spec.make("L", (uint32_t)((off + 1) * 8), lwidth, FieldKind::length, 3));
        break;
      }
      out.push_back(spec.make("L", (uint32_t)((off + 1) * 8), lwidth, FieldKind::length, 3));
      uint64_t lval = get_bits(data, size, (uint32_t)((off + 1) * 8), lwidth);
      off += hdr + (size_t)lval;
    } else {
      if (lcid == 63) {
        break;  // PADDING: 잔여 전체 소비
      }
      off += 1 + fixed_ce_len(lcid);
    }
  }
  return out;
}

Schema make_mac_schema(const std::string& json_text)
{
  Schema sch = load_schema_from_json(json_text);
  // MAC resolve 바인딩 (fields를 값으로 캡처 — resolve 시점에 static 스키마로 사용)
  std::vector<FieldSpec> fields = sch.fields;
  sch.resolve = [fields](const uint8_t* d, size_t n) {
    Schema tmp;
    tmp.fields = fields;
    return mac_resolve(d, n, tmp);
  };
  return sch;
}

} // namespace ocudu_mutate
