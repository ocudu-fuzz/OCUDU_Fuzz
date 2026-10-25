// 공통 field-aware mutation 구현 (owner: R2). 계약: docs/contracts/mutation-api.md (v2).
#include "ocudu_mutate/mutate.h"

#include <algorithm>
#include <cstring>
#include <map>
#include <stdexcept>

namespace ocudu_mutate {

// ---------------------------------------------------------------------------
// FieldKind <-> string
// ---------------------------------------------------------------------------
FieldKind kind_from_string(const std::string& s)
{
  if (s == "length") return FieldKind::length;
  if (s == "lcid_enum") return FieldKind::lcid_enum;
  if (s == "reserved") return FieldKind::reserved;
  if (s == "flag") return FieldKind::flag;
  if (s == "payload") return FieldKind::payload;
  if (s == "count") return FieldKind::count;
  if (s == "uint") return FieldKind::uint;
  if (s == "enum_generic" || s == "enum") return FieldKind::enum_generic;
  if (s == "chain") return FieldKind::chain;
  return FieldKind::unknown;
}
const char* kind_to_string(FieldKind k)
{
  switch (k) {
    case FieldKind::length: return "length";
    case FieldKind::lcid_enum: return "lcid_enum";
    case FieldKind::reserved: return "reserved";
    case FieldKind::flag: return "flag";
    case FieldKind::payload: return "payload";
    case FieldKind::count: return "count";
    case FieldKind::uint: return "uint";
    case FieldKind::enum_generic: return "enum_generic";
    case FieldKind::chain: return "chain";
    default: return "unknown";
  }
}

// ---------------------------------------------------------------------------
// MSB-first 비트 접근 (옥텟0 MSB = bit 0)
// ---------------------------------------------------------------------------
uint64_t get_bits(const uint8_t* buf, size_t size, uint32_t bit_off, uint32_t bit_w)
{
  uint64_t v = 0;
  for (uint32_t i = 0; i < bit_w; ++i) {
    uint32_t bit = bit_off + i;
    uint32_t byte = bit / 8;
    uint32_t pos  = 7 - (bit % 8);  // MSB-first
    uint64_t b    = (byte < size) ? ((buf[byte] >> pos) & 1U) : 0U;
    v = (v << 1) | b;
  }
  return v;
}
void set_bits(std::vector<uint8_t>& buf, uint32_t bit_off, uint32_t bit_w, uint64_t val)
{
  size_t need = (bit_off + bit_w + 7) / 8;
  if (buf.size() < need) {
    buf.resize(need, 0);
  }
  for (uint32_t i = 0; i < bit_w; ++i) {
    uint32_t bit  = bit_off + i;
    uint32_t byte = bit / 8;
    uint32_t pos  = 7 - (bit % 8);
    uint64_t b    = (val >> (bit_w - 1 - i)) & 1U;  // MSB-first
    if (b) {
      buf[byte] |= (uint8_t)(1U << pos);
    } else {
      buf[byte] &= (uint8_t) ~(1U << pos);
    }
  }
}

// ---------------------------------------------------------------------------
// 소형 JSON 파서 (스키마 로드 전용, 의존성 없음)
// ---------------------------------------------------------------------------
namespace {

struct JVal {
  enum T { Null, Bool, Num, Str, Arr, Obj } t = Null;
  bool                       b = false;
  double                     n = 0;
  std::string                s;
  std::vector<JVal>          arr;
  std::map<std::string, JVal> obj;
};

struct JParser {
  const std::string& in;
  size_t             i = 0;
  explicit JParser(const std::string& s) : in(s) {}

  void ws()
  {
    while (i < in.size() && (in[i] == ' ' || in[i] == '\t' || in[i] == '\n' || in[i] == '\r')) ++i;
  }
  [[noreturn]] void fail(const char* m) { throw std::runtime_error(std::string("json: ") + m); }

  JVal parse()
  {
    ws();
    JVal v = value();
    return v;
  }
  JVal value()
  {
    ws();
    if (i >= in.size()) fail("eof");
    char c = in[i];
    if (c == '{') return object();
    if (c == '[') return array();
    if (c == '"') { JVal v; v.t = JVal::Str; v.s = str(); return v; }
    if (c == 't' || c == 'f') return boolean();
    if (c == 'n') { i += 4; JVal v; v.t = JVal::Null; return v; }
    return number();
  }
  std::string str()
  {
    if (in[i] != '"') fail("expected string");
    ++i;
    std::string out;
    while (i < in.size() && in[i] != '"') {
      char c = in[i++];
      if (c == '\\' && i < in.size()) {
        char e = in[i++];
        switch (e) {
          case 'n': out += '\n'; break;
          case 't': out += '\t'; break;
          case 'r': out += '\r'; break;
          case '"': out += '"'; break;
          case '\\': out += '\\'; break;
          case '/': out += '/'; break;
          case 'u': {
            // \uXXXX: 그대로 보존(UTF-8 변환 불필요 — 키/값은 ASCII 키만 사용)
            if (i + 4 <= in.size()) { out += "\\u"; out += in.substr(i, 4); i += 4; }
            break;
          }
          default: out += e; break;
        }
      } else {
        out += c;
      }
    }
    if (i >= in.size()) fail("unterminated string");
    ++i;  // closing "
    return out;
  }
  JVal boolean()
  {
    JVal v; v.t = JVal::Bool;
    if (in.compare(i, 4, "true") == 0) { v.b = true; i += 4; }
    else if (in.compare(i, 5, "false") == 0) { v.b = false; i += 5; }
    else fail("bad bool");
    return v;
  }
  JVal number()
  {
    size_t start = i;
    while (i < in.size() && (isdigit((unsigned char)in[i]) || in[i] == '-' || in[i] == '+' ||
                             in[i] == '.' || in[i] == 'e' || in[i] == 'E')) ++i;
    JVal v; v.t = JVal::Num;
    v.n = std::stod(in.substr(start, i - start));
    return v;
  }
  JVal array()
  {
    JVal v; v.t = JVal::Arr;
    ++i;  // [
    ws();
    if (i < in.size() && in[i] == ']') { ++i; return v; }
    while (true) {
      v.arr.push_back(value());
      ws();
      if (i < in.size() && in[i] == ',') { ++i; continue; }
      if (i < in.size() && in[i] == ']') { ++i; break; }
      fail("expected , or ]");
    }
    return v;
  }
  JVal object()
  {
    JVal v; v.t = JVal::Obj;
    ++i;  // {
    ws();
    if (i < in.size() && in[i] == '}') { ++i; return v; }
    while (true) {
      ws();
      std::string key = str();
      ws();
      if (i >= in.size() || in[i] != ':') fail("expected :");
      ++i;
      v.obj[key] = value();
      ws();
      if (i < in.size() && in[i] == ',') { ++i; continue; }
      if (i < in.size() && in[i] == '}') { ++i; break; }
      fail("expected , or }");
    }
    return v;
  }
};

uint32_t as_u32(const JVal& v, uint32_t dflt)
{
  return v.t == JVal::Num ? (uint32_t)v.n : dflt;
}

} // namespace

Schema load_schema_from_json(const std::string& json_text)
{
  Schema sch;
  JParser p(json_text);
  JVal    root = p.parse();
  if (root.t != JVal::Obj) return sch;
  auto sh = root.obj.find("subheader");
  if (sh == root.obj.end() || sh->second.t != JVal::Obj) return sch;
  auto fields = sh->second.obj.find("fields");
  if (fields == sh->second.obj.end() || fields->second.t != JVal::Arr) return sch;
  for (const JVal& f : fields->second.arr) {
    if (f.t != JVal::Obj) continue;
    FieldSpec fs;
    auto get = [&](const char* k) -> const JVal* {
      auto it = f.obj.find(k);
      return it == f.obj.end() ? nullptr : &it->second;
    };
    if (const JVal* v = get("name"); v && v->t == JVal::Str) fs.name = v->s;
    if (const JVal* v = get("bit_offset")) fs.bit_offset = as_u32(*v, 0);
    if (const JVal* v = get("bit_width")) fs.bit_width = as_u32(*v, 0);  // 문자열이면 0 → resolve가 보정
    if (const JVal* v = get("kind"); v && v->t == JVal::Str) fs.kind = kind_from_string(v->s);
    if (const JVal* v = get("priority")) fs.priority = (int)as_u32(*v, 1);
    sch.fields.push_back(fs);
  }
  return sch;
}

// ---------------------------------------------------------------------------
// count_mutation (임시 자체 카운터 — v1.2 H11 확정 시 harness_common R1로 이관)
// ---------------------------------------------------------------------------
namespace {
uint64_t g_total = 0, g_fallback = 0;
}
void     count_mutation(bool fallback) { ++g_total; if (fallback) ++g_fallback; }
uint64_t mutation_total() { return g_total; }
uint64_t mutation_fallback() { return g_fallback; }
void     mutation_reset() { g_total = 0; g_fallback = 0; }

// ---------------------------------------------------------------------------
// 연산자 6개 (+ generic uint)
// ---------------------------------------------------------------------------
namespace {

uint64_t width_max(uint32_t w) { return w >= 64 ? ~0ULL : ((1ULL << w) - 1); }

void op_length_boundary(std::vector<uint8_t>& buf, const ResolvedField& f, Rng& rng)
{
  uint64_t mx = width_max(f.bit_width);
  uint64_t cands[4] = {0, 1, mx ? mx - 1 : 0, mx};
  set_bits(buf, f.bit_offset, f.bit_width, cands[rng.below(4)]);
}
void op_length_mismatch(std::vector<uint8_t>& buf, const ResolvedField& f, Rng& rng)
{
  // 필드 바로 뒤 남은 바이트 수와 어긋나게 L을 설정.
  uint32_t field_end_byte = (f.bit_offset + f.bit_width + 7) / 8;
  uint64_t remaining      = buf.size() > field_end_byte ? buf.size() - field_end_byte : 0;
  uint64_t delta          = 1 + rng.below(3);
  uint64_t v              = (rng.next() & 1) ? remaining + delta : (remaining > delta ? remaining - delta : remaining + delta);
  set_bits(buf, f.bit_offset, f.bit_width, v & width_max(f.bit_width));
}
void op_invalid_enum(std::vector<uint8_t>& buf, const ResolvedField& f, Rng& rng)
{
  // UL-SCH LCID 예약/미정의 = 37~42·47 (#31). width!=6이면 범용 reserved 값으로.
  static const uint64_t lcid_reserved[] = {37, 38, 39, 40, 41, 42, 47};
  if (f.bit_width == 6) {
    set_bits(buf, f.bit_offset, f.bit_width, lcid_reserved[rng.below(7)]);
  } else {
    set_bits(buf, f.bit_offset, f.bit_width, width_max(f.bit_width) ^ rng.below(width_max(f.bit_width) + 1));
  }
}
void op_flag_flip(std::vector<uint8_t>& buf, const ResolvedField& f, Rng& rng)
{
  uint32_t bit = f.bit_offset + (f.bit_width > 1 ? (uint32_t)rng.below(f.bit_width) : 0);
  uint64_t cur = get_bits(buf.data(), buf.size(), bit, 1);
  set_bits(buf, bit, 1, cur ^ 1ULL);
}
void op_uint_boundary(std::vector<uint8_t>& buf, const ResolvedField& f, Rng& rng)
{
  uint64_t mx         = width_max(f.bit_width);
  uint64_t cands[5]   = {0, 1, mx / 2, mx ? mx - 1 : 0, mx};
  set_bits(buf, f.bit_offset, f.bit_width, cands[rng.below(5)]);
}
void op_truncation(std::vector<uint8_t>& buf, Rng& rng)
{
  if (buf.empty()) return;
  size_t keep = rng.below(buf.size());  // [0, size-1]
  buf.resize(keep);
}
void op_count_flood(std::vector<uint8_t>& buf, Rng& rng, size_t max_size)
{
  // subPDU 개수 한도(MAC 4096) 쪽으로: 최소 subheader(0x3D=LCID61 Short BSR 1바이트 고정 CE류) 반복 추가.
  // 실제 캠페인에선 러너 max_len이 상한. 여기선 max_size까지, 과도증식 방지로 +256바이트 캡.
  uint8_t stub = 0x3D;
  size_t  room = max_size > buf.size() ? max_size - buf.size() : 0;
  size_t  add  = std::min<size_t>(room, 1 + rng.below(256));
  buf.insert(buf.end(), add, stub);
}
void op_fallback(std::vector<uint8_t>& buf, Rng& rng)
{
  // LLVMFuzzerMutate 스탠드인(순수 라이브러리라 libFuzzer 심볼 미링크): 바이트 1개 뒤집기/추가.
  if (buf.empty()) { buf.push_back((uint8_t)rng.next()); return; }
  buf[rng.below(buf.size())] ^= (uint8_t)(1U << rng.below(8));
}

enum class Op { LenBoundary, LenMismatch, InvalidEnum, FlagFlip, UintBoundary, Truncation, CountFlood };
struct Cand { int weight; Op op; ResolvedField f; };

} // namespace

size_t mutate(uint8_t* data, size_t size, size_t max_size, const Schema& schema, Rng& rng)
{
  std::vector<uint8_t> buf(data, data + size);

  std::vector<ResolvedField> rf;
  if (schema.resolve) {
    rf = schema.resolve(data, size);
  }

  // 1) resolve된 필드에서 field-aware 연산자 후보 수집
  std::vector<Cand> field_ops;
  for (const ResolvedField& f : rf) {
    switch (f.kind) {
      case FieldKind::length:
        field_ops.push_back({f.priority, Op::LenBoundary, f});
        field_ops.push_back({f.priority, Op::LenMismatch, f});
        break;
      case FieldKind::lcid_enum:
      case FieldKind::enum_generic:
        field_ops.push_back({f.priority, Op::InvalidEnum, f});
        break;
      case FieldKind::reserved:
      case FieldKind::flag:
        field_ops.push_back({f.priority, Op::FlagFlip, f});
        break;
      case FieldKind::uint:
        field_ops.push_back({f.priority, Op::UintBoundary, f});
        break;
      default:
        break;
    }
  }

  if (field_ops.empty()) {
    // 적용 가능한 필드 없음 → fallback (계약: fallback 카운트)
    op_fallback(buf, rng);
    count_mutation(true);
  } else {
    // 구조 연산자(truncation·count_flood)를 보강 후보로 추가
    std::vector<Cand> cands = field_ops;
    if (size > 0) cands.push_back({1, Op::Truncation, {}});
    cands.push_back({1, Op::CountFlood, {}});

    // priority 가중 선택
    long total = 0;
    for (const Cand& c : cands) total += (c.weight > 0 ? c.weight : 1);
    long r = (long)rng.below((uint64_t)total);
    const Cand* pick = &cands.back();
    for (const Cand& c : cands) {
      r -= (c.weight > 0 ? c.weight : 1);
      if (r < 0) { pick = &c; break; }
    }
    switch (pick->op) {
      case Op::LenBoundary: op_length_boundary(buf, pick->f, rng); break;
      case Op::LenMismatch: op_length_mismatch(buf, pick->f, rng); break;
      case Op::InvalidEnum: op_invalid_enum(buf, pick->f, rng); break;
      case Op::FlagFlip: op_flag_flip(buf, pick->f, rng); break;
      case Op::UintBoundary: op_uint_boundary(buf, pick->f, rng); break;
      case Op::Truncation: op_truncation(buf, rng); break;
      case Op::CountFlood: op_count_flood(buf, rng, max_size); break;
    }
    count_mutation(false);
  }

  size_t n = std::min(buf.size(), max_size);
  if (n) std::memcpy(data, buf.data(), n);
  return n;
}

} // namespace ocudu_mutate
