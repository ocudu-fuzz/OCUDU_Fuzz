#include "status_mutator.h"
#include "rlc_status_layout_generated.h"
#include "ocudu_mutate/mutate.h"

#include <algorithm>
#include <array>
#include <cstring>

namespace r3_rlc::status {
namespace {
using detail::field;
bool valid(profile p) { return static_cast<unsigned>(p) < 2; }
unsigned slot(profile p) { return static_cast<unsigned>(p); }
uint32_t maximum(unsigned width) { return (uint32_t{1} << width) - 1; }

enum class field_extent { invalid, incomplete, complete };

field_extent extent(const uint8_t* data, size_t size, size_t base, field f)
{
  if (!data || !f.width || base > size ||
      base > (std::numeric_limits<size_t>::max() - (f.offset + f.width - 1U)) / 8)
    return field_extent::invalid;
  return (f.offset + f.width + 7U) / 8U > size - base ? field_extent::incomplete : field_extent::complete;
}

// Call only after extent() or complete_layout() checked the complete bit range.
// Both the public field views and private compact decoder share this reader.
uint32_t read_bits(const uint8_t* data, size_t base, field f)
{
  const size_t bit_offset = base * 8 + f.offset;
  const size_t first = bit_offset / 8;
  const unsigned prefix = bit_offset % 8;
  const unsigned bytes = (prefix + f.width + 7U) / 8U;
  uint64_t packed = 0;
  for (unsigned i = 0; i < bytes; ++i) packed = (packed << 8U) | data[first + i];
  return uint32_t((packed >> (bytes * 8U - prefix - f.width)) & ((uint64_t{1} << f.width) - 1U));
}

field_view view(const uint8_t* data, size_t size, size_t base, field f)
{
  field_view result{};
  const auto state = extent(data, size, base, f);
  if (state == field_extent::invalid) return result;
  result.bit_offset = base * 8 + f.offset;
  result.bit_width = f.width;
  if (state == field_extent::incomplete) return result;
  result.present = true;
  result.value = read_bits(data, base, f);
  return result;
}

template <typename Value>
bool read_scalar(const uint8_t* data, size_t size, size_t base, field f, Value& value)
{
  value = 0;
  if (extent(data, size, base, f) != field_extent::complete) return false;
  value = static_cast<Value>(read_bits(data, base, f));
  return true;
}

// A complete byte span also proves every contained field's size_t bit offset
// safe. Truncated/overflowing spans use the exact checked per-field path.
bool complete_layout(const uint8_t* data, size_t size, size_t base, size_t bytes)
{
  return data && bytes && base <= size && bytes <= size - base &&
         base <= (std::numeric_limits<size_t>::max() - (bytes * 8 - 1)) / 8;
}

void write(uint8_t* data, size_t bit_offset, unsigned width, uint32_t value)
{
  if (!width) return;
  const size_t first = bit_offset / 8;
  const unsigned prefix = bit_offset % 8;
  const unsigned bytes = (prefix + width + 7U) / 8U;
  const unsigned suffix = bytes * 8U - prefix - width;
  uint64_t packed = 0;
  for (unsigned i = 0; i < bytes; ++i) packed = (packed << 8U) | data[first + i];
  const uint64_t mask = ((uint64_t{1} << width) - 1U) << suffix;
  packed = (packed & ~mask) | ((uint64_t{value} << suffix) & mask);
  for (unsigned i = bytes; i != 0; --i) {
    data[first + i - 1] = uint8_t(packed);
    packed >>= 8U;
  }
}
void write(uint8_t* data, const field_view& f, uint32_t value) { write(data, f.bit_offset, f.bit_width, value); }
void write(uint8_t* data, field f, uint32_t value) { write(data, f.offset, f.width, value); }

template <typename Pdu>
field_view e1_at(const Pdu& pdu, size_t index)
{
  if (index == header_index) return pdu.e1;
  return index < pdu.nacks.size() ? pdu.nacks[index].e1 : field_view{};
}

template <typename Pdu>
size_t insert(uint8_t* data, size_t size, const Pdu& pdu,
              const detail::nack_layout& base, size_t index, uint32_t sn)
{
  const size_t offset = index < pdu.nacks.size() ? pdu.nacks[index].byte_offset : size;
  std::memmove(data + offset + base.bytes, data + offset, size - offset);
  std::memset(data + offset, 0, base.bytes);
  write(data + offset, base.sn, sn);
  write(data + offset, base.e1, index < pdu.nacks.size());
  write(data, index == 0 ? pdu.e1 : pdu.nacks[index - 1].e1, 1);
  return size + base.bytes;
}
template <typename Pdu>
size_t erase(uint8_t* data, size_t size, const Pdu& pdu, size_t index, size_t count)
{
  const size_t first = pdu.nacks[index].byte_offset;
  const auto& last = pdu.nacks[index + count - 1];
  const size_t end = last.byte_offset + last.byte_length;
  std::memmove(data + first, data + end, size - end);
  write(data, index == 0 ? pdu.e1 : pdu.nacks[index - 1].e1, index + count < pdu.nacks.size());
  return size - (end - first);
}
template <typename Pdu>
void resolve_into(Pdu& result, const uint8_t* data, size_t size, profile selected)
{
  if (!valid(selected) || !data) return;
  const auto& header = detail::headers[slot(selected)];
  result.dc = view(data, size, 0, header.dc);
  result.cpt = view(data, size, 0, header.cpt);
  result.ack_sn = view(data, size, 0, header.ack);
  result.e1 = view(data, size, 0, header.e1);
  result.reserved = view(data, size, 0, header.reserved);
  if (size < header.bytes) return;
  result.header_complete = true;
  result.consumed = header.bytes;
  bool more = result.e1.value != 0;
  const auto& basic = detail::nacks[slot(selected)][0];
  while (more) {
    nack_view nack{};
    nack.byte_offset = result.consumed;
    nack.byte_length = basic.bytes;
    nack.sn = view(data, size, nack.byte_offset, basic.sn);
    nack.e1 = view(data, size, nack.byte_offset, basic.e1);
    nack.e2 = view(data, size, nack.byte_offset, basic.e2);
    nack.e3 = view(data, size, nack.byte_offset, basic.e3);
    nack.reserved = view(data, size, nack.byte_offset, basic.reserved);
    if (!nack.e2.present || !nack.e3.present) {
      result.nacks.push_back(nack);
      return;
    }
    const auto& layout = detail::nacks[slot(selected)][nack.e2.value * 2 + nack.e3.value];
    nack.byte_length = layout.bytes;
    nack.so_start = view(data, size, nack.byte_offset, layout.so_start);
    nack.so_end = view(data, size, nack.byte_offset, layout.so_end);
    nack.range = view(data, size, nack.byte_offset, layout.range);
    nack.complete = layout.bytes <= size - nack.byte_offset;
    result.nacks.push_back(nack);
    if (!nack.complete) return;
    result.consumed += layout.bytes; // positive, bounded by remaining input above.
    more = nack.e1.value != 0;
  }
  result.chain_complete = true;
  result.trailing_data = result.consumed != size;
}

// Mutation needs field values/presence and entry offsets, not eight complete
// field_view objects per NACK. Keep common short chains on the stack and spill
// additional entries without imposing a limit on the supported chain length.
constexpr bool compact_layouts_fit()
{
  for (const auto& layouts : detail::nacks) {
    for (const auto& layout : layouts) {
      if (layout.bytes > 255 || layout.sn.width > 32 || layout.so_start.width > 16 ||
          layout.so_end.width > 16 || layout.range.width > 8 ||
          layout.e1.width > 1 || layout.e2.width > 1 || layout.e3.width > 1) return false;
    }
  }
  return true;
}
static_assert(compact_layouts_fit(), "STATUS layout exceeds compact mutation storage");

constexpr bool compact_fields_contained()
{
  for (const auto& layouts : detail::nacks) {
    for (const auto& layout : layouts) {
      if (!layout.bytes || layout.bytes > 255 ||
          layout.e1.width != 1 || layout.e2.width != 1 || layout.e3.width != 1) return false;
      const field fields[] = {layout.sn, layout.e1, layout.e2, layout.e3,
                              layout.so_start, layout.so_end, layout.range};
      for (const auto f : fields) {
        if (f.width && (f.offset >= layout.bytes * 8 || f.width > layout.bytes * 8 - f.offset)) return false;
      }
    }
  }
  return true;
}
static_assert(compact_fields_contained(), "STATUS compact reader requires fields inside their byte layout");

constexpr bool byte_aligned_optional_layouts_fit()
{
  for (const auto& layouts : detail::nacks) {
    for (const auto& layout : layouts) {
      const field segments[] = {layout.so_start, layout.so_end};
      for (const auto f : segments) {
        if (f.width && (f.width != 16 || f.offset % 8 != 0)) return false;
      }
      if (layout.range.width && (layout.range.width != 8 || layout.range.offset % 8 != 0)) return false;
    }
  }
  return true;
}
static_assert(byte_aligned_optional_layouts_fit(), "STATUS optional direct reads require aligned SO16/range8 fields");


constexpr bool packed_prefix_layouts_fit()
{
  for (const auto& header : detail::headers) {
    if (header.bytes != 3 || !header.ack.width || header.ack.width > 24 ||
        header.ack.offset >= 24 || header.ack.width > 24 - header.ack.offset ||
        header.e1.width != 1 || header.e1.offset >= 24) return false;
  }
  for (const auto& layouts : detail::nacks) {
    const auto& basic = layouts[0];
    if (basic.bytes != 2 && basic.bytes != 3) return false;
    const field fields[] = {basic.sn, basic.e1, basic.e2, basic.e3};
    for (const auto f : fields) {
      if (!f.width || f.offset >= basic.bytes * 8 || f.width > basic.bytes * 8 - f.offset) return false;
    }
  }
  return true;
}
static_assert(packed_prefix_layouts_fit(), "STATUS packed prefix requires 2/3-byte NACKs and a 3-byte header");

// Call only after the complete prefix is known to be in bounds. All complete
// basic fields are extracted from these same bytes without separate read loops.
uint32_t read_packed_prefix(const uint8_t* data, size_t bytes)
{
  uint32_t packed = (uint32_t(data[0]) << 8U) | data[1];
  if (bytes == 3) packed = (packed << 8U) | data[2];
  return packed;
}

uint32_t packed_field(uint32_t packed, size_t bytes, field f)
{
  return (packed >> (bytes * 8 - f.offset - f.width)) & maximum(f.width);
}


struct mutation_nack_step {
  size_t bytes;
  bool complete, more;
};


// The fast boundary lists below must fail at compile time if a future generated
// layout introduces a width whose unique value order has not been handled.
constexpr bool boundary_layouts_fit()
{
  for (const auto& header : detail::headers) {
    if (header.ack.width != 12 && header.ack.width != 18) return false;
  }
  for (const auto& layouts : detail::nacks) {
    for (const auto& layout : layouts) {
      if ((layout.sn.width != 12 && layout.sn.width != 18) ||
          (layout.so_start.width != 0 && layout.so_start.width != 16) ||
          (layout.so_end.width != 0 && layout.so_end.width != 16) ||
          (layout.range.width != 0 && layout.range.width != 8)) return false;
    }
  }
  return true;
}
static_assert(boundary_layouts_fit(), "STATUS field width needs a boundary-list update");


// Count the same unique lists used by candidates(), excluding the current value.
size_t boundary_count(unsigned width, uint32_t value)
{
  const uint32_t mx = maximum(width);
  // Unsigned distances identify exactly the same adjacent value pairs, even
  // for values outside the field width; wraparound adds no extra members.
  bool current_is_boundary = value <= (width == 8 ? 2U : 1U) || uint32_t(value - (mx - 1U)) <= 1U;
  if (width == 16) current_is_boundary |= uint32_t(value - 255U) <= 1U;
  return (width == 16 ? size_t{6} : width == 8 ? size_t{5} : size_t{4}) - size_t(current_is_boundary);
}

// Selection preserves the visitor order, but skips complete candidate blocks.
// Only the selected field needs to materialize its boundary values.
struct candidate { operation op = operation::byte_fallback; size_t index = 0; uint32_t argument = 0; };
struct selection_cursor {
  size_t ordinal;
  candidate chosen{};

  bool skip(size_t count)
  {
    if (ordinal < count) return false;
    ordinal -= count;
    return true;
  }
  bool take(operation op, size_t index, uint32_t argument)
  {
    if (skip(1)) return false;
    chosen = {op, index, argument};
    return true;
  }
  bool boundaries(operation op, size_t index, unsigned width, uint32_t current, bool present)
  {
    if (!present || skip(boundary_count(width, current))) return false;
    const uint32_t mx = maximum(width);
    const uint32_t values[] = {0, 1, mx - 1, mx, 255, 256};
    const size_t count = width == 16 ? 6 : 4;
    for (size_t i = 0; i < count; ++i) {
      if (values[i] != current && take(op, index, values[i])) return true;
    }
    return width == 8 && current != 2 && take(op, index, 2);
  }
};

class mutation_nacks {
  struct entry {
    size_t byte_offset;
    uint32_t sn;
    uint16_t so_start, so_end;
    uint8_t range, flags, present, byte_length;
    bool complete;
    uint8_t field_candidates;
  };
  // The extra byte uses existing tail padding: 24 bytes on 64-bit hosts,
  // 20 bytes on 32-bit hosts, just like the uncached compact representation.
  static_assert(sizeof(entry) == sizeof(size_t) + 16,
                "STATUS field candidate cache must fit compact entry padding");
  static constexpr size_t max_field_candidates = 4 + 6 + 6 + 5 + 3;
  static_assert(max_field_candidates <= std::numeric_limits<uint8_t>::max(),
                "STATUS field candidate count exceeds its compact cache");
  static constexpr size_t inline_capacity = 8;
  std::array<entry, inline_capacity> inline_entries;
  std::vector<entry> overflow;
  size_t count = 0;
  size_t field_candidates_total = 0;
  size_t e1_count = 0, e2_count = 0, e3_count = 0;
  profile selected;

  void append(entry& value)
  {
    // This immutable per-input entry is counted once during decoding. Cache
    // only cardinalities; operation order and RNG consumption stay unchanged.
    value.field_candidates = uint8_t(field_candidate_count(value));
    if (count < inline_capacity) inline_entries[count] = value;
    else overflow.push_back(value);
    field_candidates_total += value.field_candidates;
    e1_count += value.flags & 1U;
    e2_count += (value.flags >> 1) & 1U;
    e3_count += (value.flags >> 2) & 1U;
    ++count;
  }

  static field_view expand(size_t base, field layout, uint32_t value, bool present)
  {
    if (!layout.width) return {};
    return {base * 8 + layout.offset, layout.width, present, value};
  }

  size_t field_candidate_count(const entry& value) const
  {
    const unsigned sn_width = detail::nacks[slot(selected)][0].sn.width;
    size_t total = 0;
    if (value.present & 1U) total += boundary_count(sn_width, value.sn);
    if (value.present & 16U) total += boundary_count(16, value.so_start);
    if (value.present & 32U) total += boundary_count(16, value.so_end);
    if (value.present & 64U) total += boundary_count(8, value.range);
    return total + size_t(bool(value.present & 2U)) + size_t(bool(value.present & 4U)) +
           size_t(bool(value.present & 8U));
  }

public:
  explicit mutation_nacks(profile p) : selected(p) {}
  mutation_nacks(const mutation_nacks&) = delete;
  mutation_nacks& operator=(const mutation_nacks&) = delete;

  size_t size() const { return count; }

  // Append already accumulated the field counts and each true E flag.
  // Structural candidates are one insertion per boundary when room allows,
  // one shrink per entry, then E1/E2/E3 transitions allowed by room or flag.
  size_t candidate_count(bool structural, bool room, bool so_room, bool range_room) const
  {
    if (!structural) return field_candidates_total;
    return field_candidates_total + (room ? count + 1 : 0) + count +
           (room ? count : e1_count) + (so_room ? count : e2_count) +
           (range_room ? count : e3_count);
  }

  bool select_fields(selection_cursor& cursor) const
  {
    if (cursor.skip(field_candidates_total)) return false;
    const unsigned sn_width = detail::nacks[slot(selected)][0].sn.width;
    for (size_t i = 0; i < count; ++i) {
      const auto& value = i < inline_capacity ? inline_entries[i] : overflow[i - inline_capacity];
      if (cursor.skip(value.field_candidates)) continue;
      if (cursor.boundaries(operation::set_nack_sn, i, sn_width, value.sn, value.present & 1U) ||
          cursor.boundaries(operation::set_so_start, i, 16, value.so_start, value.present & 16U) ||
          cursor.boundaries(operation::set_so_end, i, 16, value.so_end, value.present & 32U) ||
          cursor.boundaries(operation::set_range, i, 8, value.range, value.present & 64U)) return true;
      if ((value.present & 2U) && cursor.take(operation::mismatch_e1, i, 1 - (value.flags & 1U))) return true;
      if ((value.present & 4U) && cursor.take(operation::mismatch_e2, i, 1 - ((value.flags >> 1) & 1U))) return true;
      if ((value.present & 8U) && cursor.take(operation::mismatch_e3, i, 1 - ((value.flags >> 2) & 1U))) return true;
    }
    return false;
  }

  bool select_structural(selection_cursor& cursor, bool room, bool so_room, bool range_room) const
  {
    // With room for every extension, each entry has the same five choices,
    // followed by one final insertion. Select directly in the original order.
    if (room && so_room && range_room) {
      const size_t index = cursor.ordinal / 5;
      if (index < count) {
        const unsigned choice = unsigned(cursor.ordinal % 5);
        constexpr operation operations[] = {operation::insert_nack, operation::shrink_nacks,
                                             operation::transition_e1, operation::transition_e2,
                                             operation::transition_e3};
        uint32_t argument = 0;
        if (choice >= 2) {
          const auto& value = index < inline_capacity ? inline_entries[index] : overflow[index - inline_capacity];
          argument = 1 - ((value.flags >> (choice - 2)) & 1U);
        }
        cursor.chosen = {operations[choice], index, argument};
        cursor.ordinal = 0;
        return true;
      }
      // index >= count proves 5 * count <= ordinal, so this cannot overflow.
      cursor.ordinal -= 5 * count;
      return cursor.take(operation::insert_nack, count, 0);
    }
    for (size_t i = 0; i < count; ++i) {
      const auto& value = i < inline_capacity ? inline_entries[i] : overflow[i - inline_capacity];
      const bool e1 = (value.flags & 1U) != 0;
      const bool e2 = (value.flags & 2U) != 0;
      const bool e3 = (value.flags & 4U) != 0;
      const size_t block = size_t(room) + 1 + size_t(e1 || room) +
                           size_t(e2 || so_room) + size_t(e3 || range_room);
      if (cursor.skip(block)) continue;
      if (room && cursor.take(operation::insert_nack, i, 0)) return true;
      if (cursor.take(operation::shrink_nacks, i, 0)) return true;
      if ((e1 || room) && cursor.take(operation::transition_e1, i, 1 - unsigned(e1))) return true;
      if ((e2 || so_room) && cursor.take(operation::transition_e2, i, 1 - unsigned(e2))) return true;
      if ((e3 || range_room) && cursor.take(operation::transition_e3, i, 1 - unsigned(e3))) return true;
    }
    // The final insertion boundary follows the last entry's transitions.
    return room && cursor.take(operation::insert_nack, count, 0);
  }

  mutation_nack_step read_and_push(const uint8_t* data, size_t size, size_t offset)
  {
    const auto& basic = detail::nacks[slot(selected)][0];
    entry value{};
    value.byte_offset = offset;
    value.byte_length = uint8_t(basic.bytes);
    uint8_t e1 = 0, e2 = 0, e3 = 0;
    if (complete_layout(data, size, offset, basic.bytes)) {
      const uint32_t packed = read_packed_prefix(data + offset, basic.bytes);
      value.sn = packed_field(packed, basic.bytes, basic.sn);
      e1 = uint8_t(packed_field(packed, basic.bytes, basic.e1));
      e2 = uint8_t(packed_field(packed, basic.bytes, basic.e2));
      e3 = uint8_t(packed_field(packed, basic.bytes, basic.e3));
      value.present = 15U;
    } else {
      value.present = uint8_t(unsigned(read_scalar(data, size, offset, basic.sn, value.sn)) |
                             (unsigned(read_scalar(data, size, offset, basic.e1, e1)) << 1) |
                             (unsigned(read_scalar(data, size, offset, basic.e2, e2)) << 2) |
                             (unsigned(read_scalar(data, size, offset, basic.e3, e3)) << 3));
    }
    value.flags = uint8_t(e1 | (e2 << 1) | (e3 << 2));
    if ((value.present & 12U) != 12U) {
      append(value);
      return {basic.bytes, false, e1 != 0};
    }
    const auto& layout = detail::nacks[slot(selected)][e2 * 2 + e3];
    value.byte_length = uint8_t(layout.bytes);
    if (complete_layout(data, size, offset, layout.bytes)) {
      if (layout.so_start.width) {
        const size_t first = offset + layout.so_start.offset / 8U;
        value.so_start = uint16_t((uint16_t(data[first]) << 8U) | data[first + 1]);
        value.present |= 16U;
      }
      if (layout.so_end.width) {
        const size_t first = offset + layout.so_end.offset / 8U;
        value.so_end = uint16_t((uint16_t(data[first]) << 8U) | data[first + 1]);
        value.present |= 32U;
      }
      if (layout.range.width) {
        value.range = data[offset + layout.range.offset / 8U];
        value.present |= 64U;
      }
    } else {
      value.present |= uint8_t((unsigned(read_scalar(data, size, offset, layout.so_start, value.so_start)) << 4) |
                              (unsigned(read_scalar(data, size, offset, layout.so_end, value.so_end)) << 5) |
                              (unsigned(read_scalar(data, size, offset, layout.range, value.range)) << 6));
    }
    // E2/E3 presence already proves offset <= size, even on the slow path.
    value.complete = layout.bytes <= size - offset;
    append(value);
    return {layout.bytes, value.complete, e1 != 0};
  }

  nack_view operator[](size_t index) const
  {
    const auto& value = index < inline_capacity ? inline_entries[index] : overflow[index - inline_capacity];
    const auto& layout = detail::nacks[slot(selected)][((value.flags >> 1) & 1U) * 2 + ((value.flags >> 2) & 1U)];
    nack_view result{};
    result.byte_offset = value.byte_offset;
    result.byte_length = value.byte_length;
    result.sn = expand(value.byte_offset, layout.sn, value.sn, value.present & 1U);
    result.e1 = expand(value.byte_offset, layout.e1, value.flags & 1U, value.present & 2U);
    result.e2 = expand(value.byte_offset, layout.e2, (value.flags >> 1) & 1U, value.present & 4U);
    result.e3 = expand(value.byte_offset, layout.e3, (value.flags >> 2) & 1U, value.present & 8U);
    result.so_start = expand(value.byte_offset, layout.so_start, value.so_start, value.present & 16U);
    result.so_end = expand(value.byte_offset, layout.so_end, value.so_end, value.present & 32U);
    result.range = expand(value.byte_offset, layout.range, value.range, value.present & 64U);
    result.complete = value.complete;
    return result;
  }
};

struct mutation_pdu {
  field_view ack_sn, e1;
  bool header_complete = false, chain_complete = false, trailing_data = false;
  size_t consumed = 0;
  mutation_nacks nacks;
  explicit mutation_pdu(profile p) : nacks(p) {}
};

// The mutation path keeps only fields used by candidate selection/application.
// Public resolve_into() still returns DC/CPT/reserved and complete field views.
void resolve_mutation(mutation_pdu& result, const uint8_t* data, size_t size, profile selected)
{
  if (!valid(selected) || !data) return;
  const auto& header = detail::headers[slot(selected)];
  if (size >= header.bytes) {
    const uint32_t packed = read_packed_prefix(data, header.bytes);
    result.ack_sn = {header.ack.offset, header.ack.width, true, packed_field(packed, header.bytes, header.ack)};
    result.e1 = {header.e1.offset, header.e1.width, true, packed_field(packed, header.bytes, header.e1)};
  } else {
    result.ack_sn = view(data, size, 0, header.ack);
    result.e1 = view(data, size, 0, header.e1);
    return;
  }
  result.header_complete = true;
  result.consumed = header.bytes;
  bool more = result.e1.value != 0;
  while (more) {
    const auto next = result.nacks.read_and_push(data, size, result.consumed);
    if (!next.complete) return;
    result.consumed += next.bytes; // positive, bounded by remaining input above.
    more = next.more;
  }
  result.chain_complete = true;
  result.trailing_data = result.consumed != size;
}

size_t count_candidates(const mutation_pdu& current, size_t size, size_t max_size, profile selected)
{
  size_t total = 1; // byte_fallback
  if (current.ack_sn.present) total += boundary_count(current.ack_sn.bit_width, current.ack_sn.value);
  total += size_t(current.e1.present);
  total += size_t(size != 0) + size_t(size > 2) + size_t(size == 0 && max_size >= 3);
  const bool structural = current.header_complete && current.chain_complete && !current.trailing_data;
  const size_t remaining = max_size - size; // mutate() already rejected size > max_size.
  const bool room = detail::nacks[slot(selected)][0].bytes <= remaining;
  if (structural && (current.e1.value || room)) ++total; // header transition_e1
  return total + current.nacks.candidate_count(structural, room, remaining >= 4, remaining >= 1);
}

template <typename Pdu>
mutation_result apply_resolved(uint8_t* data, size_t size, size_t max_size, profile selected,
                               operation op, size_t index, uint32_t argument, size_t count,
                               const Pdu& current)
{
  mutation_result result{std::min(size, max_size), false, false, op};
  if (size > max_size || !max_size || !data || !valid(selected)) return result;
  if (op == operation::byte_fallback) { result.use_byte_fallback = true; return result; }
  if (op == operation::bootstrap) {
    if (size == 0 && max_size >= 3) { std::memset(data, 0, 3); result.size = 3; result.applied = true; }
    return result;
  }
  if (op == operation::truncate) {
    if (argument < size) { result.size = argument; result.applied = true; }
    return result;
  }
  const auto entry = index < current.nacks.size() ? current.nacks[index] : nack_view{};
  const nack_view* nack = index < current.nacks.size() ? &entry : nullptr;
  field_view target{};
  switch (op) {
    case operation::set_ack_sn: target = current.ack_sn; break;
    case operation::set_nack_sn: if (nack) target = nack->sn; break;
    case operation::set_so_start: if (nack) target = nack->so_start; break;
    case operation::set_so_end: if (nack) target = nack->so_end; break;
    case operation::set_range: if (nack) target = nack->range; break;
    case operation::mismatch_e1: target = e1_at(current, index); break;
    case operation::mismatch_e2: if (nack) target = nack->e2; break;
    case operation::mismatch_e3: if (nack) target = nack->e3; break;
    default: break;
  }
  if (target.present) {
    if (argument <= maximum(target.bit_width) && argument != target.value) {
      write(data, target, argument);
      result.applied = true;
    }
    return result;
  }
  if (!current.header_complete || !current.chain_complete || current.trailing_data) return result;
  const auto& base = detail::nacks[slot(selected)][0];
  if (op == operation::insert_nack) {
    if (index <= current.nacks.size() && argument <= maximum(base.sn.width) && base.bytes <= max_size - size) {
      result.size = insert(data, size, current, base, index, argument);
      result.applied = true;
    }
  } else if (op == operation::shrink_nacks) {
    if (index < current.nacks.size() && count && count <= current.nacks.size() - index) {
      result.size = erase(data, size, current, index, count);
      result.applied = true;
    }
  } else if (op == operation::transition_e1) {
    const auto e1 = e1_at(current, index);
    if (!e1.present || argument > 1 || argument == e1.value) return result;
    const size_t following = index == header_index ? 0 : index + 1;
    if (argument == 1 && base.bytes <= max_size - size) {
      result.size = insert(data, size, current, base, following, 0);
      result.applied = true;
    } else if (argument == 0 && following < current.nacks.size()) {
      result.size = erase(data, size, current, following, current.nacks.size() - following);
      result.applied = true;
    }
  } else if ((op == operation::transition_e2 || op == operation::transition_e3) && nack) {
    const auto flag = op == operation::transition_e2 ? nack->e2 : nack->e3;
    if (argument > 1 || argument == flag.value) return result;
    const unsigned e2 = op == operation::transition_e2 ? argument : nack->e2.value;
    const unsigned e3 = op == operation::transition_e3 ? argument : nack->e3.value;
    const auto& dest = detail::nacks[slot(selected)][e2 * 2 + e3];
    if (dest.bytes > nack->byte_length && dest.bytes - nack->byte_length > max_size - size) return result;
    std::array<uint8_t, 8> replacement{};
    std::memcpy(replacement.data(), data + nack->byte_offset, base.bytes);
    write(replacement.data(), dest.e2, e2);
    write(replacement.data(), dest.e3, e3);
    if (e2) {
      write(replacement.data(), dest.so_start, nack->so_start.present ? nack->so_start.value : 0);
      write(replacement.data(), dest.so_end, nack->so_end.present ? nack->so_end.value : 65535);
    }
    if (e3) write(replacement.data(), dest.range, nack->range.present ? nack->range.value : 1);
    const size_t old_end = nack->byte_offset + nack->byte_length;
    std::memmove(data + nack->byte_offset + dest.bytes, data + old_end, size - old_end);
    std::memcpy(data + nack->byte_offset, replacement.data(), dest.bytes);
    result.size = size - nack->byte_length + dest.bytes;
    result.applied = true;
  }
  return result;
}

// Keep header, NACK-field, truncation/bootstrap and structural groups in exactly
// the original enumeration order; skipping a block consumes no random numbers.
candidate select_candidate(const mutation_pdu& current, size_t size, size_t max_size,
                           profile selected, size_t ordinal)
{
  selection_cursor cursor{ordinal};
  if (cursor.take(operation::byte_fallback, 0, 0) ||
      cursor.boundaries(operation::set_ack_sn, 0, current.ack_sn.bit_width,
                        current.ack_sn.value, current.ack_sn.present) ||
      (current.e1.present && cursor.take(operation::mismatch_e1, header_index, 1 - current.e1.value)) ||
      current.nacks.select_fields(cursor)) return cursor.chosen;
  if ((size && cursor.take(operation::truncate, 0, 0)) ||
      (size > 2 && cursor.take(operation::truncate, 0, 2)) ||
      (!size && max_size >= 3 && cursor.take(operation::bootstrap, 0, 0))) return cursor.chosen;
  if (current.header_complete && current.chain_complete && !current.trailing_data) {
    const size_t remaining = max_size - size;
    const bool room = detail::nacks[slot(selected)][0].bytes <= remaining;
    if (((current.e1.value || room) &&
         cursor.take(operation::transition_e1, header_index, 1 - current.e1.value)) ||
        current.nacks.select_structural(cursor, room, remaining >= 4, remaining >= 1)) return cursor.chosen;
  }
  return cursor.chosen; // Every ordinal below count_candidates() selects above.
}
} // namespace

resolved_pdu resolve(const uint8_t* data, size_t size, profile selected)
{
  resolved_pdu result{};
  resolve_into(result, data, size, selected);
  return result;
}

mutation_result apply(uint8_t* data, size_t size, size_t max_size, profile selected,
                      operation op, size_t index, uint32_t argument, size_t count)
{
  if (size > max_size || !max_size || !data || !valid(selected) ||
      op == operation::byte_fallback || op == operation::bootstrap || op == operation::truncate)
    return apply_resolved(data, size, max_size, selected, op, index, argument, count, resolved_pdu{});
  const auto current = resolve(data, size, selected);
  return apply_resolved(data, size, max_size, selected, op, index, argument, count, current);
}

mutation_result mutate(uint8_t* data, size_t size, size_t max_size, profile selected, ocudu_mutate::Rng& rng)
{
  if (size > max_size || !max_size || !data || !valid(selected))
    return {std::min(size, max_size), false, false, operation::byte_fallback};
  mutation_pdu current(selected);
  resolve_mutation(current, data, size, selected);
  const size_t total = count_candidates(current, size, max_size, selected);
  const size_t selected_index = rng.below(total);
  candidate chosen = select_candidate(current, size, max_size, selected, selected_index);
  size_t count = 1;
  if (chosen.op == operation::insert_nack) {
    const uint32_t mx = maximum(detail::nacks[slot(selected)][0].sn.width);
    const uint32_t values[] = {0, 1, mx - 1, mx};
    chosen.argument = values[rng.below(4)];
  } else if (chosen.op == operation::shrink_nacks) {
    count = 1 + rng.below(current.nacks.size() - chosen.index);
  }
  auto result = apply_resolved(data, size, max_size, selected, chosen.op, chosen.index, chosen.argument, count, current);
  if (!result.applied) result.use_byte_fallback = true;
  return result;
}

mutation_result mutate(uint8_t* data, size_t size, size_t max_size, profile selected, uint32_t seed)
{
  ocudu_mutate::Rng rng(seed);
  return mutate(data, size, max_size, selected, rng);
}
} // namespace r3_rlc::status
