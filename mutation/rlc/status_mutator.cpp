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

field_view view(const uint8_t* data, size_t size, size_t base, field f)
{
  field_view result{};
  if (!data || !f.width || base > size ||
      base > (std::numeric_limits<size_t>::max() - (f.offset + f.width - 1U)) / 8)
    return result;
  result.bit_offset = base * 8 + f.offset;
  result.bit_width = f.width;
  if ((f.offset + f.width + 7U) / 8U > size - base) return result;
  result.present = true;
  const size_t first = result.bit_offset / 8;
  const unsigned prefix = result.bit_offset % 8;
  const unsigned bytes = (prefix + f.width + 7U) / 8U;
  uint64_t packed = 0;
  for (unsigned i = 0; i < bytes; ++i) packed = (packed << 8U) | data[first + i];
  result.value = uint32_t((packed >> (bytes * 8U - prefix - f.width)) &
                          ((uint64_t{1} << f.width) - 1U));
  return result;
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

class mutation_nacks {
  struct entry {
    size_t byte_offset;
    uint32_t sn;
    uint16_t so_start, so_end;
    uint8_t range, flags, present, byte_length;
    bool complete;
  };
  static constexpr size_t inline_capacity = 8;
  std::array<entry, inline_capacity> inline_entries;
  std::vector<entry> overflow;
  size_t count = 0;
  profile selected;

  static field_view expand(size_t base, field layout, uint32_t value, bool present)
  {
    if (!layout.width) return {};
    return {base * 8 + layout.offset, layout.width, present, value};
  }

public:
  explicit mutation_nacks(profile p) : selected(p) {}
  mutation_nacks(const mutation_nacks&) = delete;
  mutation_nacks& operator=(const mutation_nacks&) = delete;

  size_t size() const { return count; }

  void push_back(const nack_view& nack)
  {
    const entry value{
      nack.byte_offset, nack.sn.value, uint16_t(nack.so_start.value), uint16_t(nack.so_end.value),
      uint8_t(nack.range.value), uint8_t(nack.e1.value | (nack.e2.value << 1) | (nack.e3.value << 2)),
      uint8_t(unsigned(nack.sn.present) | (unsigned(nack.e1.present) << 1) |
              (unsigned(nack.e2.present) << 2) | (unsigned(nack.e3.present) << 3) |
              (unsigned(nack.so_start.present) << 4) | (unsigned(nack.so_end.present) << 5) |
              (unsigned(nack.range.present) << 6)),
      uint8_t(nack.byte_length), nack.complete
    };
    if (count < inline_capacity) inline_entries[count] = value;
    else overflow.push_back(value);
    ++count;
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
  field_view dc, cpt, ack_sn, e1, reserved;
  bool header_complete = false, chain_complete = false, trailing_data = false;
  size_t consumed = 0;
  mutation_nacks nacks;
  explicit mutation_pdu(profile p) : nacks(p) {}
};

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

// Candidate order is part of seeded mutation behavior. Enumerating the same
// sequence twice avoids allocating a list without changing selection or RNG use.
// A visitor returns false once it has found the requested candidate.
template <typename Pdu, typename Visitor>
bool candidates(const Pdu& current, size_t size, size_t max_size, profile selected, Visitor&& add)
{
  if (!add(operation::byte_fallback, 0, 0)) return false;
  auto boundaries = [&](operation op, size_t index, field_view f) {
    if (!f.present) return true;
    const uint32_t mx = maximum(f.bit_width);
    const uint32_t values[] = {0, 1, mx - 1, mx, 255, 256, 2};
    const size_t n = f.bit_width == 16 ? 6 : f.bit_width == 8 ? 7 : 4;
    for (size_t j = 0; j < n; ++j) {
      if (values[j] > mx || values[j] == f.value) continue;
      bool duplicate = false;
      for (size_t k = 0; k < j; ++k) duplicate |= values[j] == values[k];
      if (!duplicate && !add(op, index, values[j])) return false;
    }
    return true;
  };
  if (!boundaries(operation::set_ack_sn, 0, current.ack_sn)) return false;
  if (current.e1.present && !add(operation::mismatch_e1, header_index, 1 - current.e1.value)) return false;
  for (size_t i = 0; i < current.nacks.size(); ++i) {
    const auto& n = current.nacks[i];
    if (!boundaries(operation::set_nack_sn, i, n.sn) ||
        !boundaries(operation::set_so_start, i, n.so_start) ||
        !boundaries(operation::set_so_end, i, n.so_end) ||
        !boundaries(operation::set_range, i, n.range)) return false;
    if (n.e1.present && !add(operation::mismatch_e1, i, 1 - n.e1.value)) return false;
    if (n.e2.present && !add(operation::mismatch_e2, i, 1 - n.e2.value)) return false;
    if (n.e3.present && !add(operation::mismatch_e3, i, 1 - n.e3.value)) return false;
  }
  if (size && !add(operation::truncate, 0, 0)) return false;
  if (size > 2 && !add(operation::truncate, 0, 2)) return false;
  if (!size && max_size >= 3 && !add(operation::bootstrap, 0, 0)) return false;
  if (current.header_complete && current.chain_complete && !current.trailing_data) {
    const auto& basic = detail::nacks[slot(selected)][0];
    const bool room = basic.bytes <= max_size - size;
    if ((current.e1.value || room) && !add(operation::transition_e1, header_index, 1 - current.e1.value)) return false;
    for (size_t i = 0; i <= current.nacks.size(); ++i) {
      if (room && !add(operation::insert_nack, i, 0)) return false;
      if (i == current.nacks.size()) break;
      const auto& n = current.nacks[i];
      if (!add(operation::shrink_nacks, i, 0)) return false;
      if ((n.e1.value || room) && !add(operation::transition_e1, i, 1 - n.e1.value)) return false;
      if ((n.e2.value || max_size - size >= 4) && !add(operation::transition_e2, i, 1 - n.e2.value)) return false;
      if ((n.e3.value || max_size - size >= 1) && !add(operation::transition_e3, i, 1 - n.e3.value)) return false;
    }
  }
  return true;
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
  resolve_into(current, data, size, selected);
  struct candidate { operation op; size_t index; uint32_t argument; };
  size_t total = 0;
  candidates(current, size, max_size, selected,
             [&](operation, size_t, uint32_t) { ++total; return true; });
  const size_t selected_index = rng.below(total);
  size_t position = 0;
  candidate chosen{};
  candidates(current, size, max_size, selected,
             [&](operation op, size_t index, uint32_t argument) {
               if (position++ != selected_index) return true;
               chosen = {op, index, argument};
               return false;
             });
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
