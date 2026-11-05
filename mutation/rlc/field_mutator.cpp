#include "field_mutator.h"
#include "rlc_layout_generated.h"
#include "ocudu_mutate/mutate.h"
#include <algorithm>
#include <cstring>

namespace r3_rlc {
namespace {
using detail::field;
using detail::layout;

uint32_t read(const uint8_t* data, field f)
{
  uint32_t value = 0;
  unsigned remaining = f.width;
  unsigned offset = f.offset % 8U;
  data += f.offset / 8U;
  while (remaining) {
    const unsigned bits = std::min(remaining, 8U - offset);
    const unsigned shift = 8U - offset - bits;
    value = (value << bits) | ((*data >> shift) & ((1U << bits) - 1U));
    remaining -= bits;
    offset = 0;
    ++data;
  }
  return value;
}

void write(uint8_t* data, field f, uint32_t value)
{
  unsigned remaining = f.width;
  unsigned offset = f.offset % 8U;
  data += f.offset / 8U;
  while (remaining) {
    const unsigned bits = std::min(remaining, 8U - offset);
    const unsigned shift = 8U - offset - bits;
    const uint8_t mask = uint8_t(((1U << bits) - 1U) << shift);
    remaining -= bits;
    *data = uint8_t((*data & ~mask) | ((value >> remaining << shift) & mask));
    offset = 0;
    ++data;
  }
}

uint32_t maximum(unsigned width) { return width == 32 ? UINT32_MAX : (uint32_t(1) << width) - 1U; }

field_view view(const uint8_t* data, size_t size, field f)
{
  const bool present = f.width != 0 && size >= (f.offset + f.width + 7U) / 8U;
  return {f.offset, f.width, present, present ? read(data, f) : 0};
}

const layout* table(profile selected)
{
  const auto index = static_cast<unsigned>(selected);
  return index < 4 ? detail::layouts[index] : nullptr;
}

resolved_pdu resolve_layout(const uint8_t* data, size_t size, const layout* layouts,
                            operation op = operation::transition_si)
{
  if (!layouts || !data || size == 0 || op == operation::byte_fallback) {
    return {};
  }
  const auto si = view(data, size, layouts[0].si);
  const layout& selected_layout = layouts[si.value];
  // Only SI transitions need both field values. Truncation needs the selected
  // header length, while mismatch_si changes just SI and byte fallback needs no
  // layout at all. Public resolve() still requests the complete field view.
  const auto sn = op == operation::set_sn || op == operation::transition_si
                      ? view(data, size, selected_layout.sn) : field_view{};
  const auto so = op == operation::set_so || op == operation::transition_si
                      ? view(data, size, selected_layout.so) : field_view{};
  return {si, sn, so,
          selected_layout.bytes, size >= selected_layout.bytes};
}

mutation_result apply_resolved(uint8_t* data, size_t size, size_t max_size,
                               const layout* layouts, const resolved_pdu* resolved,
                               operation op, uint32_t argument)
{
  size = std::min(size, max_size);
  mutation_result result{size, false, false, op};
  if (!layouts || max_size == 0 || !data) {
    return result;
  }
  if (op == operation::byte_fallback) {
    result.use_byte_fallback = true;
    return result;
  }
  if (op == operation::truncate) {
    result.size = std::min(size, size_t(argument));
    result.applied = result.size != size;
    return result;
  }
  const auto parsed = resolved ? resolved_pdu{} : resolve_layout(data, size, layouts, op);
  const auto& old = resolved ? *resolved : parsed;
  if (op == operation::set_sn || op == operation::set_so) {
    const auto f = op == operation::set_sn ? old.sn : old.so;
    if (f.present && argument <= maximum(f.bit_width) && argument != f.value) {
      write(data, {unsigned(f.bit_offset), f.bit_width}, argument);
      result.applied = true;
    }
    return result;
  }
  if (argument > 3) {
    return result;
  }
  if (op == operation::mismatch_si) {
    if (old.si.present && argument != old.si.value) {
      write(data, layouts[0].si, argument);
      result.applied = true;
    }
    return result;
  }
  if (op != operation::transition_si || (size != 0 && !old.header_complete)) {
    return result;
  }
  if (size != 0 && argument == old.si.value) {
    return result;
  }
  const layout& dest = layouts[argument];
  const size_t payload_size = size == 0 ? 1 : size - old.header_bytes;
  if (dest.bytes > max_size || payload_size > max_size - dest.bytes) {
    return result;
  }
  uint8_t header[5]{};
  if (size != 0) {
    // Preserve only bits whose reserved role survives the layout transition.
    // Newly reserved bits stay zero; reserved-to-SN bits are initialized below.
    header[0] = data[0] & layouts[old.si.value].reserved_mask & dest.reserved_mask;
  }
  write(header, dest.si, argument);
  if (dest.sn.width) {
    write(header, dest.sn, old.sn.present ? old.sn.value : 0);
  }
  if (dest.so.width) {
    write(header, dest.so, old.so.present ? old.so.value : 1);
  }
  if (dest.dc.width) {
    write(header, dest.dc, size == 0 ? 1 : read(data, layouts[old.si.value].dc));
    write(header, dest.poll, size == 0 ? 0 : read(data, layouts[old.si.value].poll));
  }
  if (size == 0) {
    data[dest.bytes] = 0;
  } else {
    std::memmove(data + dest.bytes, data + old.header_bytes, payload_size);
  }
  std::memcpy(data, header, dest.bytes);
  result.size = dest.bytes + payload_size;
  result.applied = true;
  return result;
}

} // namespace

resolved_pdu resolve(const uint8_t* data, size_t size, profile selected)
{
  return resolve_layout(data, size, table(selected));
}

mutation_result apply(uint8_t* data, size_t size, size_t max_size,
                      profile selected, operation op, uint32_t argument)
{
  return apply_resolved(data, size, max_size, table(selected), nullptr, op, argument);
}

mutation_result mutate(uint8_t* data, size_t size, size_t max_size,
                       profile selected, ocudu_mutate::Rng& rng)
{
  size = std::min(size, max_size);
  const auto choice = rng.below(8);
  operation op = choice < 2 ? operation::set_sn : choice < 4 ? operation::transition_si :
                 choice == 4 ? operation::set_so : choice == 5 ? operation::mismatch_si :
                 choice == 6 ? operation::truncate : operation::byte_fallback;
  const layout* layouts = table(selected);
  const auto current = resolve_layout(data, size, layouts, op);
  uint32_t argument = uint32_t(rng.next());
  if (op == operation::set_sn || op == operation::set_so) {
    const auto f = op == operation::set_sn ? current.sn : current.so;
    if (f.present) {
      const uint32_t max = maximum(f.bit_width);
      const uint32_t sn_boundaries[] = {0, 1, max - 1, max};
      const uint32_t so_boundaries[] = {0, 1, 255, 256, max - 1, max};
      argument = op == operation::set_sn ? sn_boundaries[argument % 4U]
                                         : so_boundaries[argument % 6U];
    }
  } else if (op == operation::transition_si || op == operation::mismatch_si) {
    argument %= 4U;
  } else if (op == operation::truncate) {
    const uint32_t header = uint32_t(current.header_bytes);
    const uint32_t boundaries[] = {0, header ? header - 1 : 0, header, header + 1};
    argument = boundaries[argument % 4U];
  }
  auto result = apply_resolved(data, size, max_size, layouts, &current, op, argument);
  if (!result.applied && max_size && data && layouts) {
    result.use_byte_fallback = true;
  }
  return result;
}

mutation_result mutate(uint8_t* data, size_t size, size_t max_size,
                       profile selected, uint32_t seed)
{
  ocudu_mutate::Rng rng(seed);
  return mutate(data, size, max_size, selected, rng);
}
} // namespace r3_rlc
