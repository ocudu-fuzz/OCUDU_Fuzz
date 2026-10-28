// Compare layer edits with the pinned OCUDU STATUS parser. This checks parser
// behavior, not receive-window, retransmission, or standards conformance.
#include "status_wire_fixtures.h"
#include "status_mutator.h"
#include "lib/rlc/rlc_am_pdu.h"
#include "ocudu_fuzz/harness_common.h"

using namespace r3_status_test;
namespace status = r3_rlc::status;
using op = status::operation;

namespace {
unsigned parser_cases = 0;

status::profile profile(const fixture& f)
{
  return f.sn_bits == 12 ? status::profile::sn12 : status::profile::sn18;
}

ocudu::rlc_am_status_pdu parse(const fixture& f, const bytes& input, bool accepted = true)
{
  auto pdu = ocudu_fuzz::make_byte_buffer(input.data(), input.size());
  STATUS_CHECK(pdu.has_value());
  ocudu::rlc_am_status_pdu result(f.sn_bits == 12 ? ocudu::rlc_am_sn_size::size12bits
                                                : ocudu::rlc_am_sn_size::size18bits);
  STATUS_CHECK(result.unpack(pdu.value()) == accepted);
  ++parser_cases;
  return result;
}

bytes apply(const fixture& f, const bytes& input, op operation, size_t index = 0,
            uint32_t value = 0, size_t count = 1)
{
  bytes buffer(4096, 0xa5);
  std::copy(input.begin(), input.end(), buffer.begin());
  const auto r = status::apply(buffer.data(), input.size(), buffer.size(), profile(f),
                               operation, index, value, count);
  STATUS_CHECK(r.size <= buffer.size() && !r.use_byte_fallback);
  buffer.resize(r.size);
  return buffer;
}

void test_initial_literals_and_prefixes()
{
  for (const auto& f : fixtures) {
    const auto empty = parse(f, f.ack_only);
    STATUS_CHECK(empty.ack_sn == f.ack && empty.get_nacks().empty());
    for (unsigned ext = 0; ext < 4; ++ext) {
      const auto input = wire(f, ext);
      const auto parsed = parse(f, input);
      STATUS_CHECK(parsed.ack_sn == f.ack && parsed.get_nacks().size() == 1);
      const auto& n = parsed.get_nacks()[0];
      STATUS_CHECK(n.nack_sn == f.nack && n.has_so == bool(ext & 2));
      STATUS_CHECK(n.has_nack_range == bool(ext & 1));
      if (n.has_so) STATUS_CHECK(n.so_start == 0x1234 && n.so_end == 0xabcd);
      if (n.has_nack_range) STATUS_CHECK(n.nack_range == 3);
      for (size_t len = 0; len < input.size(); ++len) {
        parse(f, bytes(input.begin(), input.begin() + len), false);
      }
      auto tail = input;
      tail.push_back(0xa5);
      parse(f, tail); // Pinned parser ignores tail after E1=0.
      const auto before = tail;
      const auto r = status::apply(tail.data(), tail.size(), tail.size(), profile(f),
                                   op::shrink_nacks, 0);
      STATUS_CHECK(!r.applied && tail == before);
    }
  }
}

void test_scalar_edits()
{
  for (const auto& f : fixtures) {
    const auto input = wire(f, 3);
    const uint32_t max = (1U << f.sn_bits) - 1;
    for (uint32_t value : {0U, 1U, max - 1, max}) {
      const auto ack = parse(f, apply(f, input, op::set_ack_sn, 0, value));
      STATUS_CHECK(ack.ack_sn == value && ack.get_nacks()[0].nack_sn == f.nack);
      const auto nack = parse(f, apply(f, input, op::set_nack_sn, 0, value));
      STATUS_CHECK(nack.ack_sn == f.ack && nack.get_nacks()[0].nack_sn == value);
    }
    for (uint32_t value : {0U, 1U, 255U, 256U, 65534U, 65535U}) {
      const auto start = parse(f, apply(f, input, op::set_so_start, 0, value));
      STATUS_CHECK(start.get_nacks()[0].has_so && start.get_nacks()[0].so_start == value);
      STATUS_CHECK(start.get_nacks()[0].so_end == 0xabcd);
      const auto end = parse(f, apply(f, input, op::set_so_end, 0, value));
      STATUS_CHECK(end.get_nacks()[0].has_so && end.get_nacks()[0].so_end == value);
      STATUS_CHECK(end.get_nacks()[0].so_start == 0x1234);
    }
    for (uint32_t value : {0U, 1U, 2U, 254U, 255U}) {
      const auto range = parse(f, apply(f, input, op::set_range, 0, value));
      STATUS_CHECK(range.get_nacks()[0].has_nack_range && range.get_nacks()[0].nack_range == value);
    }
  }
}

void test_extensions_and_chain_edits()
{
  for (const auto& f : fixtures) {
    for (unsigned from = 0; from < 4; ++from) {
      for (unsigned to = 0; to < 4; ++to) {
        auto input = chain(f, {variant(f, from), f.second});
        input = apply(f, input, op::transition_e2, 0, to >> 1);
        input = apply(f, input, op::transition_e3, 0, to & 1);
        const auto parsed = parse(f, input);
        STATUS_CHECK(parsed.ack_sn == f.ack && parsed.get_nacks().size() == 2);
        const auto& first = parsed.get_nacks()[0];
        const auto& last = parsed.get_nacks()[1];
        STATUS_CHECK(first.nack_sn == f.nack && first.has_so == bool(to & 2));
        STATUS_CHECK(first.has_nack_range == bool(to & 1));
        if (first.has_so) {
          STATUS_CHECK(first.so_start == (from & 2 ? 0x1234 : 0));
          STATUS_CHECK(first.so_end == (from & 2 ? 0xabcd : 0xffff));
        }
        if (first.has_nack_range) STATUS_CHECK(first.nack_range == (from & 1 ? 3 : 1));
        STATUS_CHECK(last.nack_sn == (f.sn_bits == 12 ? 0x234U : 0x23456U));
        STATUS_CHECK(!last.has_so && !last.has_nack_range);
      }
    }
    const auto input = chain(f, {f.nack11, f.second});
    for (size_t position = 0; position <= 2; ++position) {
      const auto inserted = apply(f, input, op::insert_nack, position, 0);
      const auto parsed = parse(f, inserted);
      STATUS_CHECK(parsed.ack_sn == f.ack && parsed.get_nacks().size() == 3);
      STATUS_CHECK(parsed.get_nacks()[position].nack_sn == 0);
      const auto removed = parse(f, apply(f, inserted, op::shrink_nacks, position));
      STATUS_CHECK(removed.ack_sn == f.ack && removed.get_nacks().size() == 2);
      STATUS_CHECK(removed.get_nacks()[0].nack_sn == f.nack);
    }
    const auto shrink_all = parse(f, apply(f, input, op::shrink_nacks, 0, 0, 2));
    STATUS_CHECK(shrink_all.ack_sn == f.ack && shrink_all.get_nacks().empty());
    const auto e1_clear = parse(f, apply(f, input, op::transition_e1, status::header_index, 0));
    STATUS_CHECK(e1_clear.ack_sn == f.ack && e1_clear.get_nacks().empty());
    const auto append = parse(f, apply(f, input, op::transition_e1, 1, 1));
    STATUS_CHECK(append.ack_sn == f.ack && append.get_nacks().size() == 3);
    const auto first = parse(f, apply(f, f.ack_only, op::transition_e1, status::header_index, 1));
    STATUS_CHECK(first.ack_sn == f.ack && first.get_nacks().size() == 1);
    const auto bootstrapped = parse(f, apply(f, {}, op::bootstrap));
    STATUS_CHECK(bootstrapped.ack_sn == 0 && bootstrapped.get_nacks().empty());
  }
}

void test_rejection_is_not_repaired_and_no_reserve_limit()
{
  for (const auto& f : fixtures) {
    for (uint8_t malformed : {uint8_t(0x80), uint8_t(0x10)}) {
      auto input = wire(f, 0);
      input[0] |= malformed;
      parse(f, input, false);
      parse(f, apply(f, input, op::transition_e2, 0, 1), false);
    }
    for (bool header : {false, true}) {
      auto input = wire(f, 0);
      input[header ? 2 : input.size() - 1] |= 1;
      parse(f, input, false);
      parse(f, apply(f, input, op::transition_e3, 0, 1), false);
    }
    for (op operation : {op::mismatch_e1, op::mismatch_e2, op::mismatch_e3}) {
      parse(f, apply(f, wire(f, 0), operation, 0, 1), false);
    }
    parse(f, apply(f, f.ack_only, op::mismatch_e1, status::header_index, 1), false);
    auto large = f.header;
    for (unsigned index = 0; index < 600; ++index) {
      auto n = f.nack00;
      if (index < 599) n.back() |= f.sn_bits == 12 ? 8 : 32;
      large.insert(large.end(), n.begin(), n.end());
    }
    const auto parsed = parse(f, large);
    STATUS_CHECK(parsed.ack_sn == f.ack && parsed.get_nacks().size() == 600);
    const auto reduced = parse(f, apply(f, large, op::shrink_nacks, 100, 0, 400));
    STATUS_CHECK(reduced.ack_sn == f.ack && reduced.get_nacks().size() == 200);
  }
}
} // namespace

int main()
{
  ocudu_fuzz::silence_loggers({"RLC"});
  test_initial_literals_and_prefixes();
  test_scalar_edits();
  test_extensions_and_chain_edits();
  test_rejection_is_not_repaired_and_no_reserve_limit();
  std::printf("PASS: %u pinned OCUDU STATUS parser checks across SN12/SN18.\n", parser_cases);
}
