// SPDX-License-Identifier: BSD-3-Clause
// R3 regression tests for TS 38.322 5.2.2.2.3/4 and the SN ordering rules in 7.1.
// Exercise the real entity through its public RX interface; no test-only state injection.

#include "lib/rlc/rlc_bearer_metrics_collector.h"
#include "lib/rlc/rlc_rx_um_entity.h"
#include "ocudu/pcap/rlc_pcap.h"
#include "ocudu/rlc/rlc_window_seg_pool_factory.h"
#include "ocudu/support/executors/manual_task_worker.h"
#include <gtest/gtest.h>
#include <cstdint>
#include <initializer_list>
#include <memory>
#include <vector>

using namespace ocudu;

namespace {

class collecting_upper final : public rlc_rx_upper_layer_data_notifier
{
public:
  std::vector<std::vector<uint8_t>> delivered;

  void on_new_sdu(byte_buffer_chain sdu) override
  {
    std::vector<uint8_t> bytes;
    for (uint8_t byte : sdu) {
      bytes.push_back(byte);
    }
    delivered.push_back(std::move(bytes));
  }
};

class um_rx_timer_test : public ::testing::Test, public ::testing::WithParamInterface<unsigned>
{
protected:
  static constexpr unsigned timeout_ms = 5;
  static constexpr uint8_t first = 1;
  static constexpr uint8_t last = 2;
  static constexpr uint8_t middle = 3;

  void SetUp() override
  {
    bits = GetParam();
    modulus = 1U << bits;
    ocudulog::fetch_basic_logger("RLC", false).set_level(ocudulog::basic_levels::none);
    // Only a few segments are simultaneously occupied. Preserve the production segment granularity.
    pool = make_rlc_drb_rx_window_seg_pool(16, rlc_drb_rx_window_seg_size);
    metrics = std::make_unique<rlc_bearer_metrics_collector>(
        gnb_du_id_t::min, du_ue_index_t::MIN_DU_UE_INDEX, drb_id_t::drb1, timer_duration{0}, nullptr, worker);
    rlc_rx_um_config cfg{};
    cfg.sn_field_length = bits == 6 ? rlc_um_sn_size::size6bits : rlc_um_sn_size::size12bits;
    cfg.t_reassembly = timeout_ms;
    entity = std::make_unique<rlc_rx_um_entity>(gnb_du_id_t::min,
                                               du_ue_index_t::MIN_DU_UE_INDEX,
                                               drb_id_t::drb1,
                                               cfg,
                                               upper,
                                               *metrics,
                                               pcap,
                                               worker,
                                               timers,
                                               pool->get_pool_of_type<rlc_rx_um_sdu_info>());
  }

  void TearDown() override
  {
    entity->stop();
    entity.reset();
    tick();
    EXPECT_EQ(timers.nof_running_timers(), 0U);
  }

  void receive(uint32_t sn, uint8_t si, uint16_t so, std::initializer_list<uint8_t> payload)
  {
    // Encode the wire bytes independently of the implementation's header writer.
    ASSERT_LT(sn, modulus);
    ASSERT_GE(si, first);
    ASSERT_LE(si, middle);
    std::vector<uint8_t> wire;
    if (bits == 6) {
      wire.push_back(static_cast<uint8_t>((si << 6U) | sn));
    } else {
      wire.push_back(static_cast<uint8_t>((si << 6U) | (sn >> 8U)));
      wire.push_back(static_cast<uint8_t>(sn));
    }
    if (si != first) {
      // A non-first segment has an SO field. These cases use a nonzero offset.
      ASSERT_NE(so, 0U);
      wire.push_back(static_cast<uint8_t>(so >> 8U));
      wire.push_back(static_cast<uint8_t>(so));
    }
    wire.insert(wire.end(), payload.begin(), payload.end());
    auto pdu = byte_buffer::create(span<const uint8_t>{wire.data(), wire.size()});
    ASSERT_TRUE(pdu.has_value());
    entity->handle_pdu(byte_buffer_slice{std::move(pdu.value())});
    worker.run_pending_tasks();
  }

  void tick(unsigned count = 1)
  {
    for (unsigned i = 0; i != count; ++i) {
      timers.tick();
      worker.run_pending_tasks();
    }
  }

  void advance_to(uint32_t sn)
  {
    // Reach the boundary using actual complete segmented SDUs, not private state access.
    for (uint32_t current = 0; current != sn; ++current) {
      receive(current, first, 0, {0x11});
      receive(current, last, 1, {0x22});
      ASSERT_EQ(upper.delivered.size(), 1U) << "warm-up SN=" << current;
      ASSERT_EQ(upper.delivered.back(), (std::vector<uint8_t>{0x11, 0x22}));
      upper.delivered.clear();
    }
    tick();
    ASSERT_EQ(timers.nof_running_timers(), 0U);
  }

  unsigned bits = 0;
  uint32_t modulus = 0;
  timer_manager timers;
  manual_task_worker worker{128};
  null_rlc_pcap pcap;
  collecting_upper upper;
  std::unique_ptr<rlc_drb_rx_window_seg_pool, rlc_pool_deleter> pool;
  std::unique_ptr<rlc_bearer_metrics_collector> metrics;
  std::unique_ptr<rlc_rx_um_entity> entity;
};

TEST_P(um_rx_timer_test, starts_for_missing_prefix_of_first_sn)
{
  // The SN12 encoding is the observation from #65: c0 00 00 01 aa.
  receive(0, middle, 1, {0xaa});
  tick(); // Flush the queued timer command before reading the public backend count.
  EXPECT_EQ(timers.nof_running_timers(), 1U);
  EXPECT_TRUE(upper.delivered.empty());
}

TEST_P(um_rx_timer_test, expired_gap_discards_late_completion)
{
  receive(0, last, 1, {0xbb});
  tick(timeout_ms + 1);
  receive(0, first, 0, {0xaa});
  EXPECT_TRUE(upper.delivered.empty()) << "An expired SDU must not be resurrected by its late first segment";
}

TEST_P(um_rx_timer_test, contiguous_prefix_waits_for_last_segment_without_timer)
{
  receive(0, first, 0, {0xaa});
  receive(0, middle, 1, {0xbb});
  tick(2 * timeout_ms);
  EXPECT_EQ(timers.nof_running_timers(), 0U);
  receive(0, last, 2, {0xcc});
  ASSERT_EQ(upper.delivered.size(), 1U);
  EXPECT_EQ(upper.delivered[0], (std::vector<uint8_t>{0xaa, 0xbb, 0xcc}));
}

TEST_P(um_rx_timer_test, stops_when_only_remaining_sdu_has_no_gap)
{
  // Missing SN0 starts the timer in the original implementation too (highest=2, trigger=2).
  receive(1, first, 0, {0xbb});
  tick();
  ASSERT_EQ(timers.nof_running_timers(), 1U);
  receive(0, first, 0, {0xaa});
  receive(0, last, 1, {0xab});
  ASSERT_EQ(upper.delivered.size(), 1U);
  tick();
  EXPECT_EQ(timers.nof_running_timers(), 0U);
  tick(2 * timeout_ms);
  receive(1, last, 1, {0xbc});
  ASSERT_EQ(upper.delivered.size(), 2U);
  EXPECT_EQ(upper.delivered[1], (std::vector<uint8_t>{0xbb, 0xbc}));
}

TEST_P(um_rx_timer_test, expiry_restarts_for_remaining_sdu_gap)
{
  receive(1, first, 0, {0x11}); // timer trigger=2
  receive(2, last, 1, {0x22}); // highest=3; SN2 has a missing prefix
  tick(timeout_ms + 1);       // first expiry advances reassembly to SN2 and must restart
  EXPECT_EQ(timers.nof_running_timers(), 1U);
  tick(timeout_ms);
  EXPECT_EQ(timers.nof_running_timers(), 0U);
  receive(2, first, 0, {0x21});
  EXPECT_TRUE(upper.delivered.empty()) << "The second expiry must discard SN2's incomplete SDU";
}

TEST_P(um_rx_timer_test, expiry_does_not_restart_for_contiguous_remaining_prefix)
{
  receive(1, first, 0, {0x11}); // timer trigger=2
  receive(2, first, 0, {0x21}); // highest=3, SN2 has no hole before its received tail
  tick(2 * timeout_ms + 1);
  EXPECT_EQ(timers.nof_running_timers(), 0U);
  receive(2, last, 1, {0x22});
  ASSERT_EQ(upper.delivered.size(), 1U);
  EXPECT_EQ(upper.delivered[0], (std::vector<uint8_t>{0x21, 0x22}));
}

TEST_P(um_rx_timer_test, complete_sdu_delivery_stops_timer)
{
  // Missing SN0 starts a timer, then delivery of both SNs empties the reception window.
  receive(1, first, 0, {0x21});
  tick();
  ASSERT_EQ(timers.nof_running_timers(), 1U);
  receive(1, last, 1, {0x22});
  receive(0, first, 0, {0x11});
  receive(0, last, 1, {0x12});
  tick();
  EXPECT_EQ(timers.nof_running_timers(), 0U);
  ASSERT_EQ(upper.delivered.size(), 2U);
  EXPECT_EQ(upper.delivered[0], (std::vector<uint8_t>{0x21, 0x22}));
  EXPECT_EQ(upper.delivered[1], (std::vector<uint8_t>{0x11, 0x12}));
}

TEST_P(um_rx_timer_test, starts_for_gap_when_highest_wraps_to_zero)
{
  advance_to(modulus - 1);
  receive(modulus - 1, middle, 1, {0xaa});
  tick();
  EXPECT_EQ(timers.nof_running_timers(), 1U);
}

TEST_P(um_rx_timer_test, wrapped_trigger_keeps_original_deadline_when_gap_remains)
{
  advance_to(modulus - 1);
  receive(modulus - 1, middle, 2, {0xcc}); // missing offsets 0,1; highest=trigger=0
  tick(2);
  ASSERT_EQ(timers.nof_running_timers(), 1U);
  receive(modulus - 1, middle, 3, {0xdd}); // still a gap; no stop/restart is allowed
  tick(timeout_ms - 2);
  EXPECT_EQ(timers.nof_running_timers(), 0U) << "A wrapped trigger must expire at its original deadline";
  receive(modulus - 1, first, 0, {0xaa, 0xbb});
  receive(modulus - 1, last, 4, {0xee});
  EXPECT_TRUE(upper.delivered.empty());
}

TEST_P(um_rx_timer_test, stops_after_filling_gap_across_sn_wrap)
{
  advance_to(modulus - 1);
  receive(modulus - 1, middle, 1, {0xbb});
  tick();
  ASSERT_EQ(timers.nof_running_timers(), 1U);
  receive(modulus - 1, first, 0, {0xaa}); // contiguous prefix, not yet the last segment
  tick();
  EXPECT_EQ(timers.nof_running_timers(), 0U);
  tick(2 * timeout_ms);
  receive(modulus - 1, last, 2, {0xcc});
  ASSERT_EQ(upper.delivered.size(), 1U);
  EXPECT_EQ(upper.delivered[0], (std::vector<uint8_t>{0xaa, 0xbb, 0xcc}));
}

TEST_P(um_rx_timer_test, expiry_restarts_after_crossing_sn_wrap)
{
  advance_to(modulus - 2);
  receive(modulus - 1, first, 0, {0x11}); // missing max-1; trigger wraps to zero
  tick();
  ASSERT_EQ(timers.nof_running_timers(), 1U);
  receive(0, last, 1, {0x22}); // new highest=1; preserve the old trigger=0
  tick(timeout_ms);           // the original expiry reaches SN0 and restarts for its gap
  EXPECT_EQ(timers.nof_running_timers(), 1U);
  tick(timeout_ms);
  EXPECT_EQ(timers.nof_running_timers(), 0U);
  receive(0, first, 0, {0x21});
  EXPECT_TRUE(upper.delivered.empty());
}

INSTANTIATE_TEST_SUITE_P(SnWidths, um_rx_timer_test, ::testing::Values(6U, 12U));

} // namespace
