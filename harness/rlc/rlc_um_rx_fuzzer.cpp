// going-deeper (b) RLC UM RX 엔티티 하니스 (작성 R1, harness/rlc 주인 R3 리뷰 대상).
//
// 입력 1개 = RLC UM data PDU 1개의 raw bytes (계약 H2). 파서 함수만 부르는 rlc_um_data_fuzzer.cpp 와 달리
// 실제 수신 진입 함수 rlc_rx_um_entity::handle_pdu (lib/rlc/rlc_rx_um_entity.cpp:40) 를 부른다.
// 그래서 헤더 파싱 뒤의 세그먼트 저장·재조립·윈도우 갱신·t-Reassembly 만료 처리까지 실행된다.
//
// 객체 수명 (계약 H4, harness/rlc/README.md "RX 엔티티 하니스" 절):
//   - 입력마다 새로 만듦: RX 엔티티(프로토콜 상태), 가짜 상위 계층, metrics collector
//   - 프로세스에서 공유:  윈도우 세그먼트 풀, timer_manager, manual_task_worker, null pcap
//     공유 객체는 프로토콜 상태를 갖지 않는다. ⑦⑧ 정리 뒤 다음 입력의 RLC 동작에 영향을 주는 것은 남지 않는다(timer_manager 내부 큐·deque 상태는 남아 coverage에 보인다: README 측정).
//     (타이머 id 순서·timer_manager 내부 시각처럼 바뀌는 값은 있지만, 비교가 상대값이라 RLC 동작에는 쓰이지 않는다.)
//
// 아래 주석의 행 번호는 OCUDU ef6f83ce 기준이다 (third_party/ocudu/ 접두 생략).

#include "fuzz_support.h"
#include "lib/rlc/rlc_bearer_metrics_collector.h"
#include "lib/rlc/rlc_rx_um_entity.h"
#include "lib/rlc/rlc_um_pdu.h"
#include "ocudu/pcap/rlc_pcap.h"
#include "ocudu/rlc/rlc_window_seg_pool_factory.h"
#include "ocudu/support/executors/manual_task_worker.h"
#include "ocudu/support/timers.h"
#include <memory>

using namespace ocudu;

// sn12 전용 (gNB 기본 DRB UM). 아래 주석의 SN 범위도 sn12 기준이다.
#if R3_RLC_SN_BITS != 12
#error "UM RX target is registered for R3_RLC_SN_BITS=12 only"
#endif
static constexpr auto sn_size = rlc_um_sn_size::size12bits;

namespace {

/// t-Reassembly 길이(ms). gNB 기본 5QI=1 DRB UM 설정값과 같다
/// (include/ocudu/du/du_high/du_qos_config_helpers.h:66-69: sn12, t_reassembly=50. 다른 5QI는 5~100 ms).
/// 0 이하이면 엔티티가 만료 콜백을 설정하지 않으므로(rlc_rx_um_entity.cpp:33-35) 반드시 양수여야 한다.
constexpr int32_t t_reassembly_ms = 50;

/// 가짜 상위 계층(PDCP 자리). 인터페이스는 on_new_sdu 하나뿐이다 (include/ocudu/rlc/rlc_rx.h:58-65).
/// 단위 테스트의 가짜(tests/unittests/rlc/rlc_um_test.cpp:33-37)는 SDU를 큐에 쌓지만, 여기서는 쌓지 않는다.
/// 쌓으면 입력마다 메모리가 늘어 결국 libFuzzer 메모리 한도에 걸리고, 그 순간의 입력이 원인처럼 저장된다(H6).
class sdu_sink final : public rlc_rx_upper_layer_data_notifier
{
public:
  void on_new_sdu(byte_buffer_chain sdu) override
  {
    // 재조립된 SDU의 바이트를 끝까지 읽어, 재조립 결과가 가리키는 메모리를 실제로 건드린다.
    // 주의: byte_buffer는 미리 잡아 둔 세그먼트 풀을 쓴다 (lib/support/byte_buffer.cpp:11, :24). 그래서 ASan은
    // 풀 안쪽의 잘못된 읽기는 잡지 못하고, 풀 밖 힙 메모리를 건드리는 경우만 잡는다 [코드 읽기 추론].
    // 합을 observe()로 넘기는 것은 컴파일러가 이 읽기를 지우지 못하게 하려는 것이다 (harness_common.h:38-42).
    uint64_t acc = 0;
    for (uint8_t byte : sdu) {
      acc = acc * 31U + byte;
    }
    ocudu_fuzz::observe(acc);
  }
};

/// 프로세스 전체에서 한 번만 만드는 객체들.
struct shared_state {
  /// 타이머 관리자. 엔티티는 생성자에서 타이머 2개를 만든다 (reassembly: rlc_rx_um_entity.cpp:24,
  /// high_metrics: rlc_rx_entity.h:33). 엔티티를 없애면 삭제 명령만 큐에 들어가고 (lib/support/timers.cpp:208-213),
  /// 슬롯은 다음 tick() 때 반환된다 (timers.cpp:350-363).
  timer_manager timers;
  /// 타이머 만료 처리가 들어가는 작업 큐 (timers.cpp:500 defer). 만든 스레드를 기억해 두고 (manual_task_worker.h:17),
  /// 같은 스레드에서 execute()하면 즉시 실행한다 (:28). run_pending_tasks()는 같은 스레드인지 검사한다 (:63-65, :107-110;
  /// 단 공식 빌드는 ASSERT_LEVEL=NONE이라 이 검사가 꺼져 있다 → 어겨도 조용히 지나가므로 더 조심해야 한다).
  /// libFuzzer는 입력을 한 스레드에서 차례로 넣으므로, 첫 입력에서 만들면 이 조건이 자연스럽게 맞는다 → get_shared_state().
  manual_task_worker ue_worker{128};
  /// pcap 출력 없음. 상태가 없다 (include/ocudu/pcap/rlc_pcap.h:84-85).
  null_rlc_pcap pcap;
  /// 윈도우 세그먼트 풀. gNB 기본 크기 2048 x 256 (include/ocudu/rlc/rlc_window_seg_pools.h:12-14).
  /// gNB에서도 여러 엔티티가 풀 하나를 같이 쓴다. 엔티티 소멸 시 윈도우가 모든 칸을 값 destroy 후 반환한다
  /// (include/ocudu/adt/segmented_circular_map.h:370, :521-531, :143-149). 그래서 앞 입력의 세그먼트가 다음 입력에 남지 않는다.
  std::unique_ptr<rlc_drb_rx_window_seg_pool, rlc_pool_deleter> pool =
      make_rlc_drb_rx_window_seg_pool(rlc_drb_rx_window_seg_pool_size, rlc_drb_rx_window_seg_size);

  rlc_drb_um_rx_window_seg_pool& um_pool() { return pool->get_pool_of_type<rlc_rx_um_sdu_info>(); }
};

shared_state& get_shared_state()
{
  // 함수 안 static: 처음 호출될 때(= 첫 입력, 퍼징 스레드) 한 번만 만든다.
  // new 로 만들고 지우지 않는다: 프로세스 종료 시 소멸 순서 문제를 피한다. static 참조로 계속 닿을 수 있으므로
  // LeakSanitizer는 이것을 누수로 보지 않는다. OCUDU RRC fuzzer도 공유 상태(tests/fuzz/rrc/rrc_ue_fuzzer.cpp:115-126)를
  // new로 한 번 만들고 지우지 않는다 (:318-324).
  static shared_state& state = *new shared_state();
  return state;
}

rlc_rx_um_config make_rx_config()
{
  rlc_rx_um_config cfg{};
  cfg.sn_field_length = sn_size;
  cfg.t_reassembly    = t_reassembly_ms;
  return cfg;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  // ① 입력 바이트를 OCUDU의 byte_buffer로 복사한다. 빈 입력·잘린 입력도 그대로 넘긴다.
  //    할당 실패는 정상 거부로 세고 끝낸다 (H10 v1.2 제안 문구, docs/contracts/harness-runner.md:188-189).
  auto pdu = ocudu_fuzz::make_byte_buffer(data, size);
  if (!pdu) {
    ocudu_fuzz::count_input(false);
    return 0;
  }

  // ② valid ratio 판정 (H10, harness-runner.md:28). handle_pdu는 void라 반환값으로 판정할 수 없다.
  //    그래서 엔티티 안 헤더 검사의 첫 단계(rlc_rx_um_entity.cpp:47)와 같은 파싱을 먼저 한 번 한다.
  //    (엔티티에서 그 앞 :42-44는 metrics 집계와 pcap 기록뿐이라 판정에 영향이 없다.)
  //    뜻은 기존 파서 하니스(rlc_um_data_fuzzer.cpp:21-22)와 같다: "헤더 파서가 받아들였나".
  //    파서는 view를 읽기만 하므로 pdu 내용은 바뀌지 않는다 (rlc_um_pdu.h:58-60).
  //    accepted=false여도 엔티티에는 넣는다: 실제 gNB도 거부 판정을 엔티티 안에서 한다 (rlc_rx_um_entity.cpp:47-50).
  rlc_um_pdu_header header{};
  const bool        accepted = rlc_um_read_data_pdu_header(pdu.value(), sn_size, &header);
  ocudu_fuzz::count_input(accepted);

  // ③ 공유 객체 (첫 입력에서만 실제로 만들어진다).
  shared_state& s = get_shared_state();

  // ④ 이번 입력 전용 객체. 엔티티는 upper와 metrics_coll을 참조로 들고 있으므로 (rlc_rx_entity.h:46, :54)
  //    그 둘보다 먼저 사라져야 한다. 그 순서는 선언 순서(뒤에 선언한 것이 먼저 소멸)만으로도 지켜진다.
  //    엔티티를 unique_ptr로 두는 이유는 따로 있다: ⑧의 정리 tick() **전에** 엔티티를 없애야 하기 때문이다(⑦).
  //    - metrics 주기 0: high_metrics_timer를 켜지 않고(rlc_rx_entity.h:36-42) metrics 기록도 끈다
  //      (lib/rlc/rlc_rx_metrics_container.h:16-23). 그러면 돌아가는 타이머는 t-Reassembly 하나뿐이다.
  //    - metrics notifier nullptr: 단위 테스트와 같다 (tests/unittests/rlc/rlc_um_test.cpp:113).
  //    - DRB1: UM은 DRB에서 쓰인다. 이 id는 로그·pcap 문맥에만 들어간다.
  //    새 엔티티의 상태 변수는 모두 0이다 (rlc_rx_um_entity.h:48-59). 그래서 sn12에서 SN 2048~4095는
  //    "이미 지난 SN"으로 바로 버려진다 (rlc_rx_um_entity.cpp:84-88, :518-522). 이것은 하니스 결함이 아니라 첫 PDU의 실제 동작이다.
  sdu_sink                     upper;
  rlc_bearer_metrics_collector metrics_coll{
      gnb_du_id_t::min, du_ue_index_t::MIN_DU_UE_INDEX, drb_id_t::drb1, timer_duration{0}, nullptr, s.ue_worker};
  auto entity = std::make_unique<rlc_rx_um_entity>(gnb_du_id_t::min,
                                                   du_ue_index_t::MIN_DU_UE_INDEX,
                                                   drb_id_t::drb1,
                                                   make_rx_config(),
                                                   upper,
                                                   metrics_coll,
                                                   s.pcap,
                                                   s.ue_worker,
                                                   s.timers,
                                                   s.um_pool());

  // ⑤ 실제 수신 진입 함수. byte_buffer를 slice로 넘겨 소유권을 엔티티에 준다 (rlc_rx_um_entity.h:109).
  //    처리 중 큐에 쌓인 작업이 있으면 바로 실행한다. 단위 테스트의 tick()도 같은 짝을 쓴다 (rlc_um_test.cpp:266-270).
  entity->handle_pdu(byte_buffer_slice{std::move(pdu.value())});
  s.ue_worker.run_pending_tasks();

  // ⑥ 시간을 t_reassembly만큼 흘린다 (README "RX 엔티티 하니스" 절). "UE가 세그먼트 하나만 보내고 더 보내지 않은" 상황이다.
  //    - tick() 1회 = 1 ms. 단위 테스트도 t_reassembly번 tick해서 만료시킨다 (rlc_um_test.cpp:1147-1148).
  //    - 만료되면 timer_manager는 처리 함수를 바로 부르지 않고 worker 큐에 넣는다 (timers.cpp:500).
  //      그래서 tick()마다 run_pending_tasks()를 불러야 on_expired_reassembly_timer (rlc_rx_um_entity.cpp:448-508)가 실행된다.
  //    - ⑤에서 타이머가 시작되지 않은 입력(full SDU, 폐기, 헤더 실패 등)은 이 루프에서 아무 일도 일어나지 않는다.
  //    - 만료 처리 끝에 타이머를 다시 시작하는 조건이 있다 (:491-505, run()은 :501). 그런데 PDU 1개 입력에서는
  //      만료 처리가 rx_next_reassembly를 rx_next_highest까지 올리므로 두 조건이 모두 거짓이라 재시작은 사실상 없다
  //      [코드 읽기 추론, :457-481]. 어쨌든 횟수는 고정이다 (입력마다 시간 정책을 같게 두기 위해).
  for (int32_t ms = 0; ms != t_reassembly_ms; ++ms) {
    s.timers.tick();
    s.ue_worker.run_pending_tasks();
  }

  // ⑦ 엔티티 정리. stop()은 두 타이머를 멈추고, 이미 큐에 들어간 만료 처리도 취소되게 한다 (rlc_rx_um_entity.h:100-105).
  //    gNB도 bearer를 지우기 전에 stop()을 부른다 (rlc_rx_entity.h:57-65 주석).
  //    reset()으로 엔티티를 없애면: 윈도우가 풀에 칸을 반환하고(풀 공유의 전제), 타이머는 "삭제 명령"만 남긴다.
  entity->stop();
  entity.reset();

  // ⑧ 타이머 삭제 명령은 다음 tick()에서 처리돼야 슬롯이 실제로 반환된다 (timers.cpp:564-567 → :350-363).
  //    이 tick()을 빼도 다음 입력의 첫 tick()(⑥)이 대신 처리하므로 슬롯이 계속 쌓이지는 않는다.
  //    그래도 여기서 처리하는 이유: 각 입력이 "대기 명령·대기 작업이 없는 timer_manager와 worker"에서 시작하게 하려는 것이다
  //    (H4: 앞 입력이 남긴 일이 다음 입력 안에서 처리되지 않게). 만약 시간을 흘리지 않는 하니스라면
  //    이 tick()이 유일한 정리 지점이고, 빼면 입력마다 슬롯이 쌓인다.
  //    OCUDU RRC fuzzer도 객체를 없앤 뒤 대기 작업을 비운다 (tests/fuzz/rrc/rrc_ue_fuzzer.cpp:212-222).
  s.timers.tick();
  s.ue_worker.run_pending_tasks();

  // ⑨ 함수가 끝나면 metrics_coll, upper가 (선언 반대 순서로) 사라진다. 항상 0을 반환한다 (H5).
  return 0;
}
