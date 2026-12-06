# RLC AM STATUS + TX 엔티티 하니스 (going-deeper b, 인프라 작성 · RLC 리뷰 대상)

`rlc_am_status_tx_fuzzer` — RLC AM PDU 1개를 파서가 아니라 **실제 수신 진입** `rlc_rx_am_entity::handle_pdu`에
넣고, **실제 `rlc_tx_am_entity`**를 status_handler로 연결해서, 제어(STATUS) PDU가 TX의 ACK/NACK 처리·재전송·poll
타이머까지 실제로 돌게 하는 인-프로세스 libFuzzer 하니스. 줄 번호는 OCUDU `ef6f83ce`(`third_party/ocudu/` 생략).

## 무엇을 / 왜
- 기존 `rlc_am_status_fuzzer`(STATUS **파서**)는 `rlc_am_status_pdu::unpack`까지만 돈다. 이 하니스는 그걸 넘어
  `rlc_tx_am_entity::handle_status_pdu`(`rlc_tx_am_entity.cpp:666`)까지 간다: ACK_SN/NACK 검증, TX 창 ACK 루프,
  NACK→재전송, t-PollRetransmit 정지.
- AM RX 하니스(`harness/rlc/am_rx`, PR #72)가 "실제 TX는 이후 하니스로 남긴다"고 한 그 하니스다. RX 쪽은 #72와
  같고, TX 쪽이 대역(stand-in)이 아니라 실제 엔티티다.

## 실제 경로
1. `rlc_rx_am_entity::handle_pdu(byte_buffer_slice)` `rlc_rx_am_entity.cpp:76` — `is_control_pdu`면 제어(:87 분기).
2. `handle_control_pdu` `:96` — `rlc_am_status_pdu` unpack(`:99`) → `status_handler->on_status_pdu`(`:102`).
3. `rlc_tx_am_entity::on_status_pdu` `:657` → pcell executor → `handle_status_pdu` `:666`.
4. 데이터 PDU(D/C=1)는 RX 재조립으로 가며(#72 영역), RX가 peer로 보낼 STATUS 보고를 만들 수 있다.

## 타깃
- `rlc_am_status_tx_fuzzer` 1개(현재). gNB 기본 DRB AM(5QI 4·5·6·8·72·73·74·76, `du_qos_config_helpers.h:122-134`):
  sn18, TX t_poll_retx 80ms·poll_pdu 64·poll_byte 125B·max_retx 4, RX t_reassembly 80ms·t_status_prohibit 10ms,
  DRB 창 세그먼트 풀. `max_sn_per_status` 미설정. metrics period 0(보고 off).
- H2(입력에 선택 바이트 금지) 때문에 SN 길이는 바이너리로 나눈다. 12-bit SRB 변형은 필요하면 뒤에 추가(B2);
  STATUS+TX 코드 경로는 SN 길이에 의존하지 않아 우선 1개만 만들었다.

## 고정 preamble (입력마다 1회)
- `prime_tx_window`: SDU 8개 push(`handle_sdu`) + PDU 8개 pull(`pull_pdu`) → TX 창에 SN 0..7 미완료 확보.
  이래야 들어오는 STATUS가 ACK/NACK·재전송을 실제로 일으킨다. 모든 입력에 동일하므로 "고정 초기 상태"이지
  이전 입력에서 넘어온 상태가 아니다(H4). (STATUS 처리 뒤에는 NACK된 재전송분을 빼내려 pull을 더 하므로 입력당
  `pull_pdu` 호출 수는 8보다 많다 — preamble 8 + 재전송 drain.)
- SDU는 18-bit PDCP 데이터 PDU 헤더(D/C=1, 예약 5비트, 18-bit SN) + 페이로드로 하니스가 직접 만든다.

## 진짜 / 대역
- 진짜(실제 OCUDU 코드): `rlc_rx_am_entity` + `rlc_tx_am_entity` 쌍, interconnect(`set_status_provider`/
  `set_status_handler`/`set_status_notifier`, `rlc_am_entity.h:60-62`와 동일), 창 세그먼트 풀, 타이머.
- 대역(`surrounding_layers`): PDCP(upper)·MAC/F1-U(lower)·metrics notifier를 하나로 묶어, 받은 값을 전부
  `observe()`로 읽기만 한다. 프로토콜 상태를 들고 있지 않는다.
- `lib/scheduler`·실제 PDCP는 범위 밖이라 여기서 끊는다.

## executor
- `manual_task_worker`(pcell·ue) 2개. `execute()`는 만든 스레드에서 인라인 실행(libFuzzer 단일 스레드)이라
  `on_status_pdu`의 executor 홉, 상태보고 삭제 defer 등이 입력 안에서 끝난다. `run_pending_tasks()`로 비운다.

## H10 (valid 비율)
- 하니스가 입력 1개당 1번만 판정: 제어 PDU(D/C=0)는 `rlc_am_status_pdu::unpack`(= STATUS 파서와 같은 기준),
  데이터 PDU(D/C=1)는 AM 데이터 헤더 reader로. 빈 입력은 거부. 판정과 무관하게 PDU는 진입 함수로 간다(gNB도
  엔티티 안에서 거른다). 파싱은 view만 읽어 PDU를 바꾸지 않는다.

## H4 (입력 사이 상태)
- 입력마다 새로: RX·TX 엔티티, 대역, metrics collector 2개. 프로세스 공유: 창 풀 2개, timer_manager,
  worker 2개, null pcap(모두 프로토콜 상태 없음).
- 정리: `stop()` → worker drain → `reset()`(RX 먼저, TX 나중) → `tick()` + drain. 한 입력이 남긴 작업/타이머가
  다음 입력에서 돌지 않는다.
- 측정(아래): 한 프로세스 vs 입력별 PC 집합 비교에서 **lib/rlc 차이 0**, 실행 횟수 순서쌍 가산·선형성 정확
  (유일한 예외는 프로세스당 1회 생성되는 RX 창 풀 팩토리). → RLC 코드에 상태 누수 없음.

## 알려진 crash (H7)
- `oracle/known_signatures.json`에 RLC AM STATUS/TX 시그니처는 없다(MAC-LBSR-A/B뿐). 따라서 skip 대상이 0이고
  하니스에 skip 로직도 없다. `OCUDU_FUZZ_SKIP_KNOWN` 빌드도 기본 빌드와 동작이 같다. 새 crash가 나오면 D32
  ①발견까지만 레포 밖 findings/에 기록한다.

## 빌드 · 실행
```
OCUDU_FUZZ_EXTRA_LAYERS=$PWD/harness/rlc/am_tx ./scripts/build.sh                 # fuzz(ASan+UBSan)
OCUDU_FUZZ_EXTRA_LAYERS=$PWD/harness/rlc/am_tx BUILD_MODE=coverage ./scripts/build.sh
./build/.../rlc_am_status_tx_fuzzer corpus/rlc/rlc_am_status_sn18_fuzzer/*        # 시드 재생
```
- 시드는 기존 `corpus/rlc/rlc_am_status_sn18_fuzzer`를 그대로 쓴다: 파일 14개 중 `empty`(0바이트) 1개를 빼고
  libFuzzer가 13개를 로드한다(fuzz 로그 "13 files found"). ack/nack/SO/range/data 등.

## 측정 결과
(빌드 커밋 `317317d`, M4 libFuzzer 설정, seed 1000/1001000/2001000)

- **600초 × 3회: findings 0** (rep0/1/2 모두 crash·sanitizer 0). execs 261k/276k/296k, exec/s 435/459/493,
  RSS 313MB(세 rep 동일 → 입력 사이 메모리 누적 없음).
- `lib/rlc` 닿은 줄(파일별 export): 시드 811/3055 → 60초 1467/3055 → 600초 1536/1538/1528.
- `rlc_tx_am_entity.cpp`(타깃): 시드 287/952 → 60초 512/952 → 600초 rep0 565 / rep1 565 / rep2 557.
- 닿은 줄 집합은 **3회가 완전히 같지는 않다**: `rlc_tx_am_entity.cpp`(타깃) 기준 rep0=rep1(미도달 집합 동일,
  565줄), rep2가 8줄(160-162, 598-599, 995-997) 덜 닿았다(557줄). only_rep0 쪽은 비어 있어 rep2의 타깃 도달은
  rep0의 부분집합(퇴행이 아니라, seed 2001000이 그 분기 깊이에 600초 안에 못 닿은 RNG 변동). lib/rlc 전체로는
  rep1(1538)이 rep0(1536)보다 2줄 많다(`rlc_am_pdu.cpp` 102·103을 rep1만 커버). 60초→600초는 단조 증가. 즉
  STATUS+TX 공간은 600초에 거의 포화하되 분기 깊은 몇 줄은 RNG마다 닿기도/못 닿기도 한다.
- 파서 하니스(`rlc_am_status_sn18_fuzzer`)는 `rlc_am_status_pdu::unpack`만 호출하고 엔티티를 만들지 않으므로
  `rlc_tx_am_entity.cpp`·`rlc_rx_am_entity.cpp`를 한 줄도 지나지 않는다(코드 사실, `rlc_am_status_fuzzer.cpp`).
  이 하니스가 거기서 새로 닿은 565 + RX 370줄(둘 다 export 기준)이 파서 대비 순수 증가분이다.
- 입력 사이 상태: PC 집합 lib/rlc 차이 0, 실행 횟수 순서쌍 가산·선형성 정확(예외는 프로세스당 1회 RX 창 풀
  팩토리), RSS 평평.
- exec/s가 파서보다 많이 낮다(60초 273 = `fuzz60.log` DONE, 600초 435~493): 입력마다 엔티티 쌍 생성 + preamble
  + **171틱 타이머 루프**(t_poll_retx 80 + t_reassembly 80 + t_status_prohibit 10 + 1). 파서는 엔티티·preamble·
  타이머 루프가 없어 훨씬 빠르다(정확한 파서 exec/s는 여기서 측정하지 않음). gNB 동작 충실성 때문이다.

## 못 닿는 줄 분류
- **퍼저가 도달**: handle_status_pdu·valid_ack_sn·valid_nack·ACK 루프·build_retx_pdu·STATUS pack.
- **범위 밖(별도 하니스)**: `pull_pdu`의 신규 데이터 PDU 세그먼트화(작은 grant·SI 변형) = TX 송신(데이터) 경로.
- **다중 PDU/설정 필요**: discard_sdu(PDCP 주도)·SDU 큐 full·poll_byte/poll_pdu 임계(많은 PDU 필요).
- **config로 off**: metrics 보고(period 0).
- `rlc_rx_am_entity.cpp` 미도달은 RX 재조립/STATUS 생성(#72 영역).

## 한계
- 단일 PDU·단일 UE·단일 bearer. UE 생성/삭제, 다중 PDU 시퀀스, 실제 PDCP/scheduler는 범위 밖.
- TX 데이터 송신(세그먼트화) 경로는 preamble이 full-SDU로 당기므로 깊이 다루지 않는다(별도 하니스 후보).
- exec/s가 낮다(타이머 루프). 측정은 벽시계 600초 기준.
